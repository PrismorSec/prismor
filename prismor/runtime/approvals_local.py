"""Approve one blocked action, once, from your own terminal.

Before this, every way past a block was a policy change: an allowlist entry, a
rule set to observe, or the rule switched off. All of those outlive the moment.
Most of the time the person only means "yes, run *that*, this once".

So a block now carries a request id, and the human runs:

    prismor approvals                  # what is waiting
    prismor approvals approve <id>     # allow that exact action once
    prismor approvals approve <id> --for 2h   # ...or every time, for 2 hours
    prismor approvals deny <id>

The approval matches only the same agent making the same tool call (tool name
plus its exact input) in the same session and working directory. Hooks without
that context fall back to the policy workspace. It is used up by the first call
it lets through, and lapses after APPROVED_TTL seconds if nothing uses it.
With `--for`, the approval is a window instead: the same call runs as often as
the agent repeats it until the window closes (at most MAX_GRANT). The match is
still the exact call, so a window never covers a different command. The one exception
is `--same-tool`, for a job of many similar calls that a tag rule stops: see
same_tool.py for the calls it covers and what ends it.

How the agent gets going again, in order of preference:

1. Hold-open. With PRISMOR_APPROVAL_WAIT=<seconds> (Claude Code and Codex
   only, at most MAX_WAIT), the hook waits that long for a decision before
   denying, so approving lets the original call run - no retry, nothing to
   re-explain. Off by default: it holds the agent's turn.
2. Retry. Otherwise the call is denied with the id, and the next identical call
   after approval goes through. `approve` says which of the two happened,
   because claiming the agent resumed when it did not is worse than saying
   "go back and tell it to retry".

Agents cannot approve for themselves: the CLI verbs and this file are covered
by the prismor-self-edit rule, and `approve` also wants a terminal on stdin,
which an agent's shell tool does not have. That second check is what still
holds inside an unlock window, which lifts the rule but should not let an
agent wave through the very action the person was asked about.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import shlex
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

PENDING_TTL = 24 * 3600  # an unanswered request is dropped after a day
APPROVED_TTL = 30 * 60  # an unused approval lapses after 30 minutes
MAX_GRANT = 24 * 3600  # longest `approve --for` window
SIBLING_HOOK_WINDOW = 5.0  # dual global+project hooks firing on the same call without a call_id
# Hold-open must end before the agent's own hook timeout: Claude Code treats a
# hook it had to kill as a non-blocking error and RUNS the call (verified with a
# 10s timeout and a 30s wait). Our installers write 60s, so stay well under it,
# and only on agents where holding was verified end to end.
MAX_WAIT = 45
_HOLD_AGENTS = frozenset({"claude", "codex"})
_SUMMARY_MAX = 4000  # a longer call is cut here, so it cannot become an exact exception
_KEEP = 200  # newest finished records kept; pending and approved ones always are
_CALL_ID_KEYS = ("tool_use_id", "toolUseId", "call_id", "callId", "tool_call_id", "toolCallId")
_SESSION_ID_KEYS = (
    "session_id", "sessionId", "conversationId", "conversation_id",
    "trajectory_id", "trajectoryId", "execution_id", "executionId",
)
# Display / execution-hint keys that LLMs routinely reword or vary when retrying
# the exact same action (e.g. Claude's Bash `description` or Antigravity's
# `toolSummary`). Stripping them keeps the fingerprint anchored on what actually runs.
_NON_SEMANTIC_INPUT_KEYS = frozenset({
    "description", "toolSummary", "summary", "justification", "explanation",
    "timeout", "timeout_ms", "WaitMsBeforeAsync", "NotificationTimeoutSeconds",
    "yield_time_ms", "max_output_tokens", "run_in_background", "IsDaemon",
    "SafeToAutoRun",
})

# Rules where one-shot local approval cannot resolve or must not bypass the
# block (Codex cloak cannot rewrite Bash commands or scrub output; kill
# switches and org-enforced tool denies are not locally overridable).
_NO_APPROVAL_RULE_PREFIXES = ("codex-cloak-", "antigravity-cloak-")
_NO_APPROVAL_RULE_IDS = frozenset({"agent-disabled", "org-tool-deny", "org-policy-missing"})


def supports_rule(rule_id: str) -> bool:
    """Whether a finding rule supports one-shot local human approval."""
    rid = str(rule_id or "")
    if rid in _NO_APPROVAL_RULE_IDS:
        return False
    return not any(rid.startswith(prefix) for prefix in _NO_APPROVAL_RULE_PREFIXES)


def supports_finding(finding: Dict[str, Any]) -> bool:
    """Whether a blocking finding supports one-shot local human approval."""
    if not supports_rule(str(finding.get("ruleId") or "")):
        return False
    # Org-owned egress rules cannot be locally overridden.
    if finding.get("egressSource") == "remote":
        return False
    return True


def approve_command(rid: str) -> str:
    """Copy-pasteable CLI command to approve ``rid`` in the same store."""
    return _in_this_store(f"prismor approvals approve {rid}")


def allow_command(rule_id: str, rid: str) -> str:
    """Copy-pasteable CLI command to always allow the call request ``rid`` holds."""
    return _in_this_store(f"prismor allow {rule_id} --call {rid}")


def _in_this_store(base: str) -> str:
    """Always names the store, by absolute path: the person's terminal has its own
    $PRISMOR_HOME, $HOME and cwd, and any of them can differ from the hook's."""
    home = _home().absolute()
    # cmd and PowerShell have no VAR=value prefix: keep the default form runnable.
    if os.name == "nt" and home == Path.home() / ".prismor":
        return base
    return f"PRISMOR_HOME={shlex.quote(str(home))} {base}"


def _home() -> Path:
    return Path(os.environ.get("PRISMOR_HOME") or str(Path.home() / ".prismor"))


def path() -> Path:
    return _home() / "approvals.json"


@contextmanager
def _locked() -> Iterator[Dict[str, Any]]:
    """Read-modify-write under the store's lock: two identical calls racing in
    parallel hooks must not both spend one approval."""
    from prismor.runtime.store import locked_json_update
    with locked_json_update(path()) as data:
        if not isinstance(data.get("requests"), dict):
            data["requests"] = {}
        yield data
        _expire(data["requests"])


def _expire(reqs: Dict[str, Dict[str, Any]]) -> None:
    now = time.time()
    for rec in reqs.values():
        if rec.get("status") == "pending" and now - float(rec.get("created", 0)) > PENDING_TTL:
            rec["status"] = "expired"
        if rec.get("status") == "approved" and now > float(rec.get("valid_until", 0)):
            # A window that let calls through ends as used, not as an expiry.
            rec["status"] = "used" if rec.get("uses") else "expired"
    # Prune finished records only, oldest decision first. Counting pending ones
    # too dropped an approval the moment it was given once _KEEP were waiting.
    done = sorted((r for r in reqs.values() if r.get("status") not in ("pending", "approved")),
                  key=lambda r: float(r.get("used_at") or r.get("decided_at") or r.get("created", 0)))
    for rec in done[:-_KEEP]:
        reqs.pop(rec["id"], None)


def extract_call_id(payload: Dict[str, Any]) -> str:
    """Return the agent's per-tool-call id across Claude/Codex/Antigravity/etc."""
    if not isinstance(payload, dict):
        return ""
    for key in _CALL_ID_KEYS:
        val = payload.get(key)
        if isinstance(val, str) and val:
            return val
    call = payload.get("toolCall")
    if isinstance(call, dict):
        for key in ("toolCallId", "callId", "id"):
            val = call.get(key)
            if isinstance(val, str) and val:
                return val
    return ""


def extract_tool_name(payload: Dict[str, Any], event: Dict[str, Any]) -> str:
    """Return the tool name across Claude/Codex/Antigravity/Cursor/etc."""
    call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    return str(
        payload.get("tool_name")
        or payload.get("toolName")
        or call.get("name")
        or meta.get("tool_name")
        or event.get("type")
        or ""
    )


def _canonical_input(inp: Any) -> Any:
    if isinstance(inp, str):
        try:
            parsed = json.loads(inp)
            if isinstance(parsed, dict):
                inp = parsed
        except (ValueError, TypeError):
            return inp
    if not isinstance(inp, dict):
        return inp
    cleaned = {k: v for k, v in inp.items()
               if k not in _NON_SEMANTIC_INPUT_KEYS and v is not None}
    return cleaned if cleaned else inp


def _same_call_used(rec: Dict[str, Any], call_id: str, hook_scope: str, now: float) -> bool:
    """True when `rec` (already status='used') was spent by a sibling hook on
    this very same tool call."""
    if call_id and rec.get("used_by") == call_id:
        return True
    if (not call_id and not rec.get("used_by") and hook_scope
            and hook_scope not in (rec.get("used_scopes") or [])
            and now - float(rec.get("used_at") or 0) <= SIBLING_HOOK_WINDOW):
        rec.setdefault("used_scopes", []).append(hook_scope)
        return True
    return False


def fingerprint(agent: str, workspace: Any, payload: Dict[str, Any], event: Dict[str, Any]) -> str:
    """Identify the action independently of which hook's policy screens it."""
    tool = extract_tool_name(payload, event)
    call = payload.get("toolCall") if isinstance(payload.get("toolCall"), dict) else {}
    inp = (payload.get("tool_input") or payload.get("toolArgs")
           or payload.get("input") or call.get("args"))
    if not inp:
        inp = {k: event.get(k) for k in ("type", "command", "path", "url", "content") if event.get(k)}
    else:
        inp = _canonical_input(inp)
    scope: str | List[str] = str(workspace or "")
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    roots = payload.get("workspacePaths") if isinstance(payload.get("workspacePaths"), list) else []
    cwd = payload.get("cwd") or meta.get("cwd") or (roots[0] if roots else None)
    session = next((payload.get(k) for k in _SESSION_ID_KEYS if payload.get(k)), None)
    # A global hook may use the Git root while a project hook uses a subdir.
    # Both see the same call context. Without it, retain workspace isolation.
    if isinstance(cwd, str) and Path(cwd).is_absolute() and isinstance(session, str) and session:
        scope = [session, str(Path(cwd).resolve())]
    raw = json.dumps([agent, scope, tool, inp], sort_keys=True, default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def consume(fp: str, call_id: str = "", hook_scope: str = "") -> Optional[Dict[str, Any]]:
    """Spend an approval for this action. Returns it, or None if there is none.

    `call_id` is the agent's id for this one tool call. With a global and a
    project install, two hooks screen the same call; the second must see the
    approval the first just spent on that call, or it blocks it under a new id.
    For agents that do not send a call_id (e.g. Antigravity), `hook_scope`
    allows a sibling hook at a different scope within SIBLING_HOOK_WINDOW while
    still blocking any second call from the same scope."""
    now = time.time()
    with _locked() as state:
        _expire(state["requests"])
        for rec in state["requests"].values():
            if rec.get("fp") != fp:
                continue
            if rec.get("status") == "approved":
                _spend(rec, call_id, hook_scope, now)
                return dict(rec)
            if rec.get("status") == "used" and _same_call_used(rec, call_id, hook_scope, now):
                return dict(rec)
    return None


def saved_command(rid: str) -> Optional[Dict[str, Any]]:
    """The request ``rid`` if it holds a complete shell command, else None."""
    try:
        rec = json.loads(path().read_text(encoding="utf-8"))["requests"][rid]
        return rec if rec["whole_command"] and rec["summary"] else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _spend(rec: Dict[str, Any], call_id: str, hook_scope: str, now: float) -> None:
    """Let one call through on `rec`. A one-shot approval is used up; a window
    (`approve --for`) stays approved and only counts the use."""
    rec["uses"] = int(rec.get("uses", 0)) + 1
    rec["used_at"] = now
    rec["used_by"] = call_id
    rec["used_scopes"] = [hook_scope] if hook_scope else []
    if not rec.get("window"):
        rec["status"] = "used"


def peek(fp: str, call_id: str = "", hook_scope: str = "") -> bool:
    """Whether :func:`consume` would let this call through. Spends nothing."""
    try:
        reqs = json.loads(path().read_text(encoding="utf-8")).get("requests") or {}
    except (OSError, ValueError, AttributeError):
        return False
    now = time.time()
    return any(
        r.get("fp") == fp and (
            (r.get("status") == "approved" and now <= float(r.get("valid_until", 0)))
            or (r.get("status") == "used" and _same_call_used(
                {**r, "used_scopes": list(r.get("used_scopes") or [])}, call_id, hook_scope, now)))
        for r in reqs.values())


def request(fp: str, *, agent: str, session_id: str, finding: Dict[str, Any],
            summary: str, waiting_seconds: int = 0, workspace: str = "",
            tool: str = "", call_id: str = "", hook_scope: str = "",
            whole_command: bool = False) -> Dict[str, Any]:
    """Open (or reuse) the pending request for this action. ``whole_command``:
    ``summary`` is the shell command itself, so `prismor allow --call` can use it.
    The record returned says ``earlier_same_tool`` when a job approval for this
    tool and rule is still open but did not cover this call."""
    now = time.time()
    with _locked() as state:
        _expire(state["requests"])
        rec = next((r for r in state["requests"].values()
                    if r.get("fp") == fp and r.get("status") == "pending"), None)
        if rec is None:
            rid = secrets.token_hex(3)
            while rid in state["requests"]:
                rid = secrets.token_hex(3)
            rec = {
                "id": rid, "fp": fp, "status": "pending", "created": now,
                "agent": agent, "session_id": session_id, "workspace": workspace, "tool": tool,
                "rule": str(finding.get("ruleId") or ""),
                "severity": str(finding.get("severity") or ""),
                "title": str(finding.get("title") or "")[:200],
                "summary": summary[:_SUMMARY_MAX],
                # Which pattern fired and on what text (#929), so an audit can
                # tell a tag-rule false positive from a real catch.
                "pattern": str(finding.get("pattern") or "")[:500],
                "evidence": str(finding.get("evidence") or "")[:500],
            }
            state["requests"][rid] = rec
        rec["whole_command"] = bool(whole_command and len(summary) <= _SUMMARY_MAX)
        rec["attempts"] = int(rec.get("attempts", 0)) + 1
        rec["waiting_until"] = now + waiting_seconds if waiting_seconds else 0
        rec["last_blocked_at"] = now
        # Always as this block saw it: what `--same-tool` may cover can shrink.
        # Not for a call too long to show whole: the person must see where it goes.
        rec["same_tool"] = (finding.get("sameTool") or None) if len(summary) <= _SUMMARY_MAX else None
        if call_id:
            rec["blocked_by"] = call_id
        if hook_scope:
            scopes = rec.setdefault("blocked_scopes", [])
            if hook_scope not in scopes:
                scopes.append(hook_scope)
        return {**rec, "earlier_same_tool": any(
            r.get("tool_window") and r.get("status") == "approved"
            and all(r.get(k) == rec.get(k) for k in ("agent", "session_id", "tool", "rule"))
            for r in state["requests"].values())}


def wait(rid: str, seconds: float, call_id: str = "", hook_scope: str = "") -> bool:
    """Hold the hook until the request is decided. True only on approval, and
    the approval is spent by this call."""
    from prismor.runtime import hook_failclosed
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        time.sleep(0.5)
        if hook_failclosed.caller_gone():
            break  # the agent dropped the call: an answer now would be for nothing
        now = time.time()
        with _locked() as state:
            _expire(state["requests"])
            rec = state["requests"].get(rid)
            if rec is None or rec.get("status") in ("denied", "expired", "resolved"):
                return False
            if rec.get("status") == "used":
                return _same_call_used(rec, call_id, hook_scope, now)
            if rec.get("status") == "approved":
                _spend(rec, call_id, hook_scope, now)
                rec["resumed"] = True
                return True
    with _locked() as state:
        rec = state["requests"].get(rid)
        if rec is not None:
            rec["waiting_until"] = 0
    return False


def resolve(fp: str, call_id: str = "", hook_scope: str = "") -> bool:
    """This exact call just ran without our approval (allowed in the agent's
    own prompt, by `prismor allow`, or a policy change): close its pending
    request. Runs on every allowed call, so read without the lock first and
    only take it when there is something to close.

    Must not close a request just opened by a sibling hook on the same call
    (e.g. global enforce blocked while project policy allowed)."""
    try:
        reqs = json.loads(path().read_text(encoding="utf-8")).get("requests") or {}
    except (OSError, ValueError):
        return False
    if not any(r.get("fp") == fp and r.get("status") == "pending" for r in reqs.values()):
        return False
    now = time.time()
    hit = False
    with _locked() as state:
        for rec in state["requests"].values():
            if rec.get("fp") != fp or rec.get("status") != "pending":
                continue
            if call_id and rec.get("blocked_by") == call_id:
                continue
            if (not call_id and hook_scope
                    and hook_scope not in (rec.get("blocked_scopes") or [])
                    and now - float(rec.get("last_blocked_at") or rec.get("created") or 0) <= SIBLING_HOOK_WINDOW):
                continue
            rec["status"] = "resolved"
            rec["decided_at"] = now
            hit = True
    return hit


def same_tool_grant(job: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """The open `--same-tool` approval that covers this call. Spends nothing."""
    try:
        reqs = json.loads(path().read_text(encoding="utf-8")).get("requests") or {}
    except (OSError, ValueError, AttributeError):
        return None
    now = time.time()
    for rec in reqs.values():
        had = rec.get("same_tool") or {}
        if (rec.get("status") == "approved" and rec.get("tool_window")
                and now <= float(rec.get("valid_until", 0))
                and had.get("key") == job["key"] and set(job["needs"]) <= set(had.get("needs") or [])):
            return dict(rec)
    return None


def count_use(rid: str) -> None:
    """One more call ran on this `--same-tool` approval."""
    with _locked() as state:
        rec = state["requests"].get(rid)
        if rec is not None and rec.get("tool_window"):
            _spend(rec, "", "", time.time())


def decide(rid: str, approve: bool, for_seconds: int = 0, same_tool: bool = False) -> Optional[Dict[str, Any]]:
    """Approve or deny a pending request. Returns the record as it was decided,
    including whether a hook was still holding the call open at that moment.

    ``for_seconds`` turns an approval into a window: the same call keeps
    running until it ends (capped at MAX_GRANT) instead of exactly once.
    ``same_tool`` widens the window to the rest of the job (same_tool.py). Only
    the CLI passes it, after the password; refused when the block did not offer it."""
    with _locked() as state:
        _expire(state["requests"])
        rec = state["requests"].get(rid.strip().lower())
        if rec is None:
            return None
        if rec.get("status") != "pending":
            out = dict(rec)
            out["changed"] = False
            return out
        now = time.time()
        window = int(for_seconds or 0) if approve else 0
        if same_tool:
            from prismor.runtime.same_tool import MAX_SECONDS
            if window <= 0 or not rec.get("same_tool"):
                return {**rec, "changed": False}
            window = min(window, MAX_SECONDS)
            rec["tool_window"] = True
        rec["status"] = "approved" if approve else "denied"
        rec["decided_at"] = now
        if window > 0:
            rec["window"] = True
            rec["valid_until"] = now + min(window, MAX_GRANT)
        else:
            rec["valid_until"] = now + APPROVED_TTL
        out = dict(rec)
        out["changed"] = True
        out["was_waiting"] = float(rec.get("waiting_until") or 0) > now
        return out


def list_requests(include_done: bool = False) -> List[Dict[str, Any]]:
    """List approval requests without requiring a write lock on the store.

    ``locked_json_update`` replaces ``approvals.json`` atomically, so a direct
    read is tear-free and works even in read-only sandboxes where opening
    ``approvals.json.lock`` for writing would fail with PermissionError.
    """
    p = path()
    try:
        loaded = json.loads(p.read_text(encoding="utf-8"))
        raw_reqs = loaded.get("requests") if isinstance(loaded, dict) else {}
    except PermissionError:
        raise
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return []
    if not isinstance(raw_reqs, dict):
        return []
    reqs = {k: dict(v) for k, v in raw_reqs.items() if isinstance(v, dict)}
    _expire(reqs)
    recs = [dict(r) for r in reqs.values()
            if include_done or r.get("status") in ("pending", "approved")]
    return sorted(recs, key=lambda r: float(r.get("created", 0)), reverse=True)


def stats(since_days: Optional[float] = None) -> Dict[str, Any]:
    """Audit numbers for the queue (#929): counts by status, rule and agent,
    the share that expired unanswered, and the median minutes to a decision.
    ponytail: only the newest _KEEP records survive pruning, so a long window
    on a busy machine undercounts; move to the session store if that matters."""
    import statistics
    from collections import Counter
    recs = list_requests(include_done=True)
    if since_days is not None:
        cutoff = time.time() - since_days * 86400
        recs = [r for r in recs if float(r.get("created", 0)) >= cutoff]
    n = len(recs)
    status = Counter(r.get("status", "") for r in recs)
    waits = [(float(r["decided_at"]) - float(r.get("created", 0))) / 60
             for r in recs if r.get("decided_at") and r.get("status") in ("approved", "denied", "used")]
    return {
        "total": n,
        "by_status": dict(status.most_common()),
        "by_rule": dict(Counter(r.get("rule", "") for r in recs).most_common()),
        "by_agent": dict(Counter(r.get("agent", "") for r in recs).most_common()),
        "expired_share": round(status.get("expired", 0) / n, 3) if n else 0.0,
        "median_minutes_to_decide": round(statistics.median(waits), 1) if waits else None,
    }


def wait_seconds(agent: str, *, is_subagent: bool = False) -> int:
    if agent not in _HOLD_AGENTS:
        return 0
    raw = (
        os.environ.get("PRISMOR_SUBAGENT_APPROVAL_WAIT")
        if is_subagent and os.environ.get("PRISMOR_SUBAGENT_APPROVAL_WAIT") is not None
        else os.environ.get("PRISMOR_APPROVAL_WAIT", "0")
    )
    try:
        return max(0, min(MAX_WAIT, int(float(raw or "0"))))
    except ValueError:
        return 0


def notify(title: str, body: str) -> None:
    """Desktop notification, best-effort - only used while a hook is holding."""
    try:
        if sys.platform == "darwin":
            script = f"display notification {json.dumps(body)} with title {json.dumps(title)}"
            subprocess.Popen(["osascript", "-e", script],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif sys.platform.startswith("linux") and os.environ.get("DISPLAY"):
            subprocess.Popen(["notify-send", title, body],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


def _demo() -> None:
    import tempfile
    os.environ["PRISMOR_HOME"] = tempfile.mkdtemp()
    fp = fingerprint("codex", "/w", {"tool_name": "Bash", "tool_input": {"command": "rm -rf x"}}, {})
    assert consume(fp) is None
    r = request(fp, agent="codex", session_id="s", finding={"ruleId": "r"}, summary="rm -rf x")
    assert request(fp, agent="codex", session_id="s", finding={}, summary="")["id"] == r["id"]
    assert decide(r["id"], True)["status"] == "approved"
    assert consume(fp, "t1")["id"] == r["id"] and consume(fp) is None  # once only
    assert consume(fp, "t1")["id"] == r["id"]  # second hook on the same call
    assert consume(fp, "t2") is None  # a later call is not covered
    r2 = request(fp, agent="codex", session_id="s", finding={}, summary="")
    assert r2["id"] != r["id"]
    decide(r2["id"], False)
    assert consume(fp) is None
    r3 = request(fp, agent="codex", session_id="s", finding={}, summary="")
    assert resolve(fp) and not resolve(fp)  # ran another way: closed once
    assert all(r["id"] != r3["id"] for r in list_requests())
    r4 = request("fp4", agent="claude", session_id="s",
                 finding={"ruleId": "t", "pattern": "p", "evidence": "e"}, summary="x")
    assert (r4["pattern"], r4["evidence"]) == ("p", "e")
    s = stats()
    assert s["total"] == 4 and s["by_status"]["pending"] == 1 and s["by_rule"]["r"] == 1
    assert s["median_minutes_to_decide"] is not None and stats(since_days=0)["total"] == 0
    print("ok")


if __name__ == "__main__":
    _demo()
