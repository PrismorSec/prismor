"""What a hook process knows about a call that the policy engine does not.

Under extended capture (enterprise/capture.py) this records:

* how the hook will render a block: a pause lets it through, a subagent cannot
  ask, an approval was already given (:func:`predict`);
* how an ``ask`` was answered. Prismor hands the question to the agent's own
  dialog and never hears back, so the answer is read from what follows: the
  call's post-tool hook (it ran, so someone approved it) or the agent's
  transcript (it says the user refused);
* that a call Prismor allowed was then refused by someone else: the person at
  the agent's own prompt, the agent's auto mode, its permission rules or
  another hook. The transcript says which (``toolDenialKind``);
* what the model said between tool calls, from the transcript;
* what the second hook decided when a global and a project install both fire.

Everything is best effort and after the decision: nothing here can change a
verdict. State lives beside the subagent ledger, one small file per session.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from prismor.runtime.enterprise import capture

#: Bytes of transcript read per hook; a bigger jump keeps the newest part.
_MAX_DELTA = 4_000_000
_MAX_TEXTS = 50
_TEXT_LIMIT = 8000
#: A reply of control characters or quotes can double in size as JSON, and the
#: console drops a whole detail past 16 KB, so the encoded size is capped too.
_JSON_LIMIT = 12_000
#: Claude Code's marker on the tool result of a call the person declined.
_REJECTED = ("User rejected tool use", "The user doesn't want to proceed with this tool use")
#: Claude Code's ``toolDenialKind`` on that result -> (decided_by, decision_basis).
#: ``permission-rule`` is also what a hook's refusal is filed under, see _refusal.
#: ``interrupted`` is left out: Claude does not know whether that call ran.
_DENIALS = {
    "user-rejected": ("user", "rejected"),
    "cancelled": (None, "not_run"),
    "automode-blocked": ("agent", "auto_mode"),
    "automode-unavailable": ("agent", "auto_mode_no_verdict"),
    "permission-rule": ("agent", "agent_permission_rule"),
}
#: How a hook's refusal starts, whichever hook it was.
_HOOK_REFUSAL = re.compile(r"\w+:\S+ hook error: ")


def _state(session_id: str, suffix: str) -> Path:
    from prismor.runtime.subagents import _ledger
    return _ledger(session_id).with_suffix(suffix)


# ── which hook, under which session ─────────────────────────────────────────

def hook_scope(agent: str, explicit_workspace: bool, workspace: Path) -> str:
    """``project`` | ``global`` | ``system``: which install this hook is."""
    if explicit_workspace:
        return "project"
    try:
        from prismor.runtime import system_install
        if system_install.is_system_managed():
            return "system"
        # A portable (committed) project hook carries no --workspace. It is the
        # one running when the project config has a Prismor hook and the user's
        # has none; with both, a hook without --workspace is the user's.
        from prismor.runtime.hooks import _config_path

        def has(scope: str) -> bool:
            try:
                return "hook-dispatch" in _config_path(agent, scope, workspace).read_text(
                    encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                return False
        if has("project") and not has("global"):
            return "project"
    except Exception:
        pass
    return "global"


def _launch_env(pid: str, name: str) -> Optional[str]:
    """One variable from the environment a process was started with (Linux)."""
    try:
        for item in Path(f"/proc/{int(pid)}/environ").read_bytes().split(b"\0"):
            if item.startswith(name.encode() + b"="):
                return item.split(b"=", 1)[1].decode("ascii", "replace")[:80] or None
    except (OSError, ValueError):
        pass
    return None


def parent_session(agent: str, payload: Dict[str, Any]) -> Optional[str]:
    """The session that started this one, when that is cheap to know.

    An agent launched from another agent's shell inherits its session id in the
    environment. Claude Code then gives its hooks its own id instead, so the
    inherited one is read from the environment Claude was started with, which
    only Linux exposes. Codex writes a spawned thread's parent in its transcript's
    first line, and an Antigravity /swarm worker its coordinator in its
    message folder. A Claude subagent runs in its parent's own session, so it is
    ``subagent_id`` that tells it apart, not this."""
    own = str(payload.get("session_id") or payload.get("sessionId") or "")
    if agent == "antigravity":
        from prismor.runtime.hooks import ag_swarm_link
        link = ag_swarm_link(payload)  # a /swarm worker: its coordinator
        if link:
            return link[0]
        # An invoke_subagent child names the conversation at the top of the
        # tree, so a nested child points there, not at the one between.
        root = str(payload.get("rootConversationId") or "")
        if root and root != str(payload.get("conversationId") or root):
            return root
    if agent == "codex":
        try:
            with open(str(payload.get("transcript_path") or ""), encoding="utf-8") as fh:
                meta = json.loads(fh.readline(2_000_000) or "{}").get("payload") or {}
            spawn = ((meta.get("source") or {}).get("subagent") or {}).get("thread_spawn") or {}
            parent = spawn.get("parent_thread_id") or meta.get("forked_from_id")
            if parent and parent != own:
                return str(parent)
        except (OSError, ValueError, AttributeError):
            pass
    for var in ("CLAUDE_CODE_SESSION_ID", "CODEX_THREAD_ID"):
        val = os.environ.get(var)
        if val and own and val != own:
            return val
    claude = os.environ.get("CLAUDE_PID")
    inherited = _launch_env(claude, "CLAUDE_CODE_SESSION_ID") if agent == "claude" and claude else None
    return inherited if inherited and inherited != own else None


# ── how this hook will render a block ───────────────────────────────────────

def predict(
    blocking: Dict[str, Any],
    *,
    agent: str,
    event: Dict[str, Any],
    pstate: Any,
    dry_run: bool,
    can_ask: bool,
    can_rewrite: bool,
    unlock_workspace: Path,
    approval: Callable[[], Optional[str]],
) -> Dict[str, Any]:
    """What hook-dispatch is about to do with ``blocking``, in its own order.

    The telemetry record is written before the hook renders its answer (so a
    killed hook still reported), and chained records cannot be amended. The
    cases below are known up front; the rest get a ``decision_outcome``."""
    from prismor.runtime.contract import verdict_of
    from prismor.runtime.policy_engine import _SELF_PROTECTION_RULE_IDS
    rid = str(blocking.get("ruleId") or "")
    if rid in _SELF_PROTECTION_RULE_IDS:
        from prismor.runtime import pause, unlock
        if unlock.may_lift(rid, str(event.get("command") or ""), str(event.get("path") or ""),
                           str(blocking.get("evidence") or "")):
            if unlock.is_open(unlock_workspace):
                return {"decision": "approved", "decided_by": "user", "decision_basis": "unlock_window"}
            if pause.lifts_self_edit(pstate):
                return {"decision": "flagged", "decided_by": "user", "decision_basis": "paused"}
    if dry_run:
        return {"decision": "flagged", "decided_by": "user", "decision_basis": "dry_run"}
    from prismor.runtime import pause
    if pause.lifts_block(pstate, blocking):
        by = "admin" if (pstate or {}).get("source") == "org" else "user"
        return {"decision": "flagged", "decided_by": by, "decision_basis": "paused"}
    held = approval()
    if held == "approved":
        return {"decision": "approved", "decided_by": "user", "decision_basis": "local_approval"}
    if held == "waiting":
        return {"decision": "ask", "decided_by": None, "decision_basis": "local_approval"}
    verdict = verdict_of(blocking)
    if verdict == "step_up" and not can_ask:
        return {"decision": "blocked", "decided_by": "policy", "decision_basis": "no_prompt_surface"}
    if verdict == "modify" and not can_rewrite:
        # Data-boundary rewrites degrade to a report where input can't be rewritten.
        degrades = blocking.get("category") == "data_boundary" and agent not in ("claude", "qwen", "copilot")
        return {"decision": "flagged" if degrades else "blocked", "decided_by": "policy",
                "decision_basis": "surface_unsupported"}
    return {}


def local_approval(blocking: Dict[str, Any], *, agent: str, workspace: Path, payload: Dict[str, Any],
                   event: Dict[str, Any], hook_event: str, pinned: bool, can_ask: bool) -> Optional[str]:
    """``approved`` when a person already approved exactly this call
    (``prismor approvals approve``), ``waiting`` when the hook will hold it open
    for them, else None. Reads the store; hook-dispatch spends the approval."""
    from prismor.runtime import approvals_local as appr, system_install
    from prismor.runtime.contract import verdict_of
    from prismor.runtime.enterprise import workspace_scope
    from prismor.runtime.contract import _is_pre_action
    from prismor.runtime.policy_engine import _SELF_PROTECTION_RULE_IDS
    verdict = verdict_of(blocking)
    if (verdict not in ("block", "step_up") or (verdict == "step_up" and can_ask)
            or not (hook_event in ("", "PermissionRequest") or _is_pre_action(hook_event))
            or hook_event in ("UserPromptSubmit", "userPromptSubmitted", "beforeSubmitPrompt")
            or str(blocking.get("ruleId") or "") in _SELF_PROTECTION_RULE_IDS
            or not appr.supports_finding(blocking)
            or workspace_scope.is_managed(workspace) or system_install.is_system_managed()):
        return None
    scope = "project" if pinned else "global"
    if hook_event and hook_event != "PreToolUse":
        scope = f"{scope}:{hook_event}"
    if appr.peek(appr.fingerprint(agent, workspace, payload, event), appr.extract_call_id(payload), scope):
        return "approved"
    return "waiting" if appr.wait_seconds(agent) else None


# ── records ─────────────────────────────────────────────────────────────────

def emit(
    engine: Any,
    *,
    kind: str,
    title: str,
    workspace: Path,
    agent: str,
    session_id: str,
    subject: Any = None,
    call: Optional[Dict[str, Any]] = None,
    cap: Optional[Dict[str, Any]] = None,
    occurred_at: Optional[str] = None,
    response: str = "",
    event_id: str = "",
    mode: str = "observe",
) -> None:
    """Send one companion record to the Prismor control plane. Other sinks keep
    receiving findings only. The row looks like any unflagged call's
    (``audit-allowed``, verdict ``allowed``), which every console, upgraded or
    not, already leaves out of findings; ``decision`` carries the answer."""
    if engine is None or not getattr(engine, "extended_capture", False):
        return
    outputs = [o for o in (getattr(engine, "outputs", None) or [])
               if str((o or {}).get("type", "")).lower() == "prismor"]
    if not outputs:
        return
    from prismor.runtime.principal import resolve_subject
    from prismor.runtime.runtime import _dispatch_telemetry
    call = call or {}
    event: Dict[str, Any] = {
        "type": kind, "agent_event": kind, "response": response,
        "metadata": {"tool_name": call.get("tool_name") or kind,
                     "tool_use_id": call.get("tool_use_id"),
                     "subagent_id": call.get("subagent_id"),
                     "subagent_type": call.get("subagent_type")}}
    if occurred_at:
        event["occurred_at"] = occurred_at
    finding: Dict[str, Any] = {"action": "allow", "severity": "info", "category": "audit",
                               "ruleId": "audit-allowed", "title": title}
    if event_id:
        finding["eventId"] = event_id
    _dispatch_telemetry(
        engine=engine, findings=[finding], event=event, workspace=workspace, agent=agent,
        mode=mode, session_id=session_id, subject=subject or resolve_subject(), outputs=outputs,
        capture=cap or {})


def _full_capture() -> bool:
    from prismor.runtime.enterprise import remote_policy
    return bool(remote_policy.current_full_capture())


_PHRASE = {"approved": "approved", "denied": "declined", "allowed": "cleared", "blocked": "refused"}


def outcome(engine: Any, *, decision: str, by: Optional[str], basis: str, rule: Any = None,
            call: Optional[Dict[str, Any]] = None, response: str = "", title: str = "", **where: Any) -> None:
    """A ``decision_outcome`` record: how an asked or held call ended, or that
    one Prismor let through was refused by someone else (``title`` says so)."""
    emit(engine, kind=capture.OUTCOME,
         title=title or f"Prismor's {'ask' if decision in ('approved', 'denied') else 'hold'} was "
               f"{_PHRASE.get(decision, decision)}",
         cap={"decision": decision, "decided_by": by, "decision_basis": basis, "decision_rule_id": rule},
         call=call, response=response, **where)


def approval_wait_ended(note: Callable[[str, Optional[str], str, Any], None], rid: str, rule: Any) -> None:
    """A held call was not approved in time: refused by the person, or by the clock."""
    try:
        from prismor.runtime import approvals_local as appr
        refused = any(r.get("id") == rid and r.get("status") == "denied" for r in appr.list_requests(include_done=True))
    except Exception:
        refused = False
    note(*(("denied", "user", "local_approval") if refused else ("blocked", "policy", "approval_timeout")), rule)


# ── the ask ledger ──────────────────────────────────────────────────────────

def call_of(agent: str, workspace: Path, payload: Dict[str, Any], event: Dict[str, Any]) -> Dict[str, Any]:
    from prismor.runtime import approvals_local as appr
    call_id = appr.extract_call_id(payload)
    return {"key": call_id or appr.fingerprint(agent, workspace, payload, event),
            "tool_use_id": call_id or None,
            "tool_name": appr.extract_tool_name(payload, event) or None,
            "subagent_id": payload.get("agent_id") or None,
            "subagent_type": payload.get("agent_type") or None}


def _asks_exist(session_id: str) -> bool:
    return _state(session_id, ".asks").exists()


def note_ask(session_id: str, call: Dict[str, Any], rule: Any) -> None:
    from prismor.runtime.store import locked_json_update
    path = _state(session_id, ".asks")
    path.parent.mkdir(parents=True, exist_ok=True)
    with locked_json_update(path) as data:
        data.setdefault(call["key"], {**call, "rule": rule, "asked_at": time.time()})


def _take_asks(session_id: str, pick: Callable[[str], bool]) -> List[Dict[str, Any]]:
    """Remove and return the pending asks ``pick`` selects (each is answered once)."""
    if not _asks_exist(session_id):
        return []
    from prismor.runtime.store import locked_json_update
    with locked_json_update(_state(session_id, ".asks")) as data:
        return [data.pop(k) for k in list(data) if pick(k)]


# ── the transcript since the last hook ──────────────────────────────────────

def _rows_since(session_id: str, agent: str, transcript: str, *, mark_only: bool,
                final: Optional[str]) -> Tuple[List[Dict[str, Any]], str]:
    """Transcript rows no hook has read yet, and the digest of the last reply
    already recorded as ``assistant_response``."""
    from prismor.runtime import replies
    from prismor.runtime.store import locked_json_update
    path = Path(os.path.expanduser(transcript))
    key = hashlib.sha256(str(path).encode("utf-8", "replace")).hexdigest()[:16]
    state = _state(session_id, ".transcript")
    state.parent.mkdir(parents=True, exist_ok=True)
    rows: List[Dict[str, Any]] = []
    with locked_json_update(state) as data:
        seen = data.get(key) if isinstance(data.get(key), dict) else None
        size = path.stat().st_size
        start = int(seen["offset"]) if seen and 0 <= int(seen.get("offset", -1)) <= size else None
        known = start is not None
        if start is None:
            start = max(0, size - replies._TAIL_BYTES)
        partial = not known and start > 0
        if size - start > _MAX_DELTA:
            start, partial = size - _MAX_DELTA, True
        end = size if (mark_only and not known) else start
        if not (mark_only and not known):
            with path.open("rb") as fh:
                fh.seek(start)
                chunk = fh.read(size - start)
            chunk = chunk[:chunk.rfind(b"\n") + 1]  # a row still being written is next time's
            end = start + len(chunk)
            lines = chunk.split(b"\n")
            for line in lines[1:] if partial else lines:
                try:
                    row = json.loads(line) if line.strip() else None
                except ValueError:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
            if not known:  # joined mid-session: this turn only, not its history
                start_of = (replies._claude_turn_start if agent == "claude" else
                            lambda r: (r.get("payload") or {}).get("type") == "task_started")
                rows = replies._after_last(rows, start_of)
        digest = replies._digest(final) if final else str((seen or {}).get("final") or "")
        data[key] = {"offset": end, "final": digest}
    return rows, digest


def _refusal(row: Dict[str, Any], said: str) -> Optional[Tuple[Optional[str], str]]:
    """``(decided_by, basis)`` when this failed result means the call never ran
    because someone other than Prismor refused it."""
    if str(row.get("toolUseResult") or "").startswith(_REJECTED[0]) or said.startswith(_REJECTED[1]):
        return _DENIALS["user-rejected"]
    found = _DENIALS.get(str(row.get("toolDenialKind") or ""))
    if found and _HOOK_REFUSAL.match(said):
        # Prismor's own refusals already have their record.
        return None if "prismor" in said.lower() else ("agent", "other_hook")
    return found


def _parse(agent: str, rows: List[Dict[str, Any]], sidechain: bool
           ) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """``(texts, refused)``: assistant text blocks, each with whether a tool
    call followed it, and {tool_use_id: {text, by, basis, ts, tool}} for calls
    that were refused after Prismor had seen them."""
    texts: List[Dict[str, Any]] = []
    refused: Dict[str, Dict[str, Any]] = {}
    tools: Dict[str, str] = {}
    for i, row in enumerate(rows):
        blocks: List[str] = []
        if agent == "codex":
            p = row.get("payload") if isinstance(row.get("payload"), dict) else {}
            if row.get("type") != "response_item":
                continue
            if p.get("type") in ("function_call", "custom_tool_call", "local_shell_call"):
                for t in texts:
                    t["tool_followed"] = True
            elif p.get("type") == "message" and p.get("role") == "assistant":
                blocks = [str(b.get("text") or "") for b in p.get("content") or []
                          if isinstance(b, dict) and b.get("type") == "output_text"]
        else:
            if bool(row.get("isSidechain")) != sidechain:
                continue
            content = (row.get("message") or {}).get("content") if isinstance(row.get("message"), dict) else None
            for b in content if isinstance(content, list) else []:
                if not isinstance(b, dict):
                    continue
                if row.get("type") == "assistant" and b.get("type") == "text":
                    blocks.append(str(b.get("text") or ""))
                elif row.get("type") == "assistant" and b.get("type") == "tool_use":
                    tools[str(b.get("id") or "")] = str(b.get("name") or "")
                    for t in texts:
                        t["tool_followed"] = True
                    if blocks:  # text and the call it introduces in one row
                        texts.append({"text": "\n\n".join(blocks), "ts": row.get("timestamp"),
                                      "id": f"{row.get('uuid') or i}:a", "tool_followed": True})
                        blocks = []
                elif row.get("type") == "user" and b.get("type") == "tool_result" and b.get("is_error"):
                    said = b.get("content")
                    if isinstance(said, list):
                        said = "\n".join(str(x.get("text") or "") for x in said if isinstance(x, dict))
                    found = _refusal(row, str(said or ""))
                    if found and b.get("tool_use_id"):
                        call_id = str(b["tool_use_id"])
                        refused[call_id] = {"text": str(said or ""), "by": found[0], "basis": found[1],
                                            "ts": row.get("timestamp"), "tool": tools.get(call_id)}
        text = "\n\n".join(x.strip() for x in blocks if x.strip())
        if text:
            texts.append({"text": text, "ts": row.get("timestamp"), "id": str(row.get("uuid") or ""),
                          "tool_followed": False})
    return texts, refused


def clean_text(text: str, limit: int = _TEXT_LIMIT) -> str:
    """Scrub, then cut: cutting first can leave half a secret no pattern matches."""
    from prismor.runtime.cloaking.patterns import all_patterns
    from prismor.runtime.enterprise.telemetry import _compile_scrubbers, scrub
    from prismor.runtime.store import _recloak_event
    out = scrub(_recloak_event({"t": text})["t"], _compile_scrubbers(all_patterns()))[:limit]
    while len(json.dumps(out, ensure_ascii=False)) > _JSON_LIMIT:
        out = out[:len(out) * 3 // 4]
    return out


def follow_transcript(engine: Any, *, agent: str, payload: Dict[str, Any], where: Dict[str, Any],
                      final: Optional[str] = None, turn_over: bool = False, mark_only: bool = False,
                      transcript: str = "", sidechain: bool = False) -> None:
    """Record what the transcript gained since the last hook: the model's text
    between tool calls, and calls that were refused after Prismor saw them.

    ``turn_over``: text with no tool call after it is the reply, which the stop
    hook records itself. ``mark_only``: a new session's history is not ours."""
    transcript = transcript or str(payload.get("transcript_path") or "")
    if agent not in ("claude", "codex") or not transcript:
        return
    sid = where["session_id"]
    try:
        rows, final_digest = _rows_since(sid, agent, transcript, mark_only=mark_only, final=final)
    except (OSError, ValueError):
        return
    if not rows:
        return
    from prismor.runtime.replies import _digest
    texts, refused = _parse(agent, rows, sidechain)
    if _full_capture():
        for t in texts[-_MAX_TEXTS:]:
            if (turn_over and not t["tool_followed"]) or _digest(t["text"]) == final_digest:
                continue
            # The transcript row's own id, so a row read twice is one event.
            event_id = "evt_" + hashlib.sha256(
                f"{sid}|{t['id'] or _digest(t['text'])}|{t['ts']}".encode()).hexdigest()[:32]
            emit(engine, kind=capture.INTERIM, title="Assistant message between tool calls",
                 occurred_at=t["ts"] or None, response=clean_text(t["text"]), event_id=event_id,
                 call={"subagent_id": payload.get("agent_id"), "subagent_type": payload.get("agent_type")}
                 if sidechain else None, **where)
    if refused:
        asked = {ask["key"]: ask for ask in _take_asks(sid, lambda k: k in refused)}
        for call_id, r in refused.items():
            ask = asked.get(call_id)
            # An unflagged allow only reaches the console under full capture;
            # so does the news that it never ran.
            if ask is None and not _full_capture():
                continue
            # "refused", not "denied": Prismor said yes to this one, and a
            # console must not count it as something Prismor stopped.
            outcome(engine, decision="denied" if ask else "refused", by=r["by"], basis=r["basis"], rule=(ask or {}).get("rule"),
                    call=ask or {"tool_use_id": call_id, "tool_name": r["tool"],
                                 "subagent_id": payload.get("agent_id") if sidechain else None,
                                 "subagent_type": payload.get("agent_type") if sidechain else None},
                    title="" if ask else "Refused after Prismor allowed it",
                    occurred_at=r["ts"] or None, response=clean_text(r["text"], 2000),
                    # From the call's id, so a row read twice is one event.
                    event_id="evt_" + hashlib.sha256(f"{sid}|refused|{call_id}".encode()).hexdigest()[:32],
                    **where)


def _time_to_spare() -> bool:
    """Reading a transcript must never push a hook past its watchdog, which
    would refuse a call the policy allowed. What is skipped is read next time."""
    from prismor.runtime.hook_failclosed import time_left
    left = time_left()
    return left is None or left > 3


# ── entry points for hook-dispatch ──────────────────────────────────────────

def after_decision(decision: Any, *, agent: str, payload: Dict[str, Any], event: Dict[str, Any],
                   hook_event: str, workspace: Path, session_id: str, claimed: bool) -> None:
    """Once per screened hook call, after the verdict is final. Never raises."""
    engine = decision.engine
    if engine is None or not getattr(engine, "extended_capture", False):
        return
    cap = decision.capture or {}
    where = {"workspace": workspace, "agent": agent, "session_id": session_id, "subject": decision.subject}
    try:
        call = call_of(agent, workspace, payload, event)
        if not claimed:
            # The first hook to see the call records it; this one says only what
            # it decided. An unflagged allow rides with full capture, like any.
            # Pre-execution only: after the call there is nothing left to decide,
            # and the rules that match it again would read as a second finding.
            if cap.get("check_phase") == "pre" and (cap.get("decision") != "allowed" or _full_capture()):
                emit(engine, kind=capture.SIBLING, title=f"Second Prismor hook on this call: {cap['decision']}",
                     call=call, cap=cap, **where)
        elif hook_event == "PostToolUse":
            for ask in _take_asks(session_id, lambda k: k == call["key"]):
                outcome(engine, decision="approved", by="user", basis="executed",
                        rule=ask.get("rule"), call=ask, **where)
        elif hook_event in ("PreToolUse", "UserPromptSubmit") and _time_to_spare():
            new_turn = hook_event == "UserPromptSubmit"
            follow_transcript(engine, agent=agent, payload=payload, where=where, mark_only=new_turn)
            if new_turn:
                _close_unanswered(engine, where)
        if cap.get("decision") == "ask" and cap.get("decision_basis") != "local_approval":
            note_ask(session_id, call, cap.get("decision_rule_id"))
    except Exception:
        pass


def after_failure(decision: Any, *, agent: str, payload: Dict[str, Any], event: Dict[str, Any],
                  workspace: Path, session_id: str) -> None:
    """The call failed. A declined dialog is not a failure of the command."""
    engine = decision.engine
    if engine is None or not getattr(engine, "extended_capture", False):
        return
    try:
        call = call_of(agent, workspace, payload, event)
        error = str(payload.get("error") or "")
        declined = any(error.startswith(m) for m in _REJECTED)
        for ask in _take_asks(session_id, lambda k: k == call["key"]):
            outcome(engine, decision="denied" if declined else "approved", by="user",
                    basis="rejected" if declined else "executed", rule=ask.get("rule"), call=ask,
                    workspace=workspace, agent=agent, session_id=session_id, subject=decision.subject)
    except Exception:
        pass


def _close_unanswered(engine: Any, where: Dict[str, Any]) -> None:
    """The turn is over and an asked call never ran: it did not go ahead, but
    nothing says a person refused it (headless runs refuse on their own)."""
    for ask in _take_asks(where["session_id"], lambda _k: True):
        outcome(engine, decision="denied", by=None, basis="not_run", rule=ask.get("rule"), call=ask, **where)


def turn_ended(decision: Any, *, agent: str, payload: Dict[str, Any], workspace: Path, session_id: str,
               subagent: bool = False) -> None:
    """Stop / StopFailure, or SubagentStop with the subagent's own transcript."""
    engine = getattr(decision, "engine", None)
    if engine is None or not getattr(engine, "extended_capture", False):
        return
    where = {"workspace": workspace, "agent": agent, "session_id": session_id, "subject": decision.subject}
    try:
        transcript = str(payload.get("agent_transcript_path") or "") if subagent else ""
        if subagent and not transcript:
            return
        follow_transcript(engine, agent=agent, payload=payload, where=where, transcript=transcript,
                          final=str(payload.get("last_assistant_message") or ""), turn_over=True,
                          sidechain=subagent and agent == "claude")
        if not subagent:
            _close_unanswered(engine, where)
    except Exception:
        pass
