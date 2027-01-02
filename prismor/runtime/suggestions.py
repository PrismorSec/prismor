"""The dashboard's Get started page: each agent's switch, and what to turn on
first, drawn from the sessions already on this computer.

Two rules hold for everything here:

* A suggestion only ever adds a limit. Past sessions may contain an attack, so
  "you did this before" is never a reason to allow something.
* This module only reads. Turning a suggestion on goes through the routes that
  already write (/api/agents, /api/decisions, /api/vault), which agents are
  kept away from by the prismor-self-edit rule.
"""
from __future__ import annotations

import re
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

DAYS = 90
#: A laptop can hold gigabytes of transcripts, hours of replay. The newest
#: sessions say the most about how someone works now, so read those and stop.
# ponytail: full rule replay at ~25 ms CPU a call, so a heavy user gets days, not
# months. Reading what the hook already recorded in prismor.db would reach further.
MAX_CALLS = 20_000
MAX_CPU_SECONDS = 60.0  # roughly 5,000 calls; a busy machine takes longer to spend it
MAX_SECONDS = 240.0
MAX_PER_SESSION = 1_000  # one very long session must not be the whole sample
#: "Never used" means little until there is enough history to have used it.
ENOUGH_CALLS = 500
MAX_ASKS = 4
MAX_SAMPLES = 3

#: Rule -> what the person is asked about. Offered only when the rule matched
#: rarely enough (at most about once per active day) that being asked is no chore.
#: No safety-floor rules: those block, and cannot be set to ask.
ASK = {
    "nudge-git-force-push": "a force push",
    "git-push-protected-branch": "a push straight to main",
    "git-reset-hard": "discarding changes with git reset --hard",
    "npm-publish": "publishing an npm package",
    "gh-remote-mutation": "merging a pull request, running a workflow or publishing a release",
    "cloud-cli-mutation": "changing AWS, Google Cloud or Azure resources",
    "kubectl-cluster-change": "changing a Kubernetes cluster",
    "helm-release-change": "changing a Helm release",
    "iac-destroy": "tearing down infrastructure",
    "datastore-destroy": "dropping a whole database",
    "sudo-command": "running anything with sudo",
}
#: Offered as a refusal when the history never used them at all.
NEVER = {
    "sudo-command": "sudo",
    "datastore-destroy": "dropping a whole database",
}


# ── agent switches ───────────────────────────────────────────────────────────

def agent_states(workspace: Path, agent_ids: Optional[List[str]] = None, engine: Any = None) -> Dict[str, Dict[str, Any]]:
    """{agent id: {state, base, lockedBy, hookScope}} for agents whose calls Prismor sees here.

    ``state`` is what happens to a call now: "watch", "block" or "stop";
    ``base`` is the same without a stop, so what lifting one returns to.
    ``lockedBy`` names what keeps this page from switching between Watch and
    Block: "org" (signed policy) or "hook" (the hook itself was installed with
    enforce). "org-stop" is the org's own kill switch, which nothing here lifts.
    Mirrors the order evaluate_tool_call resolves these in. Reads config files
    only, so the header chip can afford it.
    """
    from prismor.runtime import hooks
    from prismor.runtime.agents import resolve_agent_control
    from prismor.runtime.enterprise import identity
    from prismor.runtime.hook_dispatch import _global_hook_yields

    org = getattr(engine, "agent_controls", None)
    enrolled = identity.is_enrolled()
    out: Dict[str, Dict[str, Any]] = {}
    for agent in agent_ids if agent_ids is not None else hooks._SUPPORTED_AGENTS:
        modes = {scope: hooks.hook_mode(agent, scope, workspace) for scope in ("project", "global", "system")
                 if hooks.hook_installed(agent, scope, workspace)}
        if not modes and agent_ids is None:
            continue
        if "project" in modes and _global_hook_yields(agent, {"cwd": str(workspace)}, None):
            modes = {"project": modes["project"]}  # the other hooks step aside in this folder
        ctrl = resolve_agent_control(agent, workspace, org)
        blocking_hook = next((s for s, m in modes.items() if m in ("enforce", "mixed")), "")
        base, locked = "watch", None
        if ctrl.org_mode:
            base, locked = "block" if ctrl.org_mode == "enforce" else "watch", "org"
        elif enrolled:
            base, locked = "block", "org"  # the org's rules decide, whatever the local hook says
        elif blocking_hook:
            base, locked = "block", "hook"
        elif ctrl.mode == "enforce":
            base = "block"
        if ctrl.disabled_by in ("org", "both"):
            locked = "org-stop"
        out[agent] = {"state": base if ctrl.enabled else "stop", "base": base, "lockedBy": locked,
                      "hookScope": blocking_hook}
    return out


def switches(workspace: Path, engine: Any = None) -> List[Dict[str, Any]]:
    """Every agent found on this computer, with its switch when it has hooks."""
    from prismor.runtime import discover, hooks

    found = [a for a in discover.discover_agents(workspace) if a.coverable]
    states = agent_states(workspace, [a.id for a in found if a.managed], engine)
    rows = []
    for a in found:
        row = {"id": a.id, "name": a.name, "covered": a.managed, "state": "", "lockedBy": None, **states.get(a.id, {})}
        if a.managed and a.id == "codex" and hooks.codex_hook_trust(workspace)["status"] == "untrusted":
            row["note"] = "Open codex once and accept its hook prompt. Until then it runs without Prismor."
        rows.append(row)
    rows.sort(key=lambda r: (not r["covered"], r["name"].lower()))
    return rows


# ── reading past sessions ────────────────────────────────────────────────────

class Scan:
    """One read of the recent sessions, and what it counted."""

    def __init__(self, workspace: Path):
        self.workspace = workspace
        self.status = "reading"       # reading | done | failed
        self.sessions = self.total = self.calls = 0
        self.agents: Counter = Counter()
        self.days: set = set()
        self.oldest = ""
        self.stopped = self.asked = 0   # what Block would have done
        self.hits: Counter = Counter()  # ASK / NEVER rule -> calls
        self.samples: Dict[str, List[Dict[str, str]]] = defaultdict(list)
        self.thread = threading.Thread(target=self._run, daemon=True, name="prismor-suggestions")

    def _run(self) -> None:
        try:
            self._read()
            self.status = "done"
        except Exception as exc:  # the page falls back to what needs no history
            import sys
            sys.stderr.write(f"[prismor] reading past sessions failed: {type(exc).__name__}: {exc}\n")
            self.status = "failed"

    def _read(self) -> None:
        from prismor.runtime.hooks import legacy_should_block, normalize_payload, should_block
        from prismor.runtime.policy_engine import PolicyEngine
        from prismor.runtime.transcripts import driver
        from prismor.runtime.transcripts.adapters import get_adapters

        options = driver.SweepOptions(workspace=self.workspace, repo_root=self.workspace,
                                      since_days=DAYS, persist=False, retain_events=True)
        cutoff = time.time() - DAYS * 86400
        found = sorted(((s.mtime, a, s) for a in get_adapters() for s in a.discover() if s.mtime >= cutoff),
                       key=lambda x: -x[0])
        self.total = len(found)

        engine = PolicyEngine(workspace=self.workspace)
        legacy = engine.is_legacy_policy
        engine.semantic_guard_config = {}  # no model calls over someone's whole history
        # Only the rules this page counts: most of a replay's time goes on the others.
        engine.rules = [r for r in engine.rules if r.id in ASK or engine._resolve_mode(r) == "enforce"
                        or (legacy and r.category in engine.block_categories)]
        # A script on disk today is not the one that ran back then.
        engine._scan_invoked_script_contents = lambda *a, **k: []
        # Screening sites looks names up in DNS: reading history must not contact
        # a site an old command named.
        engine.egress.enabled = False

        def verdict(hits, event):
            return should_block(hits, event) or (
                legacy_should_block(hits, event, engine.block_categories) if legacy else None)

        started, cpu = time.monotonic(), time.thread_time()
        replay_ids: List[str] = []
        try:
            for _, adapter, session in found:
                if (time.thread_time() - cpu > MAX_CPU_SECONDS or time.monotonic() - started > MAX_SECONDS
                        or self.calls >= MAX_CALLS):
                    break
                result, _ = driver._replay_session(
                    adapter=adapter, session=session, engine=engine, options=options,
                    budget=MAX_PER_SESSION, normalize_payload=normalize_payload,
                    should_block=verdict, persist=False)
                self.sessions += 1
                if result is not None:
                    replay_ids.append(result.replay_session_id)
                    self._count(result)
        finally:
            driver._cleanup_taint(self.workspace, replay_ids)

    def _count(self, result: Any) -> None:
        calls = [e for e in result.events if e.get("type") != "prompt"]
        self.calls += len(calls)
        self.agents[result.label] += len(calls)
        days = {str(e.get("ts") or "")[:10] for e in calls} - {""}
        self.days |= days
        self.oldest = min([d for d in (self.oldest, *days) if d], default="")
        for hit in result.would_block:
            event = result.events[hit["eventIndex"]]
            action = str(hit.get("action") or "block")
            if event.get("type") == "prompt" or action == "modify":
                continue
            if action in ("step_up", "defer"):
                self.asked += 1
            else:
                self.stopped += 1
                self._sample("block", event, result.label, str(hit.get("title") or ""))
        seen = set()
        for f in result.findings:
            rule, index = f.get("ruleId"), f.get("eventIndex")
            if rule not in ASK or f.get("contextInert") or (rule, index) in seen:
                continue
            seen.add((rule, index))
            self.hits[rule] += 1
            self._sample(rule, result.events[index], result.label)

    def _sample(self, key: str, event: Dict[str, Any], agent: str, why: str = "") -> None:
        """Keep a few real calls per suggestion, newest sessions first."""
        rows = self.samples[key]
        if len(rows) >= MAX_SAMPLES:
            return
        from prismor.runtime.store import _recloak_event
        text = event.get("command") or event.get("path") or event.get("url") or event.get("tool_name") or ""
        # Mask first, cut second: a cut can leave half a key that no longer looks like one.
        text = " ".join(str(_recloak_event({"text": str(text)})["text"]).split())
        row = {"text": text if len(text) <= 160 else text[:159] + "…", "agent": agent,
               "when": str(event.get("ts") or ""), "why": why}
        if text and row["text"] not in {r["text"] for r in rows}:
            rows.append(row)

    def progress(self) -> Dict[str, Any]:
        return {"status": self.status, "sessions": self.sessions, "total": self.total, "calls": self.calls,
                "oldest": self.oldest, "agents": [a for a, _ in self.agents.most_common()]}


_scans: Dict[str, Scan] = {}
_lock = threading.Lock()


def scan(workspace: Path, *, fresh: bool = False) -> Scan:
    """This workspace's scan, started on first use. Kept in memory only: it
    holds commands from past sessions."""
    with _lock:
        found = _scans.get(str(workspace))
        if found is None or (fresh and found.status != "reading"):
            found = _scans[str(workspace)] = Scan(workspace)
            found.thread.start()
        return found


# ── the project's .env ───────────────────────────────────────────────────────

_ENV_FILE = re.compile(r"^\.env(\.(?!example|sample|template|dist|defaults?|test)[\w-]+)*$", re.IGNORECASE)


def env_secrets(workspace: Path) -> Dict[str, str]:
    """Names -> values in the project's .env files that look like credentials and
    are not in the vault yet. Read line by line: one ``KEY=`` left blank must not
    hide the rest. A name the vault already holds is left alone, so nothing here
    can replace a value someone stored."""
    from prismor.runtime.cloaking import secrets_store
    from prismor.runtime.scanner import _looks_like_hardcoded_secret
    out: Dict[str, str] = {}
    try:
        files = sorted(p for p in workspace.iterdir() if _ENV_FILE.match(p.name) and p.is_file())
    except OSError:
        return out
    for path in files:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            continue
        for number, line in enumerate(lines, 1):
            try:
                item = secrets_store._parse_env_line(line, number)
                if item and item[0] not in out and _looks_like_hardcoded_secret(*item) \
                        and not secrets_store.is_registered(item[0]):
                    out[item[0]] = item[1]
            except (ValueError, UnicodeError):
                continue
    return out


def import_env(workspace: Path) -> List[str]:
    """Put those values in the vault. Returns the names added, never a value."""
    from prismor.runtime.cloaking import secrets_store
    added = []
    for name, value in env_secrets(workspace).items():
        try:
            secrets_store.add_secret(name, value)
        except ValueError:
            continue
        added.append(name)
    return added


def _cloak_on(workspace: Path) -> bool:
    from prismor.runtime.cloaking import installer
    return any(installer.status(workspace=workspace, scope=s)["installed"] for s in ("project", "user"))


# ── suggestions ──────────────────────────────────────────────────────────────

def _times(n: int) -> str:
    return "once" if n == 1 else "twice" if n == 2 else f"{n:,} times"


def suggest(workspace: Path, rows: List[Dict[str, Any]], found: Scan, *, managed: bool = False) -> List[Dict[str, Any]]:
    """Ranked suggestions. ``rows`` is what `switches` returned."""
    from prismor.runtime import decisions

    out: List[Dict[str, Any]] = []
    done = found.status == "done" and found.calls > 0

    watching = [a for a in rows if a["covered"] and a["state"] == "watch" and not a["lockedBy"]]
    if watching:
        cost = ""
        if done:
            cost = (f"Would have stopped {found.stopped:,} of your last {found.calls:,} calls"
                    + (f" and asked you about {found.asked:,}" if found.asked else "") + ".")
        out.append({
            "id": "block", "kind": "agents", "agents": [{"id": a["id"], "name": a["name"]} for a in watching],
            "title": "Stop destructive commands and leaked secrets",
            "detail": "Switches " + _join([a["name"] for a in watching]) + " from Watch to Block.",
            "cost": cost, "samples": found.samples.get("block", []) if done else [],
        })

    # Cloaking runs through Claude Code's hooks; without them the vault would
    # hold the values and nothing would hide them.
    names = sorted(env_secrets(workspace)) if _cloak_on(workspace) else []
    if names:
        out.append({
            "id": "env", "kind": "env", "names": names,
            "title": f"Hide the {len(names)} key{'s' if len(names) != 1 else ''} in {workspace.name}'s .env files"
                     if len(names) != 1 else f"Hide the key in {workspace.name}'s .env files",
            "detail": "Claude Code uses each key by name and never sees its value. The files stay as they are.",
            "cost": "", "samples": [],
        })

    if managed:
        return out  # an ask would be ignored here: the org's policy decides

    decided: Dict[str, Dict[str, Any]] = {}
    for d in decisions.list_all():
        if d.get("target") == "rule" and not d.get("pattern") and d.get("scope") in ("device", "workspace"):
            decided.setdefault(str(d.get("ruleId")), d)

    def rule(rule_id: str, action: str, title: str, detail: str, cost: str) -> None:
        mine = decided.get(rule_id)
        if mine and (mine.get("action") != action or mine.get("scope") != "device"):
            return  # already settled another way
        out.append({"id": f"{action}:{rule_id}", "kind": "rule", "ruleId": rule_id, "action": action,
                    "title": title, "detail": detail, "cost": cost,
                    "samples": found.samples.get(rule_id, []), "decisionId": mine["id"] if mine else None})

    if done:
        limit = max(3, len(found.days))
        rare = sorted((n, r) for r, n in found.hits.items() if n <= limit)
        for n, rule_id in rare[:MAX_ASKS]:
            rule(rule_id, "ask", f"Ask me before {ASK[rule_id]}", "Covers every agent.",
                 f"Would have asked you {_times(n)}.")
        if found.calls >= ENOUGH_CALLS:
            for rule_id, what in NEVER.items():
                if not found.hits[rule_id]:
                    rule(rule_id, "deny", f"Block {what}", "Covers every agent.",
                         f"Your agents never used it in {found.calls:,} calls.")
    return out


def _join(names: List[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def payload(workspace: Path, *, fresh: bool = False) -> Dict[str, Any]:
    """What GET /api/get-started returns."""
    from prismor.runtime.policy_engine import PolicyEngine
    from prismor.runtime.store import is_policy_editable
    managed = not is_policy_editable(workspace)["editable"]
    rows = switches(workspace, PolicyEngine(workspace=workspace))
    found = scan(workspace, fresh=fresh)
    from prismor.runtime import proxy_connect
    from prismor.runtime.security_skills import status
    return {"workspace": workspace.name, "managed": managed, "agents": rows, "scan": found.progress(),
            "suggestions": suggest(workspace, rows, found, managed=managed), "skills": status(rows),
            "proxy": proxy_connect.rows()}
