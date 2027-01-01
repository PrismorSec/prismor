"""`prismor explain [session]`: why calls were blocked.

With no session, the last call Prismor blocked. With one, re-run its recorded
events and show each step.

For one flagged event (or every event with a recorded finding) it prints the
command as stored, whether Prismor's cloak wrapper is still on it and what
unwrapping gives now, which rules match today and why, and the shell this
machine runs hooks under. Read-only: nothing is recorded or sent.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional


# Checks made once the call had run, or when an agent finished: a finding there
# stopped no call, whatever its action says.
_TOO_LATE = {"PostToolUse", "PostToolUseFailure", "postToolUse", "AfterTool", "afterShellExecution",
             "afterMCPExecution", "afterFileEdit", "Stop", "SubagentStop", "stop", "subagentStop", "SessionEnd"}


def _hook_block(title: str, severity: str, evidence: str, call: Dict[str, Any]) -> Dict[str, Any]:
    """A step for a call a bash cloak hook stopped. It never became an event,
    so there is nothing to run again: what the hook wrote down is all there is."""
    step: Dict[str, Any] = {"index": None, "type": "stopped before it ran", "tool": call.get("tool"),
                            "ts": call.get("ts"), "now": [], "rules_matched": [],
                            "recorded": [{"title": title, "severity": severity, "evidence": evidence}]}
    step.update({k: call[k] for k in ("command", "cause") if call.get(k)})
    return step


def explain_last(workspace: Path) -> Dict[str, Any]:
    """The newest blocked call in ``workspace``, or on this machine if it has none."""
    from prismor.runtime import store
    from prismor.runtime.cloaking import ledger
    from prismor.runtime.enterprise.heartbeat import shell_info

    here = store.canonical_workspace_path(workspace)
    con = store._connect_ro(store.initialize_database(workspace))
    found: List[Dict[str, Any]] = []
    where: Dict[str, str] = {}
    if con is not None:
        try:
            for scope in (" WHERE workspace_path = ?", ""):
                # ponytail: the 50 newest sessions; findings hold no time to sort all of them by.
                recent = con.execute(
                    f"SELECT session_id, workspace_path FROM sessions{scope} ORDER BY updated_at DESC LIMIT 50",  # nosec B608 - fixed text
                    (here,) if scope else ()).fetchall()
                for sid, folder in recent:
                    where[sid] = folder or ""
                    for idx, title, severity, evidence, enr in con.execute(
                            "SELECT f.event_index, f.title, f.severity, f.evidence, f.enrichment_json "
                            "FROM findings f WHERE f.session_id = ? AND json_valid(f.enrichment_json) "
                            "AND json_extract(f.enrichment_json, '$.mode') = 'enforce' "
                            "AND json_extract(f.enrichment_json, '$.action') = 'block' "
                            "AND NOT COALESCE(json_extract(f.enrichment_json, '$.contextInert'), 0)", (sid,)).fetchall():
                        call = json.loads(enr).get("call") or {}
                        ts = call.get("ts")
                        if idx is None:
                            continue
                        if idx >= 0:
                            row = con.execute("SELECT ts, agent_event, type FROM events WHERE session_id = ? ORDER BY id LIMIT 1 OFFSET ?",
                                              (sid, idx)).fetchone()
                            late = row and (row[1] in _TOO_LATE or str(row[2]).endswith("_stop"))
                            ts = row[0] if row and not late else None
                        if ts:   # none: a hook block stored before the time was kept
                            found.append({"ts": ts, "session": sid, "index": idx,
                                          "step": _hook_block(title, severity, evidence, call) if idx < 0 else None})
                if found:
                    break
        finally:
            con.close()
    # A block right at the end of a session waits in the ledger for the next call.
    for rec in ledger.pending():
        sid = str(rec.get("session_id") or "")
        if rec["action"] == "blocked" and (not found or where.get(sid) == here):
            f = ledger.to_finding(rec)
            found.append({"ts": rec.get("ts") or "", "session": sid, "index": -1,
                          "step": _hook_block(f["title"], f["severity"], str(rec.get("reason") or ""), rec)})
    if not found:
        raise LookupError("no blocked call in the local store")
    last = max(found, key=lambda x: store._epoch_of(x["ts"]) or 0)
    if last["step"] is None:
        info = explain(workspace, last["session"], last["index"])
        info["events"][0]["ts"] = last["ts"]
    else:
        info = {"session": last["session"], "shell": shell_info(), "events": [last["step"]]}
    return {**info, "workspace": where.get(last["session"], "")}


def explain(workspace: Path, session_id: str, event: Optional[int] = None) -> Dict[str, Any]:
    from prismor.runtime.store import get_session
    from prismor.runtime.policy_engine import PolicyEngine
    from prismor.runtime.unblock import matched_text
    from prismor.runtime.cloaking.runtime import _DECLOAK_TAIL_RE, unwrap_decloak
    from prismor.runtime.enterprise.heartbeat import shell_info

    session = get_session(workspace, session_id)
    if session is None:
        raise LookupError(f"no session {session_id} in the local store")
    events = session["events"]
    recorded: Dict[int, List[Dict[str, Any]]] = {}
    for f in session["findings"]:
        if f.get("eventIndex") is not None:
            recorded.setdefault(int(f["eventIndex"]), []).append(f)
    # -1: stopped by a bash cloak hook, so there is no event to run again.
    by_hook = [_hook_block(f["title"], f["severity"], f["evidence"], (f.get("enrichment") or {}).get("call") or {})
               for f in recorded.pop(-1, [])] if event is None else []
    indices = [event] if event is not None else sorted(recorded)
    engine = PolicyEngine(workspace=workspace)
    out: List[Dict[str, Any]] = []
    for i in indices:
        if not 0 <= i < len(events):
            raise LookupError(f"session {session_id} has no event {i} ({len(events)} events)")
        raw = dict(events[i]["raw"])
        step: Dict[str, Any] = {"index": i, "type": raw.get("type"), "tool": raw.get("tool_name")}
        cmd = raw.get("command")
        if isinstance(cmd, str) and cmd:
            unwrapped = unwrap_decloak(cmd)
            step["command"] = cmd
            step["cloak_wrapper"] = (
                "none" if not _DECLOAK_TAIL_RE.search(cmd)
                else "unwraps now" if unwrapped != cmd else "does not unwrap"
            )
            raw["command"] = unwrapped
        trace: List[Dict[str, Any]] = []
        now = engine.evaluate(raw, i, session_id, trace=trace)
        step["recorded"] = [{"title": f["title"], "severity": f["severity"], "evidence": f["evidence"]}
                            for f in recorded.get(i, [])]
        step["now"] = [{k: f.get(k) for k in ("ruleId", "action", "severity", "title", "evidence", "guidance")
                        if f.get(k) is not None} for f in now]
        for shown, f in zip(step["now"], now):
            words = matched_text(f, str(raw.get("command") or ""))
            if words:
                shown["matched"] = words
        step["rules_matched"] = trace
        out.append(step)
    return {"session": session_id, "shell": shell_info(), "events": out + by_hook}


def _one_line(text: Any, limit: int = 300) -> str:
    t = " ".join(str(text or "").split())
    return t if len(t) <= limit else t[:limit] + "..."


def format_explain(info: Dict[str, Any]) -> str:
    sh = info["shell"]
    lines = [f"session {info['session']}  (this machine: bash {sh.get('bash') or '?'}, locale {sh.get('locale')})"]
    if info.get("workspace"):
        lines.append(f"  folder: {info['workspace']}")
    if not info["events"]:
        lines.append("  no recorded findings; pass --event N to explain one event")
    for ev in info["events"]:
        at = f" at {ev['ts']}" if ev.get("ts") else ""
        lines.append("\n" + " ".join(x for x in ("" if ev["index"] is None else f"#{ev['index']}",
                                                 ev.get("tool") if ev["index"] is None else ev.get("type"),
                                                 ev.get("type") if ev["index"] is None else ev.get("tool")) if x) + at)
        if "command" in ev:
            lines.append(f"  command:  {_one_line(ev['command'])}")
        elif ev["index"] is None:
            lines.append("  command:  not recorded")
        if ev.get("cause"):
            lines.append(f"  stopped at: {_one_line(ev['cause'])}")
            lines.append("            Prismor can't tell what this stands for before the command runs, so it "
                         "assumed the worst. If the command never touches an env file, this was a false alarm.")
        if "cloak_wrapper" in ev:
            lines.append(f"  cloak wrapper: {ev['cloak_wrapper']}")
        for f in ev["recorded"]:
            lines.append(f"  recorded: {f['severity']} {f['title']}  evidence: {_one_line(f['evidence'])}")
        for f in ev["now"]:
            lines.append(f"  now:      {f.get('action')} by {f.get('ruleId')}: {f.get('title')}")
            if f.get("evidence"):
                lines.append(f"            matched: {_one_line(f['evidence'])}")
            if f.get("matched"):
                lines.append(f"            on the words: {f['matched']}")
            if f.get("guidance"):
                lines.append(f"            why: {f['guidance']}")
        if not ev["now"] and ev["index"] is not None:
            lines.append("  now:      no finding (allowed)")
        for t in ev["rules_matched"]:
            state = "fired" if t.get("fired") else f"did not fire ({t.get('suppressed_by') or 'when false'})"
            lines.append(f"  rule {t['rule_id']}: {state}, mode {t.get('mode')}")
    return "\n".join(lines)
