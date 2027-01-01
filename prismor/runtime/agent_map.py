"""The agents of one session: who started whom, and what they said to each other.

Read off the local event log, which keeps each hook payload whole, so a launch
names the agent it started and a message says whether it was delivered.

ponytail: messages are Claude Code's. Codex encrypts its agent messages, so its
subagents show as cards with their report and nothing in between.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

_TEXT = 4000        # characters kept of one message
_RUNNING_S = 600    # no finish on record, but heard from this recently
_NOTE = re.compile(r"<task-notification>\s*<task-id>([^<]+)</task-id>(.*?)(?:</task-notification>|\Z)", re.S)
_RESULT = re.compile(r"<result>(.*?)(?:</result>|\Z)", re.S)
_STATUS = re.compile(r"<status>([^<]*)")
_PEER = re.compile(r'<cross-session-message\s+from="([^"]+)"(?:\s+from-name="([^"]*)")?[^>]*>(.*?)(?:</cross-session-message>|\Z)', re.S)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _str(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _delivery(result: Dict[str, Any]) -> str:
    if result.get("success") is False:
        return "failed"
    if result.get("queuedForAgent"):
        return "queued"
    if result.get("resumedAgentId") or result.get("revivedAgentId"):
        return "woken"
    return "sent" if result.get("success") is True else "unknown"


def build(events: List[Dict[str, Any]], now: Optional[datetime] = None) -> Dict[str, Any]:
    """``events``: ``{"ts", "phase", "raw"}`` of one session, oldest first."""
    from prismor.runtime.attribution import coordinator_relay

    agents: Dict[str, Dict[str, Any]] = {}
    launches: Dict[str, Dict[str, Any]] = {}
    sends: Dict[str, Dict[str, Any]] = {}
    calls: Dict[str, set] = {}
    messages: List[Dict[str, Any]] = []
    notes: Dict[str, List[Dict[str, str]]] = {}
    outside: Dict[str, str] = {}
    handed_back = set()
    main = {"start": "", "end": ""}

    def say(ts: str, sender: str, to: str, text: str, state: str, call: str = "") -> None:
        messages.append({"ts": ts, "from": sender, "to": to, "text": text[:_TEXT], "state": state, "call": call})

    for n, ev in enumerate(events):
        raw, ts, after = _dict(ev.get("raw")), str(ev.get("ts") or ""), str(ev.get("phase") or "").startswith("PostToolUse")
        meta = _dict(raw.get("metadata"))
        hook = _dict(meta.get("raw"))
        kind, tool = raw.get("type"), meta.get("tool_name") or hook.get("tool_name")
        who = _str(meta.get("subagent_id")) or _str(hook.get("agent_id")) or "main"
        call = _str(hook.get("tool_use_id")) or f"row{n}"
        given, result = _dict(hook.get("tool_input")), _dict(hook.get("tool_response"))
        if who == "main":
            seen = main
        else:
            seen = agents.setdefault(who, {"id": who, "name": "", "type": "", "start": ts, "end": ts, "ended": False})
            # A launch row's type is the agent being started, not the caller's.
            if kind != "subagent_spawn" and not seen["type"]:
                seen["type"] = _str(meta.get("subagent_type")) or _str(hook.get("agent_type"))
            seen["ended"] = kind == "subagent_stop"
        seen["start"], seen["end"] = seen["start"] or ts, ts
        if kind not in ("prompt", "subagent_stop", "assistant_response", "memory", "context"):
            calls.setdefault(who, set()).add(call)

        if kind == "subagent_spawn":
            launch = launches.setdefault(call, {"by": who, "ts": ts, "call": call, "agent": "", "done": False, "failed": False,
                                                "name": _str(given.get("description")) or _str(raw.get("description")),
                                                "alias": _str(given.get("name")), "type": _str(given.get("subagent_type")),
                                                "text": _str(given.get("prompt")) or _str(raw.get("prompt")), "report": ""})
            if after:
                launch["done"], launch["failed"] = True, ev["phase"] == "PostToolUseFailure"
                launch["agent"] = _str(result.get("agentId"))
                parts = result.get("content") if isinstance(result.get("content"), list) else []
                launch["report"] = (_str(_dict(result.get("handbackReport")).get("text"))
                                    or _str(_dict(parts[0]).get("text") if parts else ""))
        elif tool == "SendMessage":
            to = _str(given.get("to")) or _str(given.get("recipient"))
            if to:
                sent = sends.setdefault(call, {"ts": ts, "from": who, "to": to, "call": call, "result": {},
                                               "text": _str(given.get("message")) or _str(given.get("content"))})
                sent["result"] = result or sent["result"]
        elif tool == "SubagentHandback" and who != "main":
            text = _str(given.get("message"))
            if text and not after:
                say(ts, who, "", text, "reported", call)
                handed_back.add(who)
        elif kind == "subagent_stop" and who != "main":
            # The report it handed back comes again as the last thing it said.
            text = _str(raw.get("response"))
            agents[who]["name"] = agents[who]["name"] or _str(raw.get("description"))
            if text and who not in handed_back:
                say(ts, who, "", text, "reported")
            handed_back.discard(who)
        elif kind == "prompt" and who == "main":
            prompt = str(raw.get("prompt") or "")
            relay = coordinator_relay(prompt)
            if relay:       # it can quote the tags below
                sender = "outside:" + relay[0]["session"]
                outside[sender] = "Coordinator"
                say(ts, sender, "main", relay[1], "sent")
                continue
            for m in _NOTE.finditer(prompt):
                found = _RESULT.search(m[2])
                status = _STATUS.search(m[2])
                notes.setdefault(m[1].strip(), []).append({
                    "ts": ts, "text": found[1].strip() if found else "", "status": status[1].strip() if status else ""})
            for m in _PEER.finditer(prompt):
                outside["outside:" + m[1]] = _str(m[2]) or outside.get("outside:" + m[1], "")
                say(ts, "outside:" + m[1], "main", m[3].strip(), "sent")

    # A launch still running, or one an older agent did not name, is given the
    # next unclaimed agent of its type to appear after it.
    claimed = {x["agent"] for x in launches.values() if x["agent"]}
    for launch in launches.values():
        if launch["agent"] or launch["failed"]:
            continue
        for a in sorted(agents.values(), key=lambda a: a["start"]):
            if (a["id"] not in claimed and a["id"] != launch["by"] and a["start"] >= launch["ts"] and calls.get(a["id"])
                    and (not launch["type"] or not a["type"] or a["type"] == launch["type"])):
                launch["agent"] = a["id"]
                claimed.add(a["id"])
                break

    for launch in launches.values():
        ran = bool(launch["agent"])
        aid = launch["agent"] or "never:" + launch["call"]
        a = agents.setdefault(aid, {"id": aid, "name": "", "type": "", "start": launch["ts"], "end": launch["ts"], "ended": False})
        if "parent" in a:       # launched again under the same id: a resume
            continue
        a.update(parent=launch["by"], call=launch["call"], name=launch["name"] or a["name"], alias=launch["alias"],
                 type=a["type"] or launch["type"], start=launch["ts"], ran=ran)
        # The main agent waited for this one, and has its result.
        a["ended"] = a["ended"] or (launch["done"] and bool(launch["report"]))
        say(launch["ts"], launch["by"], aid, launch["text"], "started" if ran else "failed" if launch["failed"] else "never_ran", launch["call"])

    # Claude Code runs small helpers of its own: a finish and nothing else.
    shown = {i: a for i, a in agents.items() if "parent" in a or calls.get(i)}
    # Never loop, whatever the log says.
    for a in shown.values():
        parent = a.get("parent") or "main"
        a["parent"] = parent if parent in shown else "main"
    for i, a in shown.items():
        up, walked = a["parent"], {i}
        while up != "main" and up not in walked:
            walked.add(up)
            up = shown[up]["parent"]
        if up != "main":
            a["parent"] = "main"

    def find(name: str) -> str:
        if name == "main" or name in shown:
            return name
        if len(name) >= 6:
            for i in shown:
                if i.startswith(name) or name.startswith(i):
                    return i
        return next((i for i, a in shown.items() if name and name in (a.get("alias"), a["name"])), "")

    for s in sends.values():
        r = s["result"]
        ids = [_str(x) for x in (_dict(r.get("pin")).get("id"), r.get("resumedAgentId"), r.get("revivedAgentId"), s["to"])]
        to = next((f for f in (find(x) for x in ids if x) if f), "")
        if not to:
            to = "outside:" + s["to"]
            outside[to] = outside.get(to) or ("" if s["to"].startswith("local_") else s["to"])
        say(s["ts"], s["from"], to, s["text"], _delivery(r), s["call"])

    reported = {m["from"] for m in messages if m["state"] == "reported"}
    for i, a in shown.items():
        told = notes.get(i, [])
        if told and not re.search("complete", told[-1]["status"] or "complete", re.I):
            a["status"] = told[-1]["status"]
        if told:
            a["ended"] = a["ended"] or told[-1]["ts"] >= a["end"]
        if i in reported or not a.get("ran", True):
            continue
        found = [t for t in told if t["text"]] or [{"ts": a["end"], "text": x["report"]} for x in launches.values() if x["agent"] == i and x["report"]]
        for t in found:
            say(t["ts"], i, "", t["text"], "reported")

    clock = now or datetime.now(timezone.utc)

    def state(a: Dict[str, Any]) -> str:
        if not a.get("ran", True):
            return "never_ran"
        if a.get("status"):
            return a["status"]
        if a["ended"]:
            return "done"
        try:
            quiet = (clock - datetime.fromisoformat(a["end"].replace("Z", "+00:00"))).total_seconds()
        except (ValueError, TypeError):
            return "unknown"
        return "running" if quiet < _RUNNING_S else "unknown"

    out, said = [], set()
    for m in sorted(messages, key=lambda m: m["ts"]):
        if m["from"] != "main" and m["from"] not in shown and not m["from"].startswith("outside:"):
            continue
        m["to"] = m["to"] or shown[m["from"]]["parent"]
        # Hooks registered twice log a prompt or a finish twice.
        key = (m["from"], m["to"], m["text"], m["state"], m["call"])
        if key not in said:
            said.add(key)
            out.append(m)
    return {
        "main": {**main, "calls": len(calls.get("main", ()))},
        "agents": [{"id": a["id"], "parent": a["parent"], "name": a["name"] or a["type"] or "Subagent " + a["id"][:8],
                    "type": a["type"], "state": state(a), "calls": len(calls.get(a["id"], ())), "start": a["start"],
                    "end": a["end"], "call": a.get("call", "")}
                   for a in sorted(shown.values(), key=lambda a: a["start"])],
        "helpers": len(agents) - len(shown),
        "messages": out,
        "outside": [{"id": i, "name": name, "session": i.startswith("outside:local_")} for i, name in outside.items()],
    }


def session_agents(session_id: str) -> Dict[str, Any]:
    from prismor.runtime.attribution import _app_records, spawn_links
    from prismor.runtime.devlog import _redact

    out = _session_agents(session_id)
    # Which session started this one and which it started. Here, not only in /dev,
    # so the page header has them as soon as it opens.
    links = spawn_links(session_id)
    if links:
        links["title"] = next((r[3] for r in _app_records() if session_id in r[1]), "")
        out["launches"] = _redact(links)
    return out


def _session_agents(session_id: str) -> Dict[str, Any]:
    from prismor.runtime.attribution import app_session
    from prismor.runtime.devlog import _redact
    from prismor.runtime.store import _connect_ro, prismor_home

    conn = _connect_ro(prismor_home() / "prismor.db")
    if conn is None:
        return build([])
    try:
        # Sessions without subagents are the common case, so ask that first.
        if not conn.execute("SELECT 1 FROM events WHERE session_id = ? AND (type = 'subagent_spawn' OR raw_json LIKE '%\"subagent_id\"%'"
                            " OR raw_json LIKE '%\"agent_id\"%') LIMIT 1", (session_id,)).fetchone():
            return build([])
        events = []
        for ts, phase, text in conn.execute("SELECT ts, agent_event, raw_json FROM events WHERE session_id = ? ORDER BY id", (session_id,)):
            try:
                events.append({"ts": ts, "phase": phase, "raw": json.loads(text or "{}")})
            except ValueError:
                continue
    finally:
        conn.close()
    out = build(events)
    for o in out["outside"]:
        rec = app_session(o["id"][len("outside:"):]) if o["session"] else {}
        o["name"], o["link"] = o["name"] or rec.get("title", ""), rec.get("session", "")
    return _redact(out)
