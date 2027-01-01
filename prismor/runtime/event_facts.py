"""What the dashboard asks about every stored event, read once and kept in memory.

Counting calls over 90 days read hundreds of thousands of event rows from disk
on every refresh (10 s on a 7 GB store), and the network card parsed the same
commands again each time (40 s, on a thread that held up every other request).
A stored event does not change and its id is never reused, so a running
dashboard needs each row once. An index would do for the counts, but building
it locks the store for longer than a hook can wait.

Only the dashboard imports this. Hooks never do.
"""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess  # fixed argv only  # nosec B404
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

Host = Tuple[str, bool]  # name, is it a private address

# The phases store._ONE_ROW_PER_CALL_SQL tells apart. The two must agree;
# tests/test_event_facts.py compares them.
_OTHER, _POST, _FILE_EDIT, _PRE, _CURSOR_PRE = range(5)
_PHASE = {
    **dict.fromkeys(("PostToolUse", "PostToolUseFailure", "postToolUse",
                     "AfterTool", "afterShellExecution", "afterMCPExecution"), _POST),
    "afterFileEdit": _FILE_EDIT,
    **dict.fromkeys(("PreToolUse", "BeforeTool", "beforeShellExecution", "beforeMCPExecution"), _PRE),
    "preToolUse": _CURSOR_PRE,
}

# Commands that may reach the network; the rest are not worth parsing.
_NET_CANDIDATE_SQL = (
    "((url_text IS NOT NULL AND url_text != '')"
    " OR command_text LIKE '%://%' OR command_text LIKE '%curl%'"
    " OR command_text LIKE '%wget%' OR command_text LIKE '%git %'"
    " OR command_text LIKE '%ssh %' OR command_text LIKE '%scp %'"
    " OR command_text LIKE '%nc %')"
)


class Facts:
    """One store's events. ``rows`` packs session number, network candidate and
    phase into one int per event id, about 40 MB for 450,000 events."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ready = False
        self.last = 0
        self.rows: Dict[int, int] = {}
        self.sessions: List[str] = []
        self.numbers: Dict[str, int] = {}
        self.hosts_lock = threading.Lock()
        self.hosts: Dict[int, List[Host]] = {}
        # Which MCP server or skill an event called; see store.get_top_mcp_and_skills.
        self.calls: Dict[int, Optional[Tuple[str, str]]] = {}

    def refresh(self, conn: sqlite3.Connection) -> List[Tuple[int, str]]:
        """Read the rows added since last time; returns every (id, ts) stored now."""
        conn.execute("BEGIN")  # both reads see the same rows
        try:
            for event_id, session, phase, net in conn.execute(
                    f"SELECT id, session_id, agent_event, {_NET_CANDIDATE_SQL} "  # module constant  # nosec B608
                    "FROM events WHERE id > ? ORDER BY id", (self.last,)):
                number = self.numbers.get(session)
                if number is None:
                    number = self.numbers[session] = len(self.sessions)
                    self.sessions.append(session)
                self.rows[event_id] = number << 4 | bool(net) << 3 | _PHASE.get(phase, _OTHER)
                self.last = event_id
            live = [(r[0], r[1] or "") for r in conn.execute("SELECT id, ts FROM events")]
        finally:
            conn.rollback()
        if len(live) != len(self.rows):  # a session was deleted or stored again
            kept = {event_id for event_id, _ in live}
            for known in (self.rows, self.hosts, self.calls):
                for event_id in [i for i in list(known) if i not in kept]:  # another request may be adding
                    known.pop(event_id, None)
        self.ready = True
        return live

    def one_row_per_call(self, live: List[Tuple[int, str]]) -> Iterator[Tuple[int, str, int]]:
        """(id, ts, packed row) for each call: store._ONE_ROW_PER_CALL_SQL in memory."""
        pre, cursor_pre = set(), set()
        for row in self.rows.values():
            if row & 7 >= _PRE:
                pre.add(row >> 4)
                if row & 7 == _CURSOR_PRE:
                    cursor_pre.add(row >> 4)
        for event_id, ts in live:
            row = self.rows.get(event_id)
            if row is None:
                continue
            phase = row & 7
            if (phase == _POST and row >> 4 in pre) or (phase == _FILE_EDIT and row >> 4 in cursor_pre):
                continue
            yield event_id, ts, row


_all: Dict[Tuple[str, int], Facts] = {}
_all_lock = threading.Lock()


def facts_for(db_path: Path) -> Facts:
    key = (str(db_path), os.stat(db_path).st_ino)  # a replaced file starts over
    with _all_lock:
        return _all.setdefault(key, Facts())


def warm() -> None:
    """Read everything once, before anyone asks for a long window."""
    from prismor.runtime import store
    for ws in store._state_query_workspaces():
        conn = store._connect_ro(store.get_db_path(ws))
        if conn is None:
            continue
        try:
            facts = facts_for(store.get_db_path(ws))
            with facts.lock:
                facts.refresh(conn)
        finally:
            conn.close()


def _ago(hours: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S")


def count_calls(db_path: Path, conn: sqlite3.Connection, hours: int) -> Optional[Tuple[int, int]]:
    """Calls in the last ``hours`` and in the same time before that, or None
    while the first read is still running: the caller then asks SQL."""
    facts = facts_for(db_path)
    if not facts.ready or not facts.lock.acquire(timeout=5):
        return None
    try:
        since, before = _ago(hours), _ago(hours * 2)
        now = prior = 0
        for _, ts, _ in facts.one_row_per_call(facts.refresh(conn)):
            if ts >= since:
                now += 1
            elif ts >= before:
                prior += 1
        return now, prior
    finally:
        facts.lock.release()


def network_calls(db_path: Path, conn: sqlite3.Connection, cutoff: str,
                  limit: int) -> List[Tuple[int, str, str, List[Host]]]:
    """(id, session, ts, hosts) for the newest ``limit`` calls since ``cutoff``
    that may reach the network."""
    from prismor.runtime.store import _ONE_ROW_PER_CALL_SQL
    facts = facts_for(db_path)
    if facts.ready:
        with facts.lock:
            found = [(event_id, facts.sessions[row >> 4], ts)
                     for event_id, ts, row in facts.one_row_per_call(facts.refresh(conn)) if row & 8 and ts >= cutoff]
        found = sorted(found, reverse=True)[:limit]
    else:  # still reading everything; a short window is quicker to ask for
        found = [(r[0], r[1], r[2] or "") for r in conn.execute(
            "SELECT id, session_id, ts FROM events e INDEXED BY idx_events_ts "  # module constants  # nosec B608
            f"WHERE ts >= ? AND {_NET_CANDIDATE_SQL} AND {_ONE_ROW_PER_CALL_SQL} ORDER BY id DESC LIMIT ?",
            (cutoff, limit))]
    with facts.hosts_lock:
        new = [event_id for event_id, _, _ in found if event_id not in facts.hosts]
        events: Dict[int, Tuple[str, str, str]] = {}
        for at in range(0, len(new), 500):
            part = new[at:at + 500]
            for r in conn.execute("SELECT id, type, command_text, url_text FROM events "  # nosec B608
                                  "WHERE id IN (" + ",".join("?" * len(part)) + ")", part):
                events[r[0]] = (r[1] or "", r[2] or "", r[3] or "")
        distinct = list(dict.fromkeys(events.values()))
        hosts = dict(zip(distinct, _hosts_for(distinct)))
        facts.hosts.update((event_id, hosts[event]) for event_id, event in events.items())
        return [(event_id, session, ts, facts.hosts.get(event_id, [])) for event_id, session, ts in found]


# ── Which hosts a command reaches ───────────────────────────────────────────

_INLINE = 300  # fewer commands than this are quicker here than in a new process
_WORKERS = 4


def _event_hosts(event: Tuple[str, str, str]) -> List[Host]:
    from prismor.runtime.egress import extract_destinations
    try:
        # "dynamic" is a shell expression, not a host.
        return [(d.host, bool(d.is_private))
                for d in extract_destinations(dict(zip(("type", "command", "url"), event))) if d.origin != "dynamic"]
    except Exception:
        return []


def _hosts_for(events: List[Tuple[str, str, str]]) -> List[List[Host]]:
    """``_event_hosts`` for each event. A first look at a long window has tens
    of thousands of commands at about 1 ms each. That runs in child processes:
    on a thread here it holds up every other request."""
    if len(events) <= _INLINE:
        return [_event_hosts(e) for e in events]
    workers = max(1, min(_WORKERS, (os.cpu_count() or 2) // 2))
    out: List[List[Host]] = [[] for _ in events]
    with ThreadPoolExecutor(workers) as pool:
        for n, part in enumerate(pool.map(_hosts_in_child, [events[n::workers] for n in range(workers)])):
            out[n::workers] = part
    return out


def _hosts_in_child(events: List[Tuple[str, str, str]]) -> List[List[Host]]:
    code = (f"import sys; sys.path[:] = {sys.path!r}; "
            "from prismor.runtime.event_facts import _child_main; _child_main()")
    try:
        done = subprocess.run(  # fixed argv, no shell; the commands go over stdin  # nosec B603
            [sys.executable, "-I", "-c", code], input=json.dumps(events).encode(), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=300, check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        hosts = json.loads(done.stdout)
        if len(hosts) == len(events):
            return [[(name, private) for name, private in found] for found in hosts]
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return [_event_hosts(e) for e in events]


def _child_main() -> None:
    if hasattr(os, "nice"):
        os.nice(10)
    events: List[Any] = json.load(sys.stdin.buffer)
    sys.stdout.write(json.dumps([_event_hosts(tuple(e)) for e in events]))
