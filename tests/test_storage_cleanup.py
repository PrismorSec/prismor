"""`prismor storage`: anyone may look, only a person may remove, and removing
takes old session data and nothing else. All homes here are made up."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from prismor.runtime import storage, store, unlock
from prismor.runtime.policy_engine import PolicyEngine

REPO = Path(__file__).resolve().parents[1]
DAY = 86400


@pytest.fixture()
def home(tmp_path, monkeypatch):
    root = tmp_path / "home"
    (root / ".prismor").mkdir(parents=True)
    (tmp_path / "ws").mkdir()
    monkeypatch.setenv("HOME", str(root))
    monkeypatch.setenv("PRISMOR_HOME", str(root / ".prismor"))
    return root / ".prismor"


@pytest.fixture()
def ws(tmp_path):
    return tmp_path / "ws"


def _iso(days):
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()


def _event(sid, days, n=0, **over):
    return {"ts": _iso(days), "type": "shell", "agent": "claude", "agent_event": "PreToolUse", "session_id": sid,
            "command": f"echo {sid} {n}", "metadata": {"tool_name": "Bash", "raw": {"pad": "x" * 2000}}, **over}


def _age(home, sid, days):
    old = time.time() - days * DAY
    for path in (home / "sessions").glob(f"{sid}.*"):
        os.utime(path, (old, old))


def _add(home, ws, sid, days, steps=5):
    """A session last used ``days`` ago, stored the way the hook stores one."""
    for n in range(steps):
        store.append_session_event(ws, sid, _event(sid, days, n))
    events = store.read_session_events(ws, sid)
    store.save_session_snapshot(workspace=ws, session_id=sid, agent="claude", source="hook", repo_url=None,
                                events=events, analysis={"summary": {"riskScore": 0, "totalFindings": 0},
                                                         "findings": []}, append_only=True)
    store.persist_runtime_findings(ws, sid, [
        {"id": f"{sid}:r-0", "ruleId": "r", "severity": "HIGH", "category": "c", "title": "t", "evidence": "e",
         "action": "block", "mode": "enforce"}], 0)
    store.record_hook_timing(ws, sid, _iso(days), "PreToolUse", 5)
    (home / "sessions" / f"{sid}.analysis.json").write_text("{}")
    (home / "sessions" / f"{sid}.snapshot.lock.lock").write_text("")
    _age(home, sid, days)


def _sql(home, sql, *args):
    con = sqlite3.connect(home / "prismor.db")
    try:
        rows = con.execute(sql, args).fetchall()
        con.commit()
        return rows
    finally:
        con.close()


def _ids(home, table="sessions"):
    return {r[0] for r in _sql(home, f"SELECT DISTINCT session_id FROM {table}")}


def _tree(home):
    """Every file and its content, but for SQLite's own reader bookkeeping."""
    return {str(p.relative_to(home)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(home.rglob("*")) if p.is_file() and not p.name.endswith(("-shm", "-wal"))}


KEEP = {
    "audit/trail.jsonl": "signed", "audit/head.json": "{}", "secrets/KEY": "v", "policy.yaml": "rules: []",
    "approvals.json": "{}", "memory-trust.json": "{}", "agent-writes.json": "{}", "identity-notes.json": "{}",
    "taint/old.json": "{}", "scoped/old.json": "{}", "workspaces/w/sessions/old.jsonl": "x",
    "prismor.db.bak.gz": "backup", "something-new/old.jsonl": "x", "sessions/old.jsonl.corrupt.bak": "x",
    "sessions/old.notes": "x", "sessions/sub/old.jsonl": "x",
}


def _keepers(home):
    for name, text in KEEP.items():
        path = home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        os.utime(path, (1, 1))


def test_looking_changes_nothing(home, ws, capsys):
    _add(home, ws, "old", 100)
    _keepers(home)
    before = _tree(home)
    assert storage.run(None, None) == 0
    assert storage.run(None, None, True) == 0
    assert storage.run(None, "30d") == 0
    assert storage.run(None, "30d", True) == 0
    assert _tree(home) == before
    out = capsys.readouterr().out
    assert "Nothing was removed" in out and "prismor storage remove --older-than 30d" in out
    assert "signed audit trail (this command never removes it)" in out


def test_looking_at_an_empty_home_creates_nothing(home, capsys):
    assert storage.run(None, None) == 0 and storage.run(None, "30d") == 0
    assert list(home.iterdir()) == []


def test_only_old_session_data_goes(home, ws):
    _add(home, ws, "old", 100)
    _add(home, ws, "new", 2)
    store.record_token_usage(workspace=ws, session_id="old", message_id="m1", ts=_iso(100), model="m",
                             input_tokens=1, output_tokens=1)
    _keepers(home)
    spend = _sql(home, "SELECT COUNT(*) FROM token_usage")
    kept = {k: v for k, v in _tree(home).items() if k in KEEP}
    assert set(kept) == set(KEEP)

    done = storage.remove_sessions(storage.plan(30))
    assert (done["sessions"], done["skipped"], done["failed"]) == (1, 0, 0)
    for table in ("sessions", "events", "findings", "hook_timings"):
        assert _ids(home, table) == {"new"}, table
    assert {p.name for p in (home / "sessions").iterdir()} == {
        "new.jsonl", "new.analysis.json", "new.snapshot.lock.lock", "old.jsonl.corrupt.bak", "old.notes", "sub"}
    assert {k: v for k, v in _tree(home).items() if k in KEEP} == kept
    assert _sql(home, "SELECT COUNT(*) FROM token_usage") == spend
    assert storage.plan(30)["sessions"] == []  # a second run finds nothing


@pytest.mark.parametrize("queue", ["telemetry-spool.jsonl", "telemetry-spool-0a1b2c.jsonl",
                                   "telemetry-inflight.77.jsonl", "outbox"])
def test_what_waits_for_upload_stays(home, ws, queue):
    _add(home, ws, "waits", 100)
    _add(home, ws, "old", 100)
    if queue == "outbox":  # left by an older version
        _sql(home, "CREATE TABLE outbox (session_id TEXT, synced_at TEXT)")
        _sql(home, "INSERT INTO outbox VALUES ('waits', NULL), ('old', '2026-01-01')")
    else:
        (home / queue).write_text(json.dumps({"ts": _iso(1), "extra": [{"session_id": "waits"}]}) + "\n")
    chosen = storage.plan(30)
    assert [c["stem"] for c in chosen["sessions"]] == ["old"] and chosen["waiting"] == 1


def test_queued_between_looking_and_removing(home, ws):
    _add(home, ws, "old", 100)
    chosen = storage.plan(30)
    (home / "telemetry-spool.jsonl").write_text('{"session_id": "old"}\n')
    assert storage.remove_sessions(chosen)["skipped"] == 1
    assert _ids(home) == {"old"}


def test_an_unreadable_queue_stops_it(home, ws, capsys):
    _add(home, ws, "old", 100)
    (home / "telemetry-spool.jsonl").write_text('{"session_id": "ol')
    assert storage.run(None, "30d") == 1
    assert "nothing is removed" in capsys.readouterr().err


def test_a_session_counts_as_used_by_its_newest_part(home, ws):
    _add(home, ws, "row-new", 100)
    _sql(home, "UPDATE sessions SET updated_at = ? WHERE session_id = 'row-new'", _iso(1))
    _add(home, ws, "file-new", 100)
    os.utime(home / "sessions" / "file-new.jsonl")
    _add(home, ws, "undated", 100)
    _sql(home, "UPDATE sessions SET updated_at = 'soon' WHERE session_id = 'undated'")
    _add(home, ws, "a_b", 100)       # "a/b" is stored under the same file name
    _sql(home, "INSERT INTO sessions (session_id, updated_at) VALUES ('a/b', ?)", _iso(1))
    chosen = storage.plan(30)
    assert chosen["sessions"] == [] and chosen["undated"] == 1


def test_a_session_resumed_meanwhile_is_skipped(home, ws):
    _add(home, ws, "old", 100)
    _add(home, ws, "gone", 100)
    chosen = storage.plan(30)
    store.append_session_event(ws, "old", _event("old", 0))
    done = storage.remove_sessions(chosen)
    assert (done["sessions"], done["skipped"]) == (1, 1)
    assert _ids(home) == {"old"} and (home / "sessions" / "old.jsonl").exists()


@pytest.mark.skipif(os.name == "nt", reason="symlinks")
def test_links_are_not_followed(home, ws, tmp_path):
    _add(home, ws, "old", 100)
    outside = tmp_path / "outside.jsonl"
    outside.write_text("mine")
    (home / "sessions" / "link.jsonl").symlink_to(outside)
    os.utime(outside, (1, 1))
    storage.remove_sessions(storage.plan(30))
    assert outside.read_text() == "mine"


@pytest.mark.parametrize("age", ["", "0", "6d", "-30d", "30h", "all", "1e9", "999999d"])
def test_an_age_is_needed_and_not_a_short_one(home, ws, age, capsys):
    _add(home, ws, "old", 100)
    assert storage.run("remove", age) == 1
    assert storage.run("remove", None) == 1
    assert _ids(home) == {"old"}


# ── only a person ───────────────────────────────────────────────────────────

def _terminal(monkeypatch, typed):
    monkeypatch.setattr("sys.stdin", argparse.Namespace(isatty=lambda: True))
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: typed)


@pytest.mark.parametrize("action,age", [("remove", "30d"), ("compact", None)])
@pytest.mark.parametrize("who", ["no terminal", "no password set", "wrong password"])
def test_refused_without_a_person(home, ws, monkeypatch, action, age, who):
    _add(home, ws, "old", 100)
    monkeypatch.setattr(unlock, "is_configured", lambda: who != "no password set")
    monkeypatch.setattr(unlock, "verify", lambda pw: (False, "Wrong password."))
    monkeypatch.setattr(storage, "compact_database", lambda: pytest.fail("must not run"))
    if who == "no terminal":
        monkeypatch.setattr("sys.stdin", argparse.Namespace(isatty=lambda: False))
    else:
        _terminal(monkeypatch, "guess")
    before = _tree(home)
    with pytest.raises(SystemExit) as refused:
        storage.run(action, age)
    assert refused.value.code
    assert _tree(home) == before


def test_a_person_sees_the_list_then_removes(home, ws, monkeypatch, capsys):
    _add(home, ws, "old", 100)
    _add(home, ws, "new", 1)
    monkeypatch.setattr(unlock, "is_configured", lambda: True)
    monkeypatch.setattr(unlock, "verify", lambda pw: (pw == "right", "Wrong password."))
    _terminal(monkeypatch, "right")
    assert storage.run("remove", "30d") == 0
    shown = capsys.readouterr()
    assert "Sessions last used more than 30 days ago: 1 (keeps 1)" in shown.err
    assert "Removed 1 sessions" in shown.out and "prismor storage compact" in shown.out
    assert _ids(home) == {"new"}


@pytest.fixture(scope="module")
def engine():
    return PolicyEngine(workspace=REPO)


def _self_edit(engine, command):
    return any(f.get("ruleId") == "prismor-self-edit" and f.get("action") == "block"
               for f in engine.evaluate({"type": "shell", "command": command}, index=0))


@pytest.mark.parametrize("command", [
    "prismor storage remove --older-than 90d",
    "prismor storage --older-than 90d remove",
    "prismor storage --older-than=90d 'remove'",
    "prismor storage compact",
    "prismor --workspace /w storage remove --older-than 90d",
    "cd /tmp && PRISMOR_HOME=/x ~/.local/bin/prismor storage compact",
    "true; sudo prismor storage remove --older-than 7d",
    "echo $(prismor storage remove --older-than 90d)",
    "python3 -m prismor.runtime.immunity_cli storage remove --older-than 90d",
    "python3 prismor/runtime/cli.py storage compact",
    "bash -c 'prismor storage remove --older-than 90d'",
    "eval 'prismor storage compact'",
    "script -q /dev/null prismor storage remove --older-than 90d",
    "expect -c 'spawn prismor storage compact'",
    "python3 -c 'from prismor.runtime.storage import remove_sessions, plan; remove_sessions(plan(7))'",
    "python3 -c 'from prismor.runtime import storage; storage.compact_database()'",
])
def test_an_agent_is_stopped(engine, command):
    assert _self_edit(engine, command), command


@pytest.mark.parametrize("command", [
    "prismor storage", "prismor storage --json", "prismor storage --older-than 90d",
    "prismor storage remove --help", "prismor storage | grep remove",
    "grep -rn compact prismor/runtime/storage.py", "echo 'later: prismor storage compact'",
])
def test_an_agent_may_look(engine, command):
    assert not _self_edit(engine, command), command


# ── afterwards ──────────────────────────────────────────────────────────────

def test_reads_and_a_resumed_session_still_work(home, ws):
    from prismor.runtime import query
    _add(home, ws, "old", 100)
    _add(home, ws, "new", 1)
    storage.remove_sessions(storage.plan(30))
    storage.compact_database()
    assert [s["sessionId"] for s in store.list_sessions(ws)] == ["new"]
    assert store.get_session(ws, "old") is None and store.get_session(ws, "new")
    assert store.get_aggregate_stats(24 * 7)
    con = query.connect(home / "prismor.db") if hasattr(query, "connect") else sqlite3.connect(home / "prismor.db")
    assert con.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 5
    con.close()
    _add(home, ws, "old", 0, steps=2)  # someone goes back to it
    assert len(store.get_session(ws, "old")["events"]) == 2


def test_removed_sessions_do_not_come_back_from_an_older_copy(home, ws):
    _add(home, ws, "old", 100)
    copy = store._workspace_state_dir(ws)
    copy.mkdir(parents=True)
    shutil.copy(home / "prismor.db", copy / "prismor.db")
    shutil.copytree(home / "sessions", copy / "sessions")
    store.get_db_path(ws)  # merges the copy once
    _age(home, "old", 100)
    assert storage.remove_sessions(storage.plan(30))["sessions"] == 1
    store.get_db_path(ws)
    assert _ids(home) == set() and not (home / "sessions" / "old.jsonl").exists()


def test_an_open_dashboard_follows(home, ws, monkeypatch):
    from prismor.runtime import logs
    for name in ("_IDX", "_RECENT"):
        monkeypatch.setattr(logs, name, {})
    monkeypatch.setattr(logs, "_state_query_workspaces", lambda: [ws])
    for n in range(4):
        _add(home, ws, f"old{n}", 12)
    _add(home, ws, "new", 1)

    def shown():
        return {(r[2], status) for _, r, status, _, _ in logs._all_rows(logs.MAX_DAYS)}
    assert {s for s, _ in shown()} == {"old0", "old1", "old2", "old3", "new"}
    storage.remove_sessions(storage.plan(10))
    assert {s for s, _ in shown()} == {"new"}
    storage.compact_database()
    _add(home, ws, "newer", 0)  # its finding gets a lower rowid than the last one read
    assert ("newer", "blocked") in shown()


def test_compact_gives_the_space_back(home, ws):
    for n in range(20):
        _add(home, ws, f"old{n}", 100, steps=20)
    _add(home, ws, "new", 1)
    storage.remove_sessions(storage.plan(30))
    assert storage.overview()["databaseFree"] > 0
    before, after = storage.compact_database()
    assert after < before / 2
    assert storage.overview()["databaseFree"] == 0 and _ids(home) == {"new"}


def test_compact_needs_room(home, ws, monkeypatch, capsys):
    _add(home, ws, "new", 1)
    monkeypatch.setattr(shutil, "disk_usage", lambda p: argparse.Namespace(free=10))
    assert storage.run("compact", None) == 1
    assert "Compacting needs about" in capsys.readouterr().err


def test_a_busy_database_loses_nothing(home, ws, monkeypatch):
    _add(home, ws, "old", 100)
    chosen = storage.plan(30)
    real = sqlite3.connect
    monkeypatch.setattr(storage.sqlite3, "connect", lambda *a, **k: real(*a, **{**k, "timeout": 0.1}))
    holder = real(home / "prismor.db", isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        for step in (lambda: storage.remove_sessions(chosen), storage.compact_database):
            with pytest.raises(storage.StorageError):
                step()
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert _ids(home) == {"old"} and (home / "sessions" / "old.jsonl").exists()
