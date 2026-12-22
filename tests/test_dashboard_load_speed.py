"""The dashboard's cheap paths: background token backfill, live-dot time, blocked index."""
import json
import sqlite3
import time

import pytest

from prismor.runtime import store, token_usage


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    monkeypatch.setattr(token_usage, "_refresh", {"job": None, "home": None, "hours": 0, "at": 0.0, "sessions": {}})
    return tmp_path


class _Job:
    code = None

    def poll(self):
        return self.code


def test_one_background_scan_at_a_time(home, monkeypatch):
    calls, job = [], _Job()
    monkeypatch.setattr(token_usage, "_spawn_backfill", lambda hours, sessions: calls.append((hours, sessions)) or job)
    assert token_usage.refresh_in_background(24) is True
    assert token_usage.refresh_in_background(168) is True  # still running: no second one
    assert calls == [(24, [])]
    job.code = 0
    assert token_usage.refresh_in_background(24) is False  # done: the page stops asking
    assert token_usage.refresh_in_background(168) is True  # a wider window was not covered
    assert token_usage.refresh_in_background(sessions=[("/w", "s1")]) is True
    assert token_usage.refresh_in_background(sessions=[("/w", "s1")]) is False
    assert token_usage.refresh_in_background(sessions=[("/w", "s1"), ("/w", "s2")]) is True
    assert calls[1:] == [(168, []), (0, [["/w", "s1"]]), (0, [["/w", "s2"]])]
    token_usage._refresh["at"] -= token_usage._REFRESH_EVERY_S + 1
    assert token_usage.refresh_in_background(24) is True  # the next poll reads new turns
    assert calls[-1] == (24, [])


@pytest.mark.parametrize("tokens_first", [True, False])
def test_one_scan_serves_tokens_and_sessions(home, monkeypatch, tokens_first):
    calls, job = [], _Job()
    monkeypatch.setattr(token_usage, "_spawn_backfill", lambda hours, sessions: calls.append(hours) or job)
    asks = [lambda: token_usage.refresh_in_background(168),
            lambda: token_usage.refresh_in_background(168, sessions=[("/w", "s1")])]
    if not tokens_first:
        asks.reverse()
    assert [ask() for ask in asks] == [True, True]
    job.code = 0
    assert [ask() for ask in asks] == [False, False]
    assert calls == [168]


def test_saving_stamps_keeps_another_process_work(home, monkeypatch):
    monkeypatch.setattr(token_usage, "_scan_state", {"home": None, "stamps": {}, "new": {}})
    path = store.prismor_home() / "transcript-stamps.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"a": [1, 1]}))
    token_usage._scan_stamps()  # read before the other process saves
    path.write_text(json.dumps({"a": [2, 2], "b": [1, 1]}))
    token_usage._scan_state["new"]["c"] = [1, 1]
    token_usage.save_scan_stamps()
    assert json.loads(path.read_text()) == {"a": [2, 2], "b": [1, 1], "c": [1, 1]}


def test_failed_start_reports_not_updating(home, monkeypatch):
    def boom(hours, sessions):
        raise OSError("no processes left")
    monkeypatch.setattr(token_usage, "_spawn_backfill", boom)
    assert token_usage.refresh_in_background(24) is False


def test_real_background_scan_stores_usage(home):
    ws = home / "ws"
    ws.mkdir()
    store.initialize_database(ws)
    proj = home / ".claude" / "projects" / "p"
    proj.mkdir(parents=True)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    (proj / "s1.jsonl").write_text(json.dumps({"timestamp": now, "message": {
        "id": "m1", "model": "claude-sonnet-4-5", "usage": {"input_tokens": 100, "output_tokens": 20}}}) + "\n")
    assert token_usage.refresh_in_background(sessions=[(str(ws), "s1")]) is True
    assert token_usage._refresh["job"].wait(60) == 0
    assert token_usage.token_stats(hours=24, backfill=False)["turns"] == 1


def _finding(fid, idx, mode="enforce", action="block"):
    return {"id": fid, "ruleId": fid, "eventIndex": idx, "severity": "HIGH", "category": "c", "title": "t",
            "evidence": "e", "mode": mode, "action": action}


def test_blocked_counts_same_with_index_and_index_used(home):
    ws = home / "ws"
    ws.mkdir()
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    events = [{"ts": now, "type": "shell", "command": "x"}] * 5
    findings = [_finding("a", 0), _finding("b", 0), _finding("w", 1, mode="observe"),
                _finding("l", 2, action="warn"), _finding("old", 3, mode=None, action=None)]
    store.save_session_snapshot(workspace=ws, session_id="s1", agent="claude", source="hook", repo_url=None,
                                events=events, analysis={"summary": {"riskScore": 0, "totalFindings": 0}, "findings": findings, "feedMatches": []})
    db = store.get_db_path(ws)
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO findings (finding_id, session_id, event_index, enrichment_json) VALUES ('bad', 's1', NULL, '{')")
    conn.execute("UPDATE sessions SET updated_at = ?", (now,))
    conn.commit()

    def blocked():
        s = store.get_aggregate_stats(hours=24)
        return (s["kpis"]["dangerousCommandsPrevented24h"], s["agentBlockedCommands"],
                [u["blocked"] for u in s["topSessionsByBlocks"]], sum(d["intercepted"] for d in s["blockRateTimeseries"]))

    before = blocked()
    assert before[0] == 3  # a+b on one call, the old row, the unreadable row
    store.ensure_read_indexes()
    assert blocked() == before
    # INDEXED BY is an error unless the index's WHERE still matches _ENFORCED_SQL.
    conn.execute("SELECT " + store._BLOCKED_CALLS_SQL + " FROM findings f INDEXED BY idx_findings_enforced "
                 "WHERE " + store._ENFORCED_SQL).fetchone()

    # A block written afterwards is counted: the index follows every writer.
    store.persist_runtime_findings(ws, "s1", [_finding("new", 4)], 4)
    conn.execute("UPDATE sessions SET updated_at = ?", (now,))
    conn.commit()
    conn.close()
    assert blocked()[0] == 4


def test_stats_carry_newest_call_time(home):
    ws = home / "ws"
    ws.mkdir()
    store.save_session_snapshot(
        workspace=ws, session_id="s1", agent="claude", source="hook", repo_url=None,
        events=[{"ts": "2026-12-06T10:00:00Z", "type": "shell"}, {"ts": "2026-12-06T09:00:00Z", "type": "shell"}],
        analysis={"summary": {"riskScore": 0, "totalFindings": 0}, "findings": [], "feedMatches": []})
    assert store.get_aggregate_stats(hours=24)["lastEventAbs"] == store.get_events_page(1, 1)["items"][0]["tsAbs"]
