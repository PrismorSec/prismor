"""Logs page backend: one outcome per event, and facet counts that ignore
their own filter (so a ticked box never hides its siblings)."""
from datetime import datetime, timezone

import pytest

from prismor.runtime import logs
from prismor.runtime.store import StoreReadError


def _f(action, mode):
    return ("HIGH", "cat", "title", action, mode, "rule")


def test_status_mapping():
    assert logs._status([]) == "allowed"
    assert logs._status([_f("block", "enforce")]) == "blocked"
    assert logs._status([_f("block", None)]) == "blocked"
    assert logs._status([_f("block", "observe")]) == "flagged"
    assert logs._status([_f("warn", "enforce"), _f("step_up", "enforce")]) == "asked"
    assert logs._status([_f(None, None)]) == "flagged"


def test_facets_ignore_their_own_filter(monkeypatch):
    now = datetime.now(timezone.utc).isoformat()
    # (ws, (id, ts, session, type, agent_event, tool, server, detail, rn, agent), status, findings, result)
    rows = [
        (0, (1, now, "s1", "shell", "PreToolUse", "Bash", "", "rm -rf x", 0, "claude"), "blocked", [_f("block", "enforce")], None),
        (0, (2, now, "s1", "file_read", "PreToolUse", "Read", "", "/a", 1, "claude"), "allowed", [], None),
        (0, (3, now, "s2", "tool_result", "PreToolUse", "mcp__gh__issue", "gh", "{}", 0, "codex"), "allowed", [], None),
    ]
    monkeypatch.setattr(logs, "_all_rows", lambda days: rows)
    d = logs.query_logs({"status": "blocked"}, days=7)
    assert d["total"] == 1 and d["stats"]["blocked"] == 1
    assert {f["value"]: f["count"] for f in d["facets"]["status"]} == {"blocked": 1, "allowed": 2}
    assert {f["value"] for f in d["facets"]["tool"]} == {"Bash"}
    d = logs.query_logs({"server": "gh"}, days=7)
    assert [i["tool"] for i in d["items"]] == ["mcp__gh__issue"]
    assert logs.query_logs({"q": "rm -rf"}, days=7)["total"] == 1
    assert sum(sum(b[s] for s in logs.STATUSES) for b in d["histogram"]) == 1


def test_result_folds_into_its_call(monkeypatch, tmp_path):
    import sqlite3
    db = tmp_path / "s.db"
    c = sqlite3.connect(db)
    c.executescript("""
        CREATE TABLE events (id INTEGER PRIMARY KEY, session_id TEXT, ts TEXT, type TEXT, agent_event TEXT,
            command_text TEXT, path_text TEXT, url_text TEXT, content_text TEXT, raw_json TEXT);
        CREATE INDEX idx_events_ts ON events(ts DESC);
        CREATE TABLE findings (finding_id TEXT, session_id TEXT, event_index INTEGER, severity TEXT,
            category TEXT, title TEXT, evidence TEXT, enrichment_json TEXT);
        CREATE TABLE sessions (session_id TEXT, agent TEXT);
    """)
    now = datetime.now(timezone.utc)
    ev = lambda i, kind, tool, use: (i, "s", (now.replace(microsecond=i * 1000)).isoformat(), "shell", kind, "ls", "", "", "",
                                     '{"metadata": {"tool_name": "%s", "raw": {"tool_use_id": %s}}}' % (tool, use))
    rows = [ev(1, "PreToolUse", "Bash", '"a"'), ev(2, "PreToolUse", "Bash", '"b"'),
            ev(3, "PostToolUse", "Bash", '"b"'), ev(4, "PostToolUse", "Bash", '"a"'),
            ev(5, "PreToolUse", "Read", "null"), ev(6, "PostToolUse", "Read", "null")]
    c.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)", rows)
    # A finding on the result of call "b" (event index 2) marks that call's row. It ran, so it was not blocked.
    c.execute("INSERT INTO findings VALUES ('f','s',2,'HIGH','x','t','', '{\"action\": \"block\", \"mode\": \"enforce\"}')")
    c.commit(); c.close()
    monkeypatch.setattr(logs, "_IDX", {})
    monkeypatch.setattr(logs, "_state_query_workspaces", lambda: ["ws"])
    monkeypatch.setattr(logs, "get_db_path", lambda ws: db)
    monkeypatch.setattr(logs, "_connect_ro", lambda p: (lambda k: (setattr(k, "row_factory", sqlite3.Row), k)[1])(sqlite3.connect(p)))
    d = logs.query_logs({}, days=1)
    by = {i["id"]: i for i in d["items"]}
    assert set(by) == {"0:1", "0:2", "0:5"}
    assert by["0:1"]["post"] == "0:4" and by["0:2"]["post"] == "0:3" and by["0:5"]["post"] == "0:6"
    assert by["0:2"]["status"] == "flagged" and by["0:1"]["status"] == "allowed"


def test_bucket_hours_gives_finer_histogram(monkeypatch, tmp_path):
    monkeypatch.setattr(logs, "_all_rows", lambda days: [])
    d = logs.query_logs({}, days=7, bucket_hours=6)
    assert len(d["histogram"]) == 29 and d["bucketHours"] == 6 and not d["hourly"]
    assert len(logs.query_logs({}, days=7)["histogram"]) == 7


def test_rule_facet_matches_any_rule_an_event_tripped(monkeypatch):
    now = datetime.now(timezone.utc).isoformat()
    two = [("HIGH", "cat", "t", "block", "enforce", "rm-rf"), ("LOW", "cat", "t", "warn", "enforce", "shell-net")]
    rows = [
        (0, (1, now, "s1", "shell", "PreToolUse", "Bash", "", "rm -rf x", 0, "claude"), "blocked", two, None),
        (0, (2, now, "s1", "shell", "PreToolUse", "Bash", "", "curl x", 1, "claude"), "flagged",
         [("LOW", "net", "t", "warn", "enforce", None)], None),
        (0, (3, now, "s1", "file_read", "PreToolUse", "Read", "", "/a", 2, "claude"), "allowed", [], None),
    ]
    monkeypatch.setattr(logs, "_all_rows", lambda days: rows)
    d = logs.query_logs({"status": "blocked,flagged"}, days=7)
    # No rule id falls back to the category.
    assert {f["value"]: f["count"] for f in d["facets"]["rule"]} == {"rm-rf": 1, "shell-net": 1, "net": 1}
    assert logs.query_logs({"status": "blocked,flagged", "rule": "shell-net"}, days=7)["total"] == 1
    assert logs.query_logs({"rule": "net"}, days=7)["items"][0]["detail"] == "curl x"
    assert logs.query_logs({"rule": "nope"}, days=7)["total"] == 0


def _rows_at(times):
    return [(0, (i, t.isoformat(), "s", "shell", "PreToolUse", "Bash", "", "ls", 0, "claude"),
             "blocked" if i % 5 == 0 else "allowed", [], None) for i, t in enumerate(times)]


def test_fit_zooms_a_burst_of_calls_to_when_they_happened(monkeypatch):
    from datetime import timedelta
    t0 = datetime.now(timezone.utc) - timedelta(minutes=30)
    times = [t0 + timedelta(seconds=7 * i) for i in range(70)]  # ~8 minutes of activity
    monkeypatch.setattr(logs, "_all_rows", lambda days: _rows_at(times))
    flat = logs.query_logs({}, days=7, bucket_hours=3)
    assert sum(1 for b in flat["histogram"] if b["allowed"] or b["blocked"]) <= 2  # the stub in the report
    d = logs.query_logs({}, days=7, bucket_hours=3, fit=True)
    assert 0 < d["fitSeconds"] <= 30
    h = d["histogram"]
    assert sum(b["allowed"] + b["blocked"] for b in h) == 70  # every call is counted, none dropped
    assert sum(1 for b in h if b["allowed"] or b["blocked"]) >= 10  # spread over many bars
    assert len(h) >= 24 and not (h[0]["allowed"] or h[-1]["allowed"])  # air on both sides


def test_fit_leaves_activity_spread_over_the_window_alone(monkeypatch):
    from datetime import timedelta
    now = datetime.now(timezone.utc)
    monkeypatch.setattr(logs, "_all_rows", lambda days: _rows_at([now - timedelta(hours=9 * i) for i in range(12)]))
    d = logs.query_logs({}, days=7, bucket_hours=3, fit=True)
    assert d["fitSeconds"] == 0 and len(d["histogram"]) == 57


def test_fit_is_off_unless_asked_for(monkeypatch):
    monkeypatch.setattr(logs, "_all_rows", lambda days: _rows_at([datetime.now(timezone.utc)] * 5))
    assert logs.query_logs({}, days=7, bucket_hours=3)["fitSeconds"] == 0


class _Store:
    """A small events store on disk, behind the module's own readers."""

    def __init__(self, monkeypatch, tmp_path):
        import sqlite3
        self.db = tmp_path / "s.db"
        self.c = sqlite3.connect(self.db)
        self.c.executescript("""
            PRAGMA journal_mode = WAL;
            CREATE TABLE events (id INTEGER PRIMARY KEY, session_id TEXT, ts TEXT, type TEXT, agent_event TEXT,
                command_text TEXT, path_text TEXT, url_text TEXT, content_text TEXT, raw_json TEXT);
            CREATE INDEX idx_events_ts ON events(ts DESC);
            CREATE TABLE findings (finding_id TEXT, session_id TEXT, event_index INTEGER, severity TEXT,
                category TEXT, title TEXT, evidence TEXT, enrichment_json TEXT);
            CREATE TABLE sessions (session_id TEXT, agent TEXT);
        """)
        self.now = datetime.now(timezone.utc)
        monkeypatch.setattr(logs, "_IDX", {})
        monkeypatch.setattr(logs, "_RECENT", {})
        monkeypatch.setattr(logs, "_state_query_workspaces", lambda: ["ws"])
        monkeypatch.setattr(logs, "get_db_path", lambda ws: self.db)

        def ro(p):
            k = sqlite3.connect(p)
            k.row_factory = sqlite3.Row
            return k
        monkeypatch.setattr(logs, "_connect_ro", ro)

    def add(self, sid, days_ago, kind="PreToolUse", tool="Bash", use=None):
        import json
        from datetime import timedelta
        raw = json.dumps({"metadata": {"tool_name": tool, "raw": {"tool_use_id": use}}})
        cur = self.c.execute("INSERT INTO events VALUES (NULL,?,?,'shell',?,'ls','','','',?)",
                             (sid, (self.now - timedelta(days=days_ago)).isoformat(), kind, raw))
        self.c.commit()
        return cur.lastrowid

    def finding(self, sid, index, action="block"):
        self.c.execute("INSERT INTO findings VALUES ('f',?,?,'HIGH','x','t','',?)",
                       (sid, index, '{"action": "%s", "mode": "enforce"}' % action))
        self.c.commit()


def _fill(st):
    """Random sessions over 40 days, results out of step with their calls."""
    import random
    rnd = random.Random(7)
    for days in sorted((rnd.uniform(0.01, 40) for _ in range(900)), reverse=True):
        sid = "s%d" % rnd.randrange(40)
        st.add(sid, days, rnd.choice(["PreToolUse", "PreToolUse", "PostToolUse", "Stop"]), rnd.choice(["Bash", "Read"]),
               rnd.choice([None, None, "u%d" % rnd.randrange(30)]))
    for _ in range(150):
        st.finding("s%d" % rnd.randrange(40), rnd.randrange(25), rnd.choice(["block", "warn", "step_up"]))


def test_recent_index_gives_the_full_index_answer(monkeypatch, tmp_path):
    st = _Store(monkeypatch, tmp_path)
    # Old calls whose results, or a later call's result, land inside the week.
    st.add("edge", 9), st.add("edge", 8, use="a"), st.add("edge", 1)
    st.add("edge", 0.5, "PostToolUse"), st.add("edge", 0.4, "PostToolUse", use="a")
    _fill(st)
    early = {d: logs._all_rows(d) for d in (1, 7)}
    assert not logs._IDX and logs._RECENT  # answered without the 30-day read
    assert len(logs._all_rows(30)) > len(early[7]) > len(early[1]) > 0
    assert logs._IDX and not logs._RECENT
    assert {d: logs._all_rows(d) for d in (1, 7)} == early


def test_recent_index_top_ups_match_a_fresh_full_build(monkeypatch, tmp_path):
    st = _Store(monkeypatch, tmp_path)
    st.add("old", 20)                    # not in the recent index yet
    st.add("live", 0.3)
    assert len(logs._all_rows(7)) == 1
    st.finding("live", 0)                # the first finding the store ever gets
    st.finding("old", 0)
    assert [x[2] for x in logs._all_rows(7)] == ["blocked"]
    st.add("live", 0.2, "PostToolUse")
    st.add("old", 0.1), st.add("old", 0.05, "PostToolUse")  # an old session comes back; the result is the day-20 call's
    st.finding("old", 1, "warn")
    topped = logs._all_rows(7)
    assert not logs._IDX
    logs._all_rows(30)
    assert logs._all_rows(7) == topped
    assert [(x[1][2], x[2], bool(x[4])) for x in topped] == [("old", "flagged", False), ("live", "blocked", True)]


def test_short_window_does_not_wait_for_the_full_build(monkeypatch, tmp_path):
    import threading
    st = _Store(monkeypatch, tmp_path)
    st.add("a", 20), st.add("a", 0.2), st.add("b", 15)
    started, release = threading.Event(), threading.Event()
    real = logs._refresh

    def slow_full(db, idx):
        ok = real(db, idx)
        if idx["sids"] is None and not started.is_set():
            started.set()
            assert release.wait(20)
        return ok
    monkeypatch.setattr(logs, "_refresh", slow_full)
    warm = threading.Thread(target=logs.warm)
    warm.start()
    got = {}
    long = threading.Thread(target=lambda: got.update(d30=logs.query_logs({}, days=30)["total"]))
    try:
        assert started.wait(20)
        short = threading.Thread(target=lambda: got.update(d7=logs.query_logs({}, days=7)["total"]))
        short.start(); short.join(10)
        assert got == {"d7": 1}
        long.start(); long.join(0.3)
        assert long.is_alive() and "d30" not in got  # never a 30-day answer from 7 days of rows
        st.add("a", 0.1), st.add("a", 0.05, "PostToolUse")  # arrives during the build
    finally:
        release.set()
    warm.join(20); long.join(20)
    assert got["d30"] == 4  # two old calls, one from this week, one from during the build


def test_failed_full_build_is_retried(monkeypatch, tmp_path):
    st = _Store(monkeypatch, tmp_path)
    st.add("a", 20), st.add("a", 0.2)
    ro = logs._connect_ro
    monkeypatch.setattr(logs, "_connect_ro", lambda p: None)
    logs.warm()
    with pytest.raises(StoreReadError):  # not "0 events"
        logs.query_logs({}, days=30)
    assert not logs._IDX
    monkeypatch.setattr(logs, "_connect_ro", ro)
    assert logs.query_logs({}, days=7)["total"] == 1
    assert logs.query_logs({}, days=30)["total"] == 2
