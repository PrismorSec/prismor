"""Logs page backend: one outcome per event, and facet counts that ignore
their own filter (so a ticked box never hides its siblings)."""
from datetime import datetime, timezone

from prismor.runtime import logs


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
    # A finding on the result of call "b" (event index 2) blocks that call's row.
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
    assert by["0:2"]["status"] == "blocked" and by["0:1"]["status"] == "allowed"


def test_bucket_hours_gives_finer_histogram(monkeypatch, tmp_path):
    monkeypatch.setattr(logs, "_all_rows", lambda days: [])
    d = logs.query_logs({}, days=7, bucket_hours=6)
    assert len(d["histogram"]) == 28 and d["bucketHours"] == 6 and not d["hourly"]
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
    assert d["fitSeconds"] == 0 and len(d["histogram"]) == 56


def test_fit_is_off_unless_asked_for(monkeypatch):
    monkeypatch.setattr(logs, "_all_rows", lambda days: _rows_at([datetime.now(timezone.utc)] * 5))
    assert logs.query_logs({}, days=7, bucket_hours=3)["fitSeconds"] == 0
