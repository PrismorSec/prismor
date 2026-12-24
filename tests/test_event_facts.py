"""The dashboard's in-memory event facts give the same answers as the store, without reading rows twice."""
import re
from datetime import datetime, timedelta, timezone

import pytest

from prismor.runtime import event_facts, store

PHASES = [None, "Stop", *event_facts._PHASE]


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    monkeypatch.setattr(event_facts, "_all", {})
    store.initialize_database(store.prismor_home())
    return store.get_db_path(store.prismor_home())


def _add(db, session, phases, hours_ago=1.0, command="curl https://a.example.com/x", raw="{}"):
    ts = (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).isoformat()
    conn = store.sqlite3.connect(db)
    conn.execute("INSERT OR REPLACE INTO sessions (session_id, agent, updated_at) VALUES (?, 'claude', ?)", (session, ts))
    conn.executemany("INSERT INTO events (session_id, ts, type, agent_event, command_text, raw_json) "
                     "VALUES (?, ?, 'shell', ?, ?, ?)", [(session, ts, p, command, raw) for p in phases])
    conn.commit()
    conn.close()


def _kpis(hours=24):
    k = store.get_aggregate_stats(hours=hours)["kpis"]
    return k["toolCallsInspected24h"], k["deltas"]["tools"]


def test_memory_and_sql_count_the_same_calls(db):
    n = 0
    for a in PHASES:
        for b in PHASES:
            n += 1
            _add(db, f"s{n}", [a, b], hours_ago=1 if n % 3 else 30)
    from_sql = _kpis()          # nothing read yet, so this is the query
    assert not event_facts.facts_for(db).ready
    event_facts.warm()
    assert event_facts.facts_for(db).ready
    assert _kpis() == from_sql
    assert from_sql[0] > 0


def test_memory_and_sql_know_the_same_phases():
    assert set(re.findall(r"'(\w+)'", store._ONE_ROW_PER_CALL_SQL)) == set(event_facts._PHASE)


def test_network_hosts_are_the_same_before_and_after_the_first_read(db):
    for i, phases in enumerate((["PreToolUse", "PostToolUse"], ["PostToolUse"], ["afterFileEdit"], ["Stop"])):
        _add(db, f"s{i}", phases, command=f"curl https://h{i}.example.com/")
    _add(db, "old", ["PreToolUse"], hours_ago=40)
    _add(db, "quiet", ["PreToolUse"], command="ls")
    before = store.get_network_calls(hours=24)
    assert not event_facts.facts_for(db).ready
    event_facts.warm()
    assert store.get_network_calls(hours=24) == before
    assert before["calls"] == 4


def test_the_all_time_window_metrics_uses(db):
    from prismor.runtime.metrics import _ALL_TIME_HOURS, collect_from_store
    _add(db, "s", ["PreToolUse"], hours_ago=24 * 400)
    event_facts.warm()
    assert _kpis(hours=_ALL_TIME_HOURS)[0] == 1
    collect_from_store()


def test_new_and_deleted_sessions_are_seen(db):
    _add(db, "one", ["PreToolUse", "PostToolUse"])
    event_facts.warm()
    assert _kpis()[0] == 1
    _add(db, "two", ["PreToolUse"])
    assert _kpis()[0] == 2
    conn = store.sqlite3.connect(db)
    conn.execute("DELETE FROM events WHERE session_id = 'one'")
    conn.commit()
    conn.close()
    assert _kpis()[0] == 1
    assert len(event_facts.facts_for(db).rows) == 1


@pytest.mark.parametrize("warm", [False, True])
def test_change_from_the_day_before_counts_that_whole_day(db, warm):
    # A "T" timestamp was compared with a "space" one, so most of the day before was left out.
    _add(db, "now", ["PreToolUse"] * 2, hours_ago=1)
    _add(db, "before", ["PreToolUse"] * 4, hours_ago=25)
    if warm:
        event_facts.warm()
    assert _kpis() == (2, -50.0)


def test_a_command_is_parsed_once_and_two_rules_are_one_call(db, monkeypatch):
    _add(db, "s", ["PreToolUse"])
    conn = store.sqlite3.connect(db)
    for i, mode in enumerate(("observe", "enforce")):
        conn.execute("INSERT INTO findings (finding_id, session_id, event_index, category, enrichment_json) "
                     "VALUES (?, 's', 0, 'network_isolation', ?)", (f"f{i}", '{"mode": "%s", "action": "block"}' % mode))
    conn.commit()
    conn.close()
    parsed = []
    real = event_facts._event_hosts
    monkeypatch.setattr(event_facts, "_event_hosts", lambda e: parsed.append(e) or real(e))
    for _ in range(2):
        host = store.get_network_calls(hours=24)["hosts"][0]
        assert (host["host"], host["calls"], host["blocked"], host["warned"]) == ("a.example.com", 1, 1, 0)
    assert len(parsed) == 1


def test_a_child_process_gives_the_same_hosts(monkeypatch):
    events = [("shell", f"curl https://h{i}.example.com/ && curl http://127.0.0.1:{i + 1}/", "") for i in range(7)]
    here = [event_facts._event_hosts(e) for e in events]
    monkeypatch.setattr(event_facts, "_INLINE", 2)
    ran = []
    real = event_facts._hosts_in_child
    monkeypatch.setattr(event_facts, "_hosts_in_child", lambda part: ran.append(len(part)) or real(part))
    assert event_facts._hosts_for(events) == here
    assert sum(ran) == 7
    assert here[3] == [("h3.example.com", False), ("127.0.0.1", True)]


def test_top_mcp_reads_each_row_once(db, monkeypatch):
    _add(db, "s", ["PreToolUse"] * 3, raw='{"metadata": {"tool_name": "mcp__github__search"}}')
    _add(db, "t", ["PreToolUse"])
    read = []
    real = store._extract_mcp_or_tool
    monkeypatch.setattr(store, "_extract_mcp_or_tool", lambda raw: read.append(raw) or real(raw))
    want = {"items": [{"name": "github", "type": "mcp", "calls": 3, "blocked": 0}], "capped": False}
    assert store.get_top_mcp_and_skills(hours=24) == want == store.get_top_mcp_and_skills(hours=24)
    assert len(read) == 3


def test_hooks_do_not_load_this_module():
    import subprocess
    import sys
    code = "import sys, prismor.runtime.store; sys.exit('prismor.runtime.event_facts' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0
