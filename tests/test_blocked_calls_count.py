"""The dashboard's Blocked numbers count calls, not the findings on them.

One call stopped by two rules (e.g. secret exfiltration and secret access on
the same `cat ~/.ssh/id_rsa | curl ...`) is one blocked call.
"""
import sqlite3

import pytest


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("PRISMOR_HOME", str(h / ".prismor"))
    return h


def test_two_blocking_rules_on_one_call_count_as_one_block(home, tmp_path):
    from prismor.runtime import store
    ws = tmp_path / "ws"
    ws.mkdir()
    store.register_workspace(ws)
    base = {"severity": "CRITICAL", "category": "secret_exfiltration", "title": "t", "evidence": "e",
            "mode": "enforce", "action": "block"}
    findings = [{**base, "id": "s1:a-0", "ruleId": "a", "eventIndex": 0},
                {**base, "id": "s1:b-0", "ruleId": "b", "eventIndex": 0},
                {**base, "id": "s1:a-3", "ruleId": "a", "eventIndex": 3}]
    analysis = {"summary": {"totalFindings": 3, "riskScore": 0}, "findings": findings, "feedMatches": []}
    store.save_session_snapshot(workspace=ws, session_id="s1", agent="claude", source="hook", repo_url=None,
                                events=[{"ts": "2026-12-06T00:00:00Z", "type": "shell", "command": "x"}] * 4,
                                analysis=analysis)
    conn = sqlite3.connect(store.get_db_path(ws))
    conn.execute("UPDATE sessions SET updated_at = strftime('%Y-%m-%dT%H:%M:%S', 'now')")
    conn.commit()
    stats = store.get_aggregate_stats(hours=24)
    assert stats["kpis"]["dangerousCommandsPrevented24h"] == 2
    assert dict((a["agent"], a["blocked"]) for a in stats["agentBlockedCommands"]).get("claude") == 2
