"""A tool call's pre- and post-call hook rows count as one call on the dashboard.

Both phases are stored with the same type and text, so counting rows showed
every call twice: Calls screened, network calls per host, dependency usage.
An agent that only reports post-call rows still counts.
"""
from datetime import datetime, timezone

import pytest


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("PRISMOR_HOME", str(h / ".prismor"))
    return h


def _session(store, ws, sid, phases):
    now = datetime.now(timezone.utc).isoformat()
    events = [{"ts": now, "type": "shell", "agent_event": p,
               "command": "curl -s https://api.github.com/user && npm install left-pad"}
              for p in phases]
    store.save_session_snapshot(workspace=ws, session_id=sid, agent="claude", source="hook", repo_url=None,
                                events=events,
                                analysis={"summary": {"totalFindings": 0, "riskScore": 0},
                                          "findings": [], "feedMatches": []})


def test_pre_and_post_rows_count_as_one_call(home, tmp_path):
    from prismor.runtime import store
    ws = tmp_path / "ws"
    ws.mkdir()
    store.register_workspace(ws)
    _session(store, ws, "both", ["PreToolUse", "PostToolUse"])
    _session(store, ws, "post-only", ["postToolUse"])

    assert store.get_aggregate_stats(hours=24)["kpis"]["toolCallsInspected24h"] == 2
    hosts = {h["host"]: h["calls"] for h in store.get_network_calls(hours=24)["hosts"]}
    assert hosts == {"api.github.com": 2}
    pkgs = [r for r in store.get_dependency_usage(hours=24)["rows"] if r["part"] == "package"]
    assert sorted((r["session"], r["calls"]) for r in pkgs) == [("both", 1), ("post-only", 1)]
