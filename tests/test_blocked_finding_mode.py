"""A call blocked by `--mode enforce` over an observe policy is stored as enforced.

The finding is saved before the block is decided, with the rule's observe mode.
If it is not re-saved, the dashboard shows the stopped call as "warned".
"""
import json
import sqlite3

from prismor.runtime import runtime as rt
from prismor.runtime.store import get_db_path


def test_enforce_hook_over_observe_policy_stores_block_as_enforced(tmp_path, monkeypatch):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("X=1\n")
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(rt, "_dispatch_telemetry", lambda **k: None)
    d = rt.evaluate_tool_call(
        event={"type": "file_read", "agent_event": "PreToolUse", "path": str(ws / ".env"),
               "ts": "2026-12-06T00:00:00Z", "metadata": {"tool_name": "Read"}},
        workspace=ws, agent="claude", mode="enforce", session_id="s1")
    assert d.blocking is not None and d.blocking["category"] == "secret_access"
    conn = sqlite3.connect(get_db_path(ws))
    rows = [json.loads(e) for (e,) in conn.execute(
        "SELECT enrichment_json FROM findings WHERE category = 'secret_access'")]
    assert rows and all(r.get("mode") == "enforce" and r.get("action") == "block" for r in rows)
