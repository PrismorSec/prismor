"""A match in quoted text (``contextInert``) is reported, never as a block (#1048).

The hook already lets `grep -E "a|reboot" log` run. The stored finding, the
stderr line, the devlog, the dashboard and telemetry all said it was blocked.
Nothing here is executed."""
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

from prismor.runtime import devlog, explain_event, logs, runtime as rt, store
from prismor.runtime.enterprise import telemetry
from prismor.runtime.learning import _was_block

R, S = "re" + "boot", "shut" + "down"  # assembled so this file does not read as the command
GREP = f"grep -icE 'weights|{S}|queue' notes.txt"
REAL = f"sudo {R}"
RULE = "destructive-command"


def _hook(tmp_path, command, mode="enforce"):
    """One PreToolUse through the real hook entry point; returns (process, stored enrichments)."""
    ws, home = tmp_path / "ws", tmp_path / "home"
    ws.mkdir(exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PRISMOR_", "CLAUDE"))}
    env.update(PRISMOR_HOME=str(home), PYTHONPATH=str(Path(__file__).resolve().parents[1]))
    proc = subprocess.run(
        [sys.executable, "-m", "prismor.runtime.cli", "hook-dispatch", "--agent", "claude",
         "--workspace", str(ws), "--mode", mode],
        input=json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s1",
                          "cwd": str(ws), "tool_input": {"command": command}}),
        capture_output=True, text=True, encoding="utf-8", env=env, cwd=ws)
    conn = sqlite3.connect(home / "prismor.db")
    try:
        rows = [e for (e,) in conn.execute("SELECT enrichment_json FROM findings")]
    finally:
        conn.close()
    return proc, [e for e in rows if json.loads(e or "{}").get("ruleId") == RULE]


@pytest.mark.parametrize("command", [
    GREP, f"timeout 5 {GREP}", f'sudo -n grep -E "pending|{R} required" x',
    f'grep -iE "{R}|{S}|halt" log',
])
def test_hook_lets_quoted_text_run(tmp_path, command):
    proc, _ = _hook(tmp_path, command)
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("command", [
    REAL, f'echo "x;{R}" | sh', f'sudo sh -c "a|{R}"', f'grep -E "a|{R}" x; {R}',
])
def test_hook_still_blocks_what_runs(tmp_path, command):
    proc, rows = _hook(tmp_path, command)
    assert proc.returncode == 2, proc.stderr
    assert rows and all(_was_block(e) and "contextInert" not in json.loads(e) for e in rows)


@pytest.mark.parametrize("mode", ["enforce", "observe"])
def test_hook_stores_and_says_it_was_not_blocked(tmp_path, mode):
    proc, rows = _hook(tmp_path, GREP, mode)
    assert proc.returncode == 0
    assert len(rows) == 1 and json.loads(rows[0])["contextInert"] is True
    assert not _was_block(rows[0])
    line = next(ln for ln in proc.stderr.splitlines() if "[CRITICAL]" in ln)
    assert "quoted text, not blocked" in line and "instead:" not in line


def test_real_match_in_observe_mode_keeps_its_guidance(tmp_path):
    """The fix must not quiet a command that would really be blocked."""
    proc, _ = _hook(tmp_path, REAL, "observe")
    line = next(ln for ln in proc.stderr.splitlines() if "[CRITICAL]" in ln)
    assert "instead:" in line and "not blocked" not in line


@pytest.fixture
def sent(tmp_path, monkeypatch):
    """Two calls in one session, the quoted one first; returns their findings."""
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(rt, "_dispatch_telemetry", lambda **k: None)
    ws = tmp_path / "ws"
    ws.mkdir()

    def call(command, n):
        decision = rt.evaluate_tool_call(
            event={"type": "shell", "agent_event": "PreToolUse", "command": command,
                   "ts": datetime.now(timezone.utc).strftime(f"%Y-%m-%dT%H:%M:%S.{n}Z"),
                   "metadata": {"tool_name": "Bash", "raw": {
                       "tool_use_id": f"t{n}", "tool_input": {"command": command}}}},
            workspace=ws, agent="claude", mode="enforce", session_id="s1")
        return next(f for f in decision.findings if f.get("ruleId") == RULE)
    return ws, call


def test_local_views_count_only_the_real_block(sent):
    ws, call = sent
    conn = sqlite3.connect(store.get_db_path(ws))

    def seen():
        denied = [c["input"]["command"] for c in devlog._from_events(conn, "s1")[0] if c.get("denied")]
        counted = conn.execute(f"SELECT COUNT(*) FROM findings f WHERE {store._ENFORCED_SQL}").fetchone()[0]
        drawer = store.get_session_scoped_detail(ws, "s1")
        trail = [e["verdict"] for e in drawer["recent_events"]]
        return denied, counted, len(drawer["recent_blocked"]), trail.count("blocked"), len(logs.stops(1)["stops"])

    quoted = call(GREP, 1)
    assert quoted["contextInert"] and telemetry._verdict(quoted) == "observed"
    assert seen() == ([], 0, 0, 0, 0)
    with pytest.raises(LookupError):
        explain_event.explain_last(ws)

    real = call(REAL, 2)
    assert telemetry._verdict(real) == "blocked"
    denied, counted, listed, trail, stops = seen()
    assert denied == [REAL] and (counted, trail, stops) == (1, 1, 1) and listed == 1
    conn.close()


def test_session_reanalysis_keeps_the_flag(sent, tmp_path):
    """The whole-session save writes findings by a second path."""
    ws, call = sent
    finding = dict(call(GREP, 1), id="s2:x", eventIndex=0)
    store.save_session_snapshot(
        workspace=ws, session_id="s2", agent="claude", source="hook", repo_url=None,
        events=[{"ts": "2026-12-27T00:00:00Z", "type": "shell", "command": GREP}],
        analysis={"summary": {"riskScore": 0, "totalFindings": 1}, "findings": [finding], "feedMatches": []})
    conn = sqlite3.connect(store.get_db_path(ws))
    row = conn.execute("SELECT enrichment_json FROM findings WHERE session_id = 's2'").fetchone()[0]
    conn.close()
    assert json.loads(row)["contextInert"] is True and not _was_block(row)
