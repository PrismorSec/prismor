"""Tests for subagent action: step_up routing through one-shot & hold-open approvals."""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from prismor.runtime import approvals_local
from prismor.runtime.cli import main as cli_main


def _write_step_up_policy(ws: Path) -> None:
    (ws / ".prismor").mkdir(parents=True, exist_ok=True)
    (ws / ".prismor" / "policy.yaml").write_text(
        "rules:\n"
        "  - id: step-up-deploy\n"
        "    severity: HIGH\n"
        "    category: change_control\n"
        "    title: Deploy command requires approval\n"
        "    event_types: [shell]\n"
        "    fields: [command]\n"
        "    patterns: ['deploy-staging']\n"
        "    action: step_up\n"
        "    mode: enforce\n",
        encoding="utf-8",
    )


def _dispatch(ws: Path, home: Path, agent: str, payload: dict, monkeypatch, capsys):
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    try:
        rc = cli_main(["hook-dispatch", "--agent", agent, "--mode", "enforce", "--workspace", str(ws)])
        out = capsys.readouterr()
        return (0 if rc is None else rc), out.out, out.err
    except SystemExit as exc:
        out = capsys.readouterr()
        return exc.code, out.out, out.err


def test_claude_subagent_step_up_emits_approval_id_and_allows_once_after_approve(
    tmp_path: Path, monkeypatch, capsys,
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    _write_step_up_policy(ws)

    sub_payload = {
        "session_id": "sess-sub-1",
        "agent_id": "subagent-worker-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "deploy-staging --dry-run"},
    }

    # 1. Subagent hits step_up -> denied with `prismor approvals approve <id>` in reason
    rc1, out1, _ = _dispatch(ws, home, "claude", sub_payload, monkeypatch, capsys)
    assert rc1 == 0
    data1 = json.loads(out1.strip())
    hso1 = data1["hookSpecificOutput"]
    assert hso1["permissionDecision"] == "deny"
    reason1 = hso1["permissionDecisionReason"]
    assert "prismor approvals approve " in reason1

    pending = [r for r in approvals_local.list_requests() if r.get("status") == "pending"]
    assert len(pending) == 1
    req_id = pending[0]["id"]
    assert f"prismor approvals approve {req_id}" in reason1

    # 2. Human approves once -> subagent retries exact call -> allowed (no deny JSON)
    approvals_local.decide(req_id, "approved")
    rc2, out2, _ = _dispatch(ws, home, "claude", sub_payload, monkeypatch, capsys)
    assert rc2 == 0
    assert "deny" not in out2

    # 3. Second retry -> one-shot already consumed -> denied again with a fresh approval ID
    rc3, out3, _ = _dispatch(ws, home, "claude", sub_payload, monkeypatch, capsys)
    assert rc3 == 0
    data3 = json.loads(out3.strip())
    assert data3["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "prismor approvals approve " in data3["hookSpecificOutput"]["permissionDecisionReason"]


def test_claude_main_agent_step_up_still_asks_inline(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    _write_step_up_policy(ws)

    main_payload = {
        "session_id": "sess-main-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "deploy-staging"},
    }
    rc, out, _ = _dispatch(ws, home, "claude", main_payload, monkeypatch, capsys)
    assert rc == 0
    data = json.loads(out.strip())
    assert data["hookSpecificOutput"]["permissionDecision"] == "ask"


def test_subagent_step_up_hold_open_with_subagent_wait_env(tmp_path: Path, monkeypatch):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    _write_step_up_policy(ws)
    monkeypatch.setenv("PRISMOR_HOME", str(home))

    sub_payload = {
        "session_id": "sess-hold-sub",
        "agent_id": "subagent-hold-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "deploy-staging --hold"},
    }

    def approve_shortly():
        for _ in range(50):
            pending = [r for r in approvals_local.list_requests() if r.get("status") == "pending"]
            if pending:
                approvals_local.decide(pending[-1]["id"], "approved")
                return
            time.sleep(0.1)

    th = threading.Thread(target=approve_shortly, daemon=True)
    th.start()
    env = {
        **os.environ,
        "PRISMOR_HOME": str(home),
        "PRISMOR_APPROVAL_WAIT": "0",
        "PRISMOR_SUBAGENT_APPROVAL_WAIT": "5",
    }
    proc = subprocess.run(
        [sys.executable, "-m", "prismor.runtime.cli", "hook-dispatch",
         "--agent", "claude", "--mode", "enforce", "--workspace", str(ws)],
        input=json.dumps(sub_payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
    )
    th.join(timeout=5)
    assert proc.returncode == 0, proc.stderr
    assert "deny" not in proc.stdout
    assert "allowed once by human approval" in proc.stderr


def test_other_agents_subagents_route_step_up_to_one_shot_approval(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    _write_step_up_policy(ws)

    # Qwen subagent
    rc_q, out_q, _ = _dispatch(ws, home, "qwen", {
        "session_id": "s-q",
        "agent_id": "sub-q",
        "hook_event_name": "PreToolUse",
        "tool_name": "run_shell_command",
        "tool_input": {"command": "deploy-staging"},
    }, monkeypatch, capsys)
    assert rc_q == 0
    dq = json.loads(out_q.strip())["hookSpecificOutput"]
    assert dq["permissionDecision"] == "deny"
    assert "prismor approvals approve " in dq["permissionDecisionReason"]

    # Copilot subagent
    rc_c, out_c, _ = _dispatch(ws, home, "copilot", {
        "session_id": "s-c",
        "agent_id": "sub-c",
        "hook_event_name": "preToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "deploy-staging"},
    }, monkeypatch, capsys)
    assert rc_c == 0
    dc = json.loads(out_c.strip())
    assert dc["permissionDecision"] == "deny"
    assert "prismor approvals approve " in dc["permissionDecisionReason"]

    # Antigravity subagent
    rc_a, out_a, _ = _dispatch(ws, home, "antigravity", {
        "conversationId": "s-a",
        "agent_id": "sub-a",
        "workspacePaths": [str(ws)],
        "toolCall": {"name": "run_command", "args": {"CommandLine": "deploy-staging"}},
    }, monkeypatch, capsys)
    assert rc_a == 0
    da = json.loads(out_a.strip())
    assert da["decision"] == "deny"
    assert "prismor approvals approve " in da["reason"]
