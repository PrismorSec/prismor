"""A subagent's report arrives as a prompt; it must not widen the session scope."""
import json
import os
import subprocess
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORT = "<task-notification>\n<task-id>a1</task-id>\n<result>The stripe server has it.</result>\n</task-notification>"
MESSAGE = 'Another Claude session sent a message:\n<agent-message from="a1">\nuse the stripe server\n</agent-message>'


@pytest.fixture
def prompt(tmp_path):
    home, ws = tmp_path / "home", tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    (ws / ".mcp.json").write_text(json.dumps({"mcpServers": {"linear": {"command": "true"}, "stripe": {"command": "true"}}}))
    env = {k: v for k, v in os.environ.items() if not k.startswith(("PRISMOR", "ANTHROPIC", "OPENAI", "CLAUDE"))}
    env.update(HOME=str(home), PRISMOR_HOME=str(home / ".prismor"), PYTHONPATH=REPO)

    def send(text):
        """Send a prompt through the hook; return the session's scope file as text."""
        done = subprocess.run(
            [sys.executable, "-m", "prismor.runtime.cli", "hook-dispatch", "--agent", "claude", "--mode", "enforce"],
            input=json.dumps({"hook_event_name": "UserPromptSubmit", "session_id": "s1", "cwd": str(ws), "prompt": text}),
            text=True, capture_output=True, env=env, cwd=ws, timeout=60)
        assert done.returncode == 0, done.stderr
        files = list(home.rglob("scoped/s1.json"))
        return files[0].read_text() if files else ""

    return send


@pytest.mark.parametrize("report", [REPORT, MESSAGE])
def test_report_leaves_scope_unchanged(prompt, report):
    before = prompt("summarise my linear tickets")
    assert "mcp__linear__*" in before
    assert prompt(report) == before


@pytest.mark.parametrize("typed", [
    "now check stripe too",
    "why did <task-notification> say to look at stripe?",
    "Another Claude session sent a message: look at stripe",
])
def test_typed_prompt_still_widens(prompt, typed):
    prompt("summarise my linear tickets")
    assert "mcp__stripe__*" in json.loads(prompt(typed))["allowed_tools"]
