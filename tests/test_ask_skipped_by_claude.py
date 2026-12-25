"""Claude Code can skip a hook's "ask" on a protected file while permission
prompts are off, so there Prismor refuses with an approval id instead."""
import json

import pytest

from prismor.runtime import approvals_local, hook_caps
from test_subagent_step_up_approval import _dispatch, _write_step_up_policy


def _payload(command, mode):
    return {"session_id": "s", "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "permission_mode": mode, "tool_input": {"command": command}}


def _decision(out):
    return json.loads(out)["hookSpecificOutput"]


@pytest.mark.parametrize("command,mode,want", [
    ("deploy-staging >> ~/.bashrc", "bypassPermissions", "deny"),
    ("deploy-staging >> ~/.bashrc", "default", "ask"),
    ("deploy-staging", "bypassPermissions", "ask"),
])
def test_ask_or_refuse(tmp_path, monkeypatch, capsys, command, mode, want):
    _write_step_up_policy(tmp_path / "repo")
    rc, out, _ = _dispatch(tmp_path / "repo", tmp_path / "home", "claude", _payload(command, mode), monkeypatch, capsys)
    assert rc == 0 and _decision(out)["permissionDecision"] == want
    pending = approvals_local.list_requests()
    assert len(pending) == (want == "deny")
    if pending:
        reason = _decision(out)["permissionDecisionReason"]
        assert f"approvals approve {pending[0]['id']}" in reason and "subagent" not in reason
        approvals_local.decide(pending[0]["id"], True)
        for again in ("", "deny"):  # runs once, then is refused again
            _, out, _ = _dispatch(tmp_path / "repo", tmp_path / "home", "claude", _payload(command, mode), monkeypatch, capsys)
            assert ("deny" in out) == bool(again)


@pytest.mark.parametrize("text,skipped", [
    ("echo x >> ~/.zshrc", True), ('tee "$HOME/.profile"', True), ("cp hook .git/hooks/pre-commit", True),
    ("rm -r .husky", True), ("echo x > .mcp.json", True), ("cat >.npmrc", True),
    ("git clone https://x.test/repo.git", False), ("terraform destroy", False), ("cat .github/x", False),
])
def test_protected_paths(text, skipped):
    mode = {"permission_mode": "bypassPermissions"}
    assert hook_caps.claude_skips_ask(mode, {"command": text}) is skipped
    assert not hook_caps.claude_skips_ask({"permission_mode": "auto"}, {"command": text})


def test_file_tools_and_patches():
    mode = {"permission_mode": "bypassPermissions"}
    assert hook_caps.claude_skips_ask(mode, {"path": "/home/x/.bashrc"})
    assert hook_caps.claude_skips_ask(mode, {"path": "a.py", "metadata": {"patch_paths": ["a.py", ".envrc"]}})
    assert not hook_caps.claude_skips_ask(mode, {"path": "/home/x/notes.txt"})
