"""Sweep must read big agent transcripts and cover Copilot, Gemini and opencode."""
from prismor.runtime import sweep


def test_gitleaks_size_cap_covers_large_transcripts(monkeypatch, tmp_path):
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd

    monkeypatch.setattr(sweep.subprocess, "run", fake_run)
    sweep._scan_directory("gitleaks", tmp_path)
    cmd = seen["cmd"]
    cap = int(cmd[cmd.index("--max-target-megabytes") + 1])
    assert cap >= 100, "a 1 MB cap skipped over half of real transcripts"


def test_more_agent_dirs_are_swept():
    for tool in ("copilot", "gemini", "opencode"):
        assert tool in sweep.TOOL_DIRS


def test_token_files_the_tools_need_are_not_redacted():
    assert sweep._is_config_file("/home/u/.gemini/oauth_creds.json")
    assert sweep._is_config_file("/home/u/.copilot/mcp-config.json")
    # transcripts are still redactable
    assert not sweep._is_config_file("/home/u/.copilot/session-state/x/events.jsonl")
