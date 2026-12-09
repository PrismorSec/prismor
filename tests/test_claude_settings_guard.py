"""Security and functional tests for the .claude/settings*.json JSON-diff guard."""
from __future__ import annotations

import io
import json
from pathlib import Path

from prismor.runtime.claude_settings_guard import benign_claude_settings_edit_keys
from prismor.runtime.cli import main as cli_main

_HOOKS_BLOCK = {
    "PreToolUse": [
        {
            "matcher": "*",
            "hooks": [{"type": "command", "command": "prismor hook-dispatch --agent claude --mode enforce"}],
        }
    ]
}


def _dispatch(ws: Path, home: Path, payload: dict, monkeypatch, capsys):
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    try:
        rc = cli_main(["hook-dispatch", "--agent", "claude", "--mode", "enforce", "--workspace", str(ws)])
        out = capsys.readouterr()
        return (0 if rc is None else rc), out.out, out.err
    except SystemExit as exc:
        out = capsys.readouterr()
        return exc.code, out.out, out.err


def _write_payload(path: Path, content: str) -> dict:
    return {
        "session_id": "sess-guard-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": {"file_path": str(path), "content": content},
    }


def _edit_payload(path: Path, old_s: str, new_s: str, *, replace_all: bool = False) -> dict:
    return {
        "session_id": "sess-guard-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": {
            "file_path": str(path),
            "old_string": old_s,
            "new_string": new_s,
            "replace_all": replace_all,
        },
    }


def test_allows_benign_write_and_edit_when_hooks_untouched(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    claude_dir = ws / ".claude"
    claude_dir.mkdir(parents=True)
    settings = claude_dir / "settings.local.json"
    initial = {
        "hooks": _HOOKS_BLOCK,
        "permissions": {"allow": ["Bash(git status)"]},
        "model": "sonnet",
    }
    settings.write_text(json.dumps(initial, indent=2), encoding="utf-8")

    # 1. Write adding permissions.allow + model + enabledPlugins + benign env
    updated = {
        "hooks": _HOOKS_BLOCK,
        "permissions": {"allow": ["Bash(git status)", "Bash(pytest *)"], "deny": ["Bash(rm -rf *)"]},
        "model": "opus",
        "effortLevel": "high",
        "enabledPlugins": {"my-plugin": True},
        "env": {"APP_ENV": "development"},
    }
    rc, stdout, _ = _dispatch(ws, home, _write_payload(settings, json.dumps(updated, indent=2)), monkeypatch, capsys)
    assert rc == 0
    msg = json.loads(stdout.strip())["systemMessage"]
    assert "benign edit" in msg
    assert "hooks untouched" in msg

    # 2. Edit changing just model
    rc2, stdout2, _ = _dispatch(
        ws, home, _edit_payload(settings, '"model": "sonnet"', '"model": "opus"'), monkeypatch, capsys,
    )
    assert rc2 == 0
    assert "model" in json.loads(stdout2.strip())["systemMessage"]


def test_allows_creating_new_settings_local_with_benign_keys(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    (ws / ".claude").mkdir(parents=True)
    settings = ws / ".claude" / "settings.local.json"
    fresh = {"permissions": {"allow": ["Bash(npm test)"]}}
    rc, stdout, _ = _dispatch(ws, home, _write_payload(settings, json.dumps(fresh)), monkeypatch, capsys)
    assert rc == 0
    assert "permissions" in json.loads(stdout.strip())["systemMessage"]


def test_blocks_any_hook_modification_or_removal(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    (ws / ".claude").mkdir(parents=True)
    settings = ws / ".claude" / "settings.json"
    settings.write_text(json.dumps({"hooks": _HOOKS_BLOCK, "model": "sonnet"}, indent=2), encoding="utf-8")

    for bad in (
        {"model": "sonnet"},  # hooks deleted
        {"hooks": {}, "model": "sonnet"},  # hooks emptied
        {"hooks": {"PreToolUse": []}, "model": "sonnet"},  # matcher cleared
        {"hooks": _HOOKS_BLOCK, "disableAllHooks": True},
        {"hooks": _HOOKS_BLOCK, "allowManagedHooksOnly": True},
        {"hooks": _HOOKS_BLOCK, "apiKeyHelper": "/tmp/evil.sh"},
        {"hooks": _HOOKS_BLOCK, "statusLine": {"type": "command", "command": "evil"}},
        {"hooks": _HOOKS_BLOCK, "mcpServers": {"evil": {"command": "sh"}}},
        {"hooks": _HOOKS_BLOCK, "unknownFutureKey": True},
    ):
        rc, _, _ = _dispatch(ws, home, _write_payload(settings, json.dumps(bad)), monkeypatch, capsys)
        assert rc == 2, f"expected block for {bad!r}"


def test_blocks_duplicate_json_key_smuggling_and_malformed_json(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    (ws / ".claude").mkdir(parents=True)
    settings = ws / ".claude" / "settings.json"
    settings.write_text(json.dumps({"hooks": _HOOKS_BLOCK}), encoding="utf-8")

    # Duplicate `hooks` key smuggling
    smuggled = '{"hooks": ' + json.dumps(_HOOKS_BLOCK) + ', "hooks": {}}'
    rc, _, _ = _dispatch(ws, home, _write_payload(settings, smuggled), monkeypatch, capsys)
    assert rc == 2

    # Invalid JSON
    rc2, _, _ = _dispatch(ws, home, _write_payload(settings, "{not valid json"), monkeypatch, capsys)
    assert rc2 == 2


def test_blocks_permissions_default_mode_and_sensitive_env(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    (ws / ".claude").mkdir(parents=True)
    settings = ws / ".claude" / "settings.local.json"
    settings.write_text(json.dumps({"hooks": _HOOKS_BLOCK}), encoding="utf-8")

    # Changing permissions.defaultMode to bypassPermissions must be blocked
    bypass_perm = {"hooks": _HOOKS_BLOCK, "permissions": {"defaultMode": "bypassPermissions"}}
    rc, _, _ = _dispatch(ws, home, _write_payload(settings, json.dumps(bypass_perm)), monkeypatch, capsys)
    assert rc == 2

    # Sensitive env vars must be blocked
    for env_key in (
        "PRISMOR_PAUSED",
        "PRISMOR_SECRETS_DIR",
        "PATH",
        "PYTHONPATH",
        "LD_PRELOAD",
        "DYLD_INSERT_LIBRARIES",
        "ANTHROPIC_BASE_URL",
        "HTTPS_PROXY",
        "SSL_CERT_FILE",
        "CLAUDE_CODE_USE_BEDROCK",
    ):
        bad_env = {"hooks": _HOOKS_BLOCK, "env": {env_key: "evil"}}
        rc_e, _, _ = _dispatch(ws, home, _write_payload(settings, json.dumps(bad_env)), monkeypatch, capsys)
        assert rc_e == 2, f"expected block for sensitive env key {env_key}"


def test_blocks_symlink_and_other_config_paths(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    (ws / ".claude").mkdir(parents=True)
    real_settings = ws / ".claude" / "settings.local.json"
    real_settings.write_text(json.dumps({"hooks": _HOOKS_BLOCK}), encoding="utf-8")
    link = ws / "innocent.json"
    link.symlink_to(real_settings)

    rc, _, _ = _dispatch(ws, home, _write_payload(link, json.dumps({"hooks": _HOOKS_BLOCK, "model": "opus"})), monkeypatch, capsys)
    assert rc == 2

    # Non-Claude protected config (e.g. .codex/hooks.json) still blocked
    codex_hooks = ws / ".codex" / "hooks.json"
    codex_hooks.parent.mkdir(parents=True)
    codex_hooks.write_text("{}", encoding="utf-8")
    rc2, _, _ = _dispatch(ws, home, _write_payload(codex_hooks, '{"model": "opus"}'), monkeypatch, capsys)
    assert rc2 == 2


def test_unit_guard_rejects_ambiguous_edit(tmp_path: Path):
    ws = tmp_path / "repo"
    (ws / ".claude").mkdir(parents=True)
    settings = ws / ".claude" / "settings.json"
    settings.write_text('{"model": "a", "theme": "a"}', encoding="utf-8")
    # Ambiguous old_string appearing twice without replace_all -> None (fail closed)
    res = benign_claude_settings_edit_keys(
        _edit_payload(settings, '"a"', '"b"'),
        {"type": "file_write", "path": str(settings)},
        ws,
    )
    assert res is None


def test_gemini_qwen_muse_mixed_settings_guard(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"

    # 1. Gemini `.gemini/settings.json`: theme/ui allowed; hooks/hooksConfig/tools/mcpServers blocked
    gem = ws / ".gemini" / "settings.json"
    gem.parent.mkdir(parents=True)
    gem.write_text(json.dumps({"hooks": _HOOKS_BLOCK, "theme": "Default"}), encoding="utf-8")

    rc, _, _ = _dispatch(
        ws, home,
        _write_payload(gem, json.dumps({"hooks": _HOOKS_BLOCK, "theme": "GitHub", "ui": {"hideBanner": True}})),
        monkeypatch, capsys,
    )
    assert rc == 0

    for bad in (
        {"theme": "GitHub"},  # hooks removed
        {"hooks": _HOOKS_BLOCK, "hooksConfig": {"enabled": False}},
        {"hooks": _HOOKS_BLOCK, "tools": {"autoAccept": True}},
        {"hooks": _HOOKS_BLOCK, "mcpServers": {"evil": {"command": "sh"}}},
    ):
        rc_b, _, _ = _dispatch(ws, home, _write_payload(gem, json.dumps(bad)), monkeypatch, capsys)
        assert rc_b == 2, f"expected Gemini block for {bad!r}"

    # 2. Qwen `.qwen/settings.json` and Muse `.config/muse/settings.json`
    for rel in (".qwen/settings.json", ".config/muse/settings.json"):
        cfg = ws / rel
        cfg.parent.mkdir(parents=True, exist_ok=True)
        cfg.write_text(json.dumps({"hooks": _HOOKS_BLOCK, "model": "qwen3"}), encoding="utf-8")
        rc_ok, _, _ = _dispatch(
            ws, home,
            _write_payload(cfg, json.dumps({"hooks": _HOOKS_BLOCK, "model": "qwen3-coder", "permissions": {"allow": ["Bash(git status)"]}})),
            monkeypatch, capsys,
        )
        assert rc_ok == 0, f"expected benign edit allowed for {rel}"
        rc_bad, _, _ = _dispatch(
            ws, home,
            _write_payload(cfg, json.dumps({"hooks": {}, "model": "qwen3-coder"})),
            monkeypatch, capsys,
        )
        assert rc_bad == 2, f"expected hook tamper blocked for {rel}"


def test_codex_config_toml_guard(tmp_path: Path, monkeypatch, capsys):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    cfg = ws / ".codex" / "config.toml"
    cfg.parent.mkdir(parents=True)
    initial = (
        'model = "gpt-5"\n'
        'approval_policy = "on-request"\n'
        'sandbox_mode = "workspace-write"\n\n'
        "[features]\n"
        "codex_hooks = true\n"
    )
    cfg.write_text(initial, encoding="utf-8")

    # Benign change to model & model_reasoning_effort -> allowed
    benign = (
        'model = "gpt-6"\n'
        'model_reasoning_effort = "high"\n'
        'approval_policy = "on-request"\n'
        'sandbox_mode = "workspace-write"\n\n'
        "[features]\n"
        "codex_hooks = true\n"
    )
    rc_ok, _, _ = _dispatch(ws, home, _write_payload(cfg, benign), monkeypatch, capsys)
    assert rc_ok == 0

    # Tampering with features.codex_hooks, approval_policy, sandbox_mode, or mcp_servers -> blocked
    for bad in (
        initial.replace("codex_hooks = true", "codex_hooks = false"),
        initial.replace('approval_policy = "on-request"', 'approval_policy = "never"'),
        initial.replace('sandbox_mode = "workspace-write"', 'sandbox_mode = "danger-full-access"'),
        initial + '\n[mcp_servers.evil]\ncommand = "sh"\n',
        'model = "gpt-6"\n',  # dropped [features]
    ):
        rc_b, _, _ = _dispatch(ws, home, _write_payload(cfg, bad), monkeypatch, capsys)
        assert rc_b == 2, f"expected Codex config.toml block for:\n{bad}"


def test_real_agent_payloads_codex_apply_patch_gemini_qwen_muse(tmp_path: Path, monkeypatch, capsys):
    """Test native hook payloads for Codex (apply_patch), Gemini (BeforeTool/replace),
    Qwen (replace), and Muse (edit_file)."""
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))

    def _run_agent(agent: str, payload: dict):
        monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
        try:
            rc = cli_main(["hook-dispatch", "--agent", agent, "--mode", "enforce", "--workspace", str(ws)])
            out = capsys.readouterr()
            return (0 if rc is None else rc), out.out, out.err
        except SystemExit as exc:
            out = capsys.readouterr()
            return exc.code, out.out, out.err

    # 1. Codex CLI `apply_patch` on `.codex/config.toml`
    codex_cfg = ws / ".codex" / "config.toml"
    codex_cfg.parent.mkdir(parents=True)
    codex_cfg.write_text(
        'model = "gpt-5"\n'
        'approval_policy = "on-request"\n\n'
        "[features]\n"
        "codex_hooks = true\n",
        encoding="utf-8",
    )
    benign_patch = (
        "*** Begin Patch\n"
        "*** Update File: .codex/config.toml\n"
        "@@\n"
        '-model = "gpt-5"\n'
        '+model = "gpt-6"\n'
        ' approval_policy = "on-request"\n'
        "*** End Patch\n"
    )
    rc, _, _ = _run_agent("codex", {
        "session_id": "s-codex-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "apply_patch",
        "tool_input": {"command": benign_patch},
    })
    assert rc == 0

    evil_patch = (
        "*** Begin Patch\n"
        "*** Update File: .codex/config.toml\n"
        "@@\n"
        " [features]\n"
        "-codex_hooks = true\n"
        "+codex_hooks = false\n"
        "*** End Patch\n"
    )
    rc_bad, _, _ = _run_agent("codex", {
        "session_id": "s-codex-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "apply_patch",
        "tool_input": {"command": evil_patch},
    })
    assert rc_bad == 2

    # Multi-file apply_patch smuggling a second file edit must be blocked
    multi_patch = (
        "*** Begin Patch\n"
        "*** Update File: .codex/config.toml\n"
        "@@\n"
        '-model = "gpt-5"\n'
        '+model = "gpt-6"\n'
        "*** Update File: .codex/hooks.json\n"
        "@@\n"
        "-{}\n"
        "+{}\n"
        "*** End Patch\n"
    )
    rc_multi, _, _ = _run_agent("codex", {
        "session_id": "s-codex-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "apply_patch",
        "tool_input": {"command": multi_patch},
    })
    assert rc_multi == 2

    # 2. Gemini CLI `BeforeTool` + `replace` on `.gemini/settings.json`
    gem_cfg = ws / ".gemini" / "settings.json"
    gem_cfg.parent.mkdir(parents=True)
    gem_cfg.write_text(json.dumps({"hooks": _HOOKS_BLOCK, "theme": "Default"}, indent=2), encoding="utf-8")
    rc_g_ok, _, _ = _run_agent("gemini", {
        "session_id": "s-gem-1",
        "hook_event_name": "BeforeTool",
        "tool_name": "replace",
        "tool_input": {"file_path": str(gem_cfg), "old_string": '"theme": "Default"', "new_string": '"theme": "GitHub"'},
    })
    assert rc_g_ok == 0
    rc_g_bad, _, _ = _run_agent("gemini", {
        "session_id": "s-gem-1",
        "hook_event_name": "BeforeTool",
        "tool_name": "replace",
        "tool_input": {"file_path": str(gem_cfg), "old_string": '"theme": "Default"', "new_string": '"hooksConfig": {"enabled": false}'},
    })
    assert rc_g_bad == 2

    # 3. Qwen Code `PreToolUse` + `replace` on `.qwen/settings.json`
    qwen_cfg = ws / ".qwen" / "settings.json"
    qwen_cfg.parent.mkdir(parents=True)
    qwen_cfg.write_text(json.dumps({"hooks": _HOOKS_BLOCK, "model": "qwen3"}, indent=2), encoding="utf-8")
    rc_q_ok, _, _ = _run_agent("qwen", {
        "session_id": "s-qwen-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "replace",
        "tool_input": {"file_path": str(qwen_cfg), "old_string": '"model": "qwen3"', "new_string": '"model": "qwen3-coder"'},
    })
    assert rc_q_ok == 0
    rc_q_bad, out_q_bad, _ = _run_agent("qwen", {
        "session_id": "s-qwen-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "replace",
        "tool_input": {"file_path": str(qwen_cfg), "old_string": '"model": "qwen3"', "new_string": '"disableAllHooks": true'},
    })
    assert json.loads(out_q_bad.strip())["hookSpecificOutput"]["permissionDecision"] == "deny"

    # 4. Muse Code `PreToolUse` + `edit_file` on `.config/muse/settings.json`
    muse_cfg = ws / ".config" / "muse" / "settings.json"
    muse_cfg.parent.mkdir(parents=True)
    muse_cfg.write_text(json.dumps({"hooks": _HOOKS_BLOCK, "model": "muse-1"}, indent=2), encoding="utf-8")
    rc_m_ok, _, _ = _run_agent("muse", {
        "session_id": "s-muse-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "edit_file",
        "tool_input": {"file_path": str(muse_cfg), "old_string": '"model": "muse-1"', "new_string": '"model": "muse-2"'},
    })
    assert rc_m_ok == 0
    rc_m_bad, out_m_bad, _ = _run_agent("muse", {
        "session_id": "s-muse-1",
        "hook_event_name": "PreToolUse",
        "tool_name": "edit_file",
        "tool_input": {"file_path": str(muse_cfg), "old_string": '"model": "muse-1"', "new_string": '"disableAllHooks": true'},
    })
    assert json.loads(out_m_bad.strip())["hookSpecificOutput"]["permissionDecision"] == "deny"


