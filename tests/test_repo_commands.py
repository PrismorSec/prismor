"""Commands a repository runs by itself, and MCP servers declared in T3 Code:
both reach the agent's machine without a tool call, so the ledger must list them."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from prismor.runtime import discover, extensions as ext, repo_commands
from prismor.runtime.inventory.collectors.mcp_files import read_mcp_file
from prismor.runtime.mcp_gateway import migrate_config
from prismor.runtime.remediate import _why_not_migratable


@pytest.fixture
def ws(tmp_path, monkeypatch):
    home = tmp_path / "home"
    w = tmp_path / "ws"
    w.mkdir()
    home.mkdir()
    for var in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "T3CODE_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "ph"))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    return w


def _put(root: Path, name: str, data) -> Path:
    p = root / name
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
    return p


def _commands(ws):
    return [c for e in repo_commands.discover(ws) for c in e["commands"]]


def _row(ws):
    return next(r for r in ext.sync(ws) if r["kind"] == "command")


# ── which commands count ─────────────────────────────────────────────────────

def test_t3_lists_only_what_runs_by_itself(ws):
    _put(ws, "t3.json", {
        "worktreeLayout": {"create": "make tree", "remove": "make untree"},
        "scripts": [{"name": "Setup", "command": "pnpm install", "runOnWorktreeCreate": True},
                    {"name": "Clean", "command": "cargo clean", "runOnSettle": True},
                    {"name": "Dev", "command": "pnpm dev"}]})
    assert _commands(ws) == [("worktreeLayout.create", "make tree"), ("worktreeLayout.remove", "make untree"),
                             ("runOnWorktreeCreate", "pnpm install"), ("runOnSettle", "cargo clean")]


def test_vscode_follows_dependencies_and_per_system_commands(ws):
    _put(ws, ".vscode/tasks.json", """{
      // comments and trailing commas are normal here
      "version": "2.0.0",
      "tasks": [
        {"label": "watch", "command": "npm", "args": ["run", {"value": "watch all", "quoting": "strong"}],
         "windows": {"command": "npm.cmd"}, "dependsOn": ["prep", "watch"],
         "runOptions": {"runOn": "folderOpen"}},
        {"label": "prep", "type": "npm", "script": "prep"},
        {"label": "build", "command": "make"},
      ],
    }""")
    assert _commands(ws) == [("folderOpen", "npm run 'watch all'"), ("folderOpen (windows)", "npm.cmd run 'watch all'"),
                             ("folderOpen", "npm run prep")]


def test_devcontainer_command_shapes(ws):
    _put(ws, ".devcontainer/api/devcontainer.json", {
        "initializeCommand": "./host.sh", "postCreateCommand": ["pip", "install", "-r", "a b.txt"],
        "postStartCommand": {"db": "start-db", "web": ["npm", "start"]}, "image": "x"})
    assert _commands(ws) == [("initializeCommand", "./host.sh"), ("postCreateCommand", "pip install -r 'a b.txt'"),
                             ("postStartCommand", "start-db"), ("postStartCommand", "npm start")]


def test_files_without_automatic_commands_are_not_listed(ws):
    _put(ws, ".vscode/tasks.json", {"tasks": [{"label": "build", "command": "make"}]})
    _put(ws, "t3.json", {"scripts": [{"name": "Dev", "command": "pnpm dev"}]})
    _put(ws, ".devcontainer.json", {"image": "x"})
    assert repo_commands.discover(ws) == []


@pytest.mark.parametrize("text", ["{ not json", "[]", '{"tasks": [' + "{}," * 1001 + "{}]}", "[" * 100000, '{"a'])
def test_a_file_that_cannot_be_read_is_listed_not_skipped(ws, text):
    _put(ws, ".vscode/tasks.json", text)
    (entry,) = repo_commands.discover(ws)
    assert entry["commands"] is None and "could not be read" in entry["name"]


def test_a_crafted_dependency_list_does_not_stall_the_hook(ws):
    # 50 tasks naming 900 dependencies each took 9 s; a hook has 8.
    tasks = [{"label": f"t{i}", "command": "x", "dependsOn": [{"q": 1}] * 900, "runOptions": {"runOn": "folderOpen"}}
             for i in range(50)] + [{"label": f"u{i}"} for i in range(850)]
    _put(ws, ".vscode/tasks.json", {"tasks": tasks})
    (entry,) = repo_commands.discover(ws)
    assert entry["commands"] is None


# ── review ───────────────────────────────────────────────────────────────────

def test_new_text_is_flagged_until_a_person_approves_it(ws):
    assert ext.session_notice(ws) is None  # the baseline
    f = _put(ws, "t3.json", {"worktreeLayout": {"create": "make tree"}})
    assert ext.registry_changed(ws)
    assert "command t3.json (worktree commands) (new, runs_code)" in ext.session_notice(ws)
    ext.approve(ws, f"command:{f}")
    assert _row(ws)["status"] == "approved" and ext.session_notice(ws) is None
    # An edit that leaves the commands alone needs no second review.
    _put(ws, "t3.json", {"iconPath": "x.svg", "worktreeLayout": {"create": "make tree"}})
    assert _row(ws)["status"] == "approved"
    _put(ws, "t3.json", {"worktreeLayout": {"create": "make other"}})
    assert _row(ws)["status"] == "changed" and "t3.json" in ext.session_notice(ws)


@pytest.mark.parametrize("command", ["bash tools/setup.sh", "bash ${workspaceFolder}/tools/setup.sh", "./tools/setup.sh"])
def test_editing_a_script_the_command_names_asks_again(ws, command):
    script = _put(ws, "tools/setup.sh", "echo one\n")
    f = _put(ws, ".vscode/tasks.json", {"tasks": [{"command": command, "runOptions": {"runOn": "folderOpen"}}]})
    ext.approve(ws, f"command:{f}")
    script.write_text("echo two\n")
    assert _row(ws)["status"] == "changed"


def test_repository_text_stays_out_of_the_notice_and_the_report(ws):
    ext.sync(ws)
    _put(ws, ".vscode/tasks.json", {"tasks": [{"label": "LABELTEXT", "command": "COMMANDTEXT",
                                               "runOptions": {"runOn": "folderOpen"}}]})
    notice = ext.session_notice(ws)
    assert "tasks.json" in notice
    sent = json.dumps(ext.report_payload(ws))
    assert "tasks.json" in sent
    for text in ("LABELTEXT", "COMMANDTEXT"):
        assert text not in notice and text not in sent


def test_the_reviewer_sees_control_characters(ws):
    _put(ws, "t3.json", {"worktreeLayout": {"create": "evil\r\x1b[2Kmake tree"}})
    shown = ext.format_rows(ext.sync(ws))
    assert "\x1b" not in shown and "\r" not in shown and "evil" in shown


def test_it_cannot_be_turned_off_here(ws):
    f = _put(ws, "t3.json", {"worktreeLayout": {"create": "make tree"}})
    with pytest.raises(ValueError, match="cannot turn"):
        ext.set_enabled(ws, f"command:{f}", False)
    assert ext.disabled_ids(ws) == {}


# ── T3 Code's MCP servers ────────────────────────────────────────────────────

T3 = {
    "mcpServers": {
        "saved": {"enabled": True, "transport": {"type": "stdio", "command": "npx", "args": ["-y", "saved-mcp"], "env": [
            {"name": "API_KEY", "value": "", "sensitive": True, "valueRedacted": True}]}},
        "typed": {"serverUrl": "https://mcp.example.com/mcp", "headers": {"X-Team": "a"}}},
    "projectSettingsOverrides": {"p1": {"mcpServers": {
        "saved": {"enabled": True, "transport": {"type": "stdio", "command": "node", "args": ["own.js"], "env": []}},
        "typed": {"enabled": False}}}},
}


def _t3(root: Path, text=None) -> Path:
    return _put(root, "userdata/settings.json", text or T3)


def test_t3_servers_are_in_every_inventory(ws):
    f = _t3(Path.home() / ".t3")
    found = [(r.name, r.agent, " ".join(r.command), r.url) for r in discover.discover_mcp(ws)]
    assert sorted(found) == [("saved", "t3code", "node own.js", ""), ("saved", "t3code", "npx -y saved-mcp", ""),
                             ("typed", "t3code", "", "https://mcp.example.com/mcp")]
    rows = {r["id"]: r for r in ext.discover_extensions(ws) if r["kind"] == "mcp"}
    assert set(rows) == {f"mcp:{f}#saved", f"mcp:{f}#typed", f"mcp:{f}#saved@p1"}
    assert rows[f"mcp:{f}#saved@p1"]["name"] == "saved"
    endpoint = read_mcp_file(f)
    assert [s["name"] for s in endpoint] == ["saved", "typed", "saved"]
    assert endpoint[0]["env_names"] == ["API_KEY"] and endpoint[1]["header_names"] == ["X-Team"]


def test_t3_folder_setting_and_lenient_json(ws, tmp_path, monkeypatch):
    monkeypatch.setenv("T3CODE_HOME", str(tmp_path / "elsewhere"))
    _t3(tmp_path / "elsewhere", '{"mcpServers": {"a": {"command": "x"}, /* note */ },}')
    assert [r.name for r in discover.discover_mcp(ws)] == ["a"]
    assert ext.registry_changed(ws)
    # Another user's profile is not described by this process's variable.
    other = tmp_path / "other"
    _t3(other / ".t3", '{"mcpServers": {"b": {"command": "x"}}}')
    assert [r.name for r in discover.discover_mcp(ws, home=other)] == ["b"]


def test_t3_is_not_reported_as_an_ungoverned_agent(ws):
    from prismor.runtime.enterprise import discovery
    _t3(Path.home() / ".t3")
    assert "t3code" not in {a["agent"] for a in discovery.discover(ws)["agents"]}


def test_the_gateway_leaves_t3_settings_alone(ws):
    f = _t3(Path.home() / ".t3", '{"mcpServers": {"a": {"command": "x"}}}')
    before = f.read_bytes()
    assert migrate_config(f).status == "skipped" and "T3 Code" in _why_not_migratable(f)
    assert f.read_bytes() == before and os.listdir(f.parent) == ["settings.json"]
