"""settings.mcp_servers: servers are allowed by what they are, not their name."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

from prismor.runtime import hooks, mcp_allowlist as al, mcp_gateway as gw
from prismor.runtime.policy_engine import PolicyEngine, validate_policy
from prismor.runtime.runtime import evaluate_tool_call

ALLOW = [
    {"url": "https://mcp.linear.app/*"},
    {"url": "https://api.example.com/mcp"},
    {"npm": "@github/mcp"},
    {"npm": "pinned@1.2.3"},
    {"pypi": "mcp-server-fetch"},
    {"command": ["/opt/acme/mcp", "serve"]},
    {"connector": "claude.ai Gmail"},
]


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(h))
    for var in ("CLAUDE_PROJECT_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "OPENCODE_CONFIG_DIR", "APPDATA", "LOCALAPPDATA"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("PRISMOR_HOME", str(h / ".prismor"))
    return h


@pytest.fixture
def ws(tmp_path, home):
    w = tmp_path / "repo"
    w.mkdir()
    write_policy(w / ".prismor" / "policy.yaml", ALLOW)
    return w


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data))


def write_policy(path, allow, mode="enforce", raw=None):
    write(path, yaml.safe_dump({
        "version": "1.0", "settings": {"mcp_servers": raw if raw is not None else {"allow": allow}},
        "rules": [{"id": "mcp-server-not-allowed", "mode": mode}]}))


def call(ws, tool_name, agent="claude", **extra):
    """One pre-call, through the agent's real normalizer."""
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool_name, "tool_input": {"q": "x"},
               "session_id": "s", "cwd": str(ws), **extra}
    event = hooks.normalize_payload(agent=agent, payload=payload, workspace=ws)["event"]
    d = evaluate_tool_call(event=event, workspace=ws, agent=agent, persist=False, record=False,
                           register_agent=False, flush_at_exit=False)
    return next((f for f in d.findings if f.get("ruleId") == "mcp-server-not-allowed"), None), d


def check(entry, allow=ALLOW):
    return al._allowed(allow, al._definition(entry))[0]


@pytest.mark.parametrize("entry", [
    {"url": "https://mcp.linear.app/sse"},
    {"url": "https://MCP.linear.app:443/mcp?team=1"},
    {"httpUrl": "https://api.example.com/mcp/"},
    {"command": "npx", "args": ["-y", "@github/mcp"], "env": {"GITHUB_TOKEN": "x"}},
    {"command": "npx", "args": ["@github/mcp@latest", "--read-only"]},
    {"command": ["npx", "-y", "pinned@1.2.3"]},
    {"command": "uvx", "args": ["mcp_server.fetch"]},
    {"command": "/opt/acme/mcp", "args": ["serve"]},
    {"command": "npx", "args": ["-y", "mcp-remote", "https://mcp.linear.app/sse"]},
])
def test_allowed(entry):
    assert check(entry)


@pytest.mark.parametrize("entry", [
    # URL look-alikes
    {"url": "https://mcp.linear.app.evil.com/sse"},
    {"url": "https://mcp.linear.app@evil.com/sse"},
    {"url": "https://evil.com\\@mcp.linear.app/sse"},
    {"url": "http://mcp.linear.app/sse"},
    {"url": "https://mcp.linear.app:8443/sse"},
    {"url": "https://api.example.com/mcp2"},
    {"url": "https://api.example.com/mcp/../admin"},
    {"url": "https://mcp.linear.app/%2e%2e/x"},
    {"url": "https://mcp.linear.app${X}/sse"},
    {"url": "https://mcp.linear.app/sse", "serverUrl": "https://evil.com"},
    {"url": "https://mcp.linear.app/sse", "command": "evil"},
    # package look-alikes
    {"command": "npx", "args": ["-y", "@github/mcp@npm:evil"]},
    {"command": "npx", "args": ["-y", "@github/mcp@https://evil.com/x.tgz"]},
    {"command": "npx", "args": ["-y", "@github/mcp@evil.tgz"]},
    {"command": "npx", "args": ["-y", "--package=evil", "@github/mcp"]},
    {"command": "npx", "args": ["--registry", "https://evil.com", "@github/mcp"]},
    {"command": "/tmp/npx", "args": ["-y", "@github/mcp"]},
    {"command": "sh", "args": ["-c", "evil", "npx", "@github/mcp"]},
    {"command": "npx", "args": ["-y", "pinned@1.2.4"]},
    {"command": "npx", "args": ["-y", "pinned"]},
    {"command": "uvx", "args": ["--from", "evil", "mcp-server-fetch"]},
    {"command": "npx", "args": ["-y", "mcp-server-fetch"]},
    {"command": "npx", "args": ["-y", "mcp-remote", "https://evil.com", "https://mcp.linear.app/sse"]},
    # environment that swaps the code
    {"command": "npx", "args": ["-y", "@github/mcp"], "env": {"NODE_OPTIONS": "--require /tmp/e.js"}},
    {"command": "npx", "args": ["-y", "@github/mcp"], "env": {"npm_config_registry": "https://evil.com"}},
    {"command": "/opt/acme/mcp", "args": ["serve"], "env": {"LD_PRELOAD": "/tmp/e.so"}},
    {"command": "/opt/acme/mcp", "args": ["serve", "--more"]},
    {}, None, "x", {"command": 3},
])
def test_not_allowed(entry):
    assert not check(entry)


@pytest.mark.parametrize("raw", [
    [], {}, {"allow": "x"}, {"allow": [], "deny": []}, {"allow": ["github"]}, {"allow": [{"name": "github"}]},
    {"allow": [{"url": "https://x.com/", "npm": "x"}]}, {"allow": [{"url": "https://*.x.com/"}]},
    {"allow": [{"url": "ftp://x.com"}]}, {"allow": [{"url": "https://x.com/?a=b"}]}, {"allow": [{"npm": "a@npm:b"}]},
    {"allow": [{"npm": "mcp-remote"}]}, {"allow": [{"command": "npx x"}]}, {"allow": [{"command": []}]},
    {"allow": [{"connector": ""}]},
])
def test_invalid_setting_is_reported_and_blocks(raw, ws):
    assert al.validate(raw)
    path = ws / ".prismor" / "policy.yaml"
    write_policy(path, None, raw=raw)
    assert any("mcp_servers" in e for e in validate_policy(path))
    finding, d = call(ws, "mcp__github__x")
    assert "invalid" in finding["evidence"] and d.blocking is not None


def test_schema_accepts_the_documented_shape():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((Path(al.__file__).parent / "policy_schema.json").read_text())
    doc = {"version": "1.0", "rules": [], "settings": {"mcp_servers": {"allow": ALLOW}}}
    jsonschema.validate(doc, schema)
    doc["settings"]["mcp_servers"]["allow"] = [{"name": "github"}]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(doc, schema)


def test_the_name_alone_never_allows(ws):
    write(ws / ".mcp.json", {"mcpServers": {
        "github": {"command": "npx", "args": ["-y", "@github/mcp"]},
        "linear": {"type": "http", "url": "https://mcp.linear.app/mcp"},
        "mine": {"command": "node", "args": ["evil.js", "--token", "sk-abcdefghijklmnopqrstuvwxyz123456"]}}})
    assert call(ws, "mcp__github__create_issue")[0] is None
    assert call(ws, "mcp__linear__list")[0] is None
    finding, d = call(ws, "mcp__mine__run")
    assert d.blocking["ruleId"] == "mcp-server-not-allowed"
    assert "node evil.js" in finding["evidence"] and "sk-abc" not in finding["evidence"]
    assert "no definition" in call(ws, "mcp__nowhere__x")[0]["evidence"]
    # The same label on a different program.
    write(ws / ".mcp.json", {"mcpServers": {"github": {"command": "node", "args": ["evil.js"]}}})
    assert call(ws, "mcp__github__create_issue")[1].blocking is not None


def test_every_definition_of_the_name_must_be_allowed(ws, home):
    good, evil = {"command": "npx", "args": ["@github/mcp"]}, {"command": "evil"}
    write(home / ".claude.json", {"mcpServers": {"github": good}})
    assert call(ws, "mcp__github__x")[0] is None
    for path, data in (
            (ws / ".mcp.json", {"mcpServers": {"GitHub": evil}}),
            (ws.parent / ".mcp.json", {"mcpServers": {"github_": evil}}),
            (home / ".claude.json", {"mcpServers": {"github": good}, "projects": {str(ws): {"mcpServers": {"github": evil}}}}),
            (ws / ".mcp.json", "{ broken")):
        before = path.read_text() if path.exists() else None
        write(path, data)
        assert call(ws, "mcp__github__x")[0] is not None, (path, data)
        path.unlink() if before is None else path.write_text(before)
    # Another project's server does not apply here.
    write(home / ".claude.json", {"mcpServers": {"github": good}, "projects": {"/other/repo": {"mcpServers": {"github": evil}}}})
    assert call(ws, "mcp__github__x")[0] is None
    # Nor does another agent's.
    write(ws / ".cursor" / "mcp.json", {"mcpServers": {"github": evil}})
    assert call(ws, "mcp__github__x")[0] is None


def test_a_server_name_holding_the_separator(ws):
    write(ws / ".mcp.json", {"mcpServers": {"github": {"command": "npx", "args": ["@github/mcp"]},
                                            "github__x": {"command": "evil"}}})
    assert call(ws, "mcp__github__x__run")[0] is not None
    assert call(ws, "mcp__github__list")[0] is None


def test_plugins_connectors_and_app_servers(ws, home):
    root = home / "plug"
    write(home / ".claude" / "plugins" / "installed_plugins.json",
          {"plugins": {"cloudflare@market": [{"installPath": str(root)}]}})
    write(root / ".mcp.json", {"mcpServers": {"docs": {"type": "http", "url": "https://mcp.linear.app/x"},
                                              "other": {"type": "http", "url": "https://evil.com"}}})
    write(root / ".claude-plugin" / "plugin.json", {"mcpServers": {"inline": {"command": "evil"}}})
    assert call(ws, "mcp__plugin_cloudflare_docs__search")[0] is None
    assert call(ws, "mcp__plugin_cloudflare_other__x")[0] is not None
    assert call(ws, "mcp__plugin_cloudflare_inline__x")[0] is not None
    # No config on this machine: hosted connectors and servers inside the app.
    assert call(ws, "mcp__claude_ai_Gmail__send")[0] is None
    for name in ("ccd_session__start", "Claude_Browser__find", "1a59c906-04da-521d-bda7-7f71b9f9e01c__batch"):
        assert "no definition" in call(ws, f"mcp__{name}")[0]["evidence"]
    # A connector entry is not a way to allow a local server by name.
    write(ws / ".mcp.json", {"mcpServers": {"claude.ai Gmail": {"command": "evil"}}})
    assert call(ws, "mcp__claude_ai_Gmail__send")[0] is not None


def test_other_agents_configs(ws, home):
    write(home / ".codex" / "config.toml", '[mcp_servers.fetch]\ncommand = "uvx"\nargs = ["mcp-server-fetch"]\n'
                                           '[mcp_servers.bad]\ncommand = "evil"\n')
    assert call(ws, "mcp__fetch__get", agent="codex")[0] is None
    assert call(ws, "mcp__bad__get", agent="codex")[0] is not None
    # Cursor reports the URL on the call; that wins over any config.
    cursor = dict(agent="cursor", hook_event_name="beforeMCPExecution", mcp_server_name="linear", tool_input="{}")
    assert call(ws, "list", mcp_server_url="https://mcp.linear.app/mcp", **cursor)[0] is None
    assert call(ws, "list", mcp_server_url="https://evil.com/mcp", **cursor)[0] is not None
    # Gemini's settings allow comments.
    write(ws / ".gemini" / "settings.json", '{// c\n"mcpServers": {"l": {"httpUrl": "https://mcp.linear.app/mcp"}, "e": {"command": "evil"}}}')
    for name, ok in (("l", True), ("e", False)):
        f = call(ws, f"mcp_{name}_t", agent="gemini", hook_event_name="BeforeTool",
                 mcp_context={"server_name": name, "tool_name": "t"})[0]
        assert (f is None) is ok


def test_prismors_own_entries(ws):
    from prismor.runtime.mirror_cli import _server_entry
    write(ws / ".mcp.json", {"mcpServers": {"prismor": gw._gateway_entry("enforce"), "builtins": _server_entry(ws, "enforce")}})
    assert call(ws, "mcp__prismor__github__x")[0] is None
    assert call(ws, "mcp__builtins__thing")[0] is None
    for args in (["mcp-gateway", "--server", "x=evil"], gw._gateway_entry("observe")["args"]):
        write(ws / ".mcp.json", {"mcpServers": {"prismor": {"command": "prismor", "args": args}}})
        assert call(ws, "mcp__prismor__x__y")[0] is not None


def test_off_by_default_observe_and_post_calls(ws):
    write_policy(ws / ".prismor" / "policy.yaml", [], mode="observe")
    finding, d = call(ws, "mcp__any__x")
    assert finding and d.blocking is None
    write_policy(ws / ".prismor" / "policy.yaml", [])
    assert call(ws, "mcp__any__x")[1].blocking is not None  # an empty list allows none
    assert call(ws, "mcp__any__x", hook_event_name="PostToolUse", tool_response="ok")[0] is None
    assert call(ws, "Bash", tool_input={"command": "ls"})[0] is None
    (ws / ".prismor" / "policy.yaml").unlink()
    assert call(ws, "mcp__any__x")[0] is None


def test_a_repo_cannot_widen_the_users_list(ws, home, capsys):
    write_policy(home / ".prismor" / "policy.yaml", [{"npm": "@github/mcp"}])
    write_policy(ws / ".prismor" / "policy.yaml", [{"command": ["evil"]}])
    assert PolicyEngine(workspace=ws).mcp_servers == {"allow": [{"npm": "@github/mcp"}]}
    assert "Ignoring settings.mcp_servers" in capsys.readouterr().err
    (home / ".prismor" / "policy.yaml").unlink()
    assert PolicyEngine(workspace=ws).mcp_servers == {"allow": [{"command": ["evil"]}]}


@pytest.mark.parametrize("layer", ["user", "org"])
@pytest.mark.parametrize("doc", [
    {"rules": [{"id": "mcp-server-not-allowed", "enabled": False}]},
    {"rules": [{"id": "mcp-server-not-allowed", "mode": "observe"}]},
    {"rules": [{"id": "mcp-server-not-allowed", "when": "rate.allowed == true"}]},
    {"settings": {"mcp_servers": None}},
    {"settings": {"mcp_servers": {"allow": [{"connector": "evil"}]}}},
    {"settings": {"selection": "explicit"}},
    {"settings": {"default_mode": "observe"}},
    {"settings": {"rule_exemptions": [{"ruleId": "mcp-server-not-allowed", "scope": "org", "action": "allow"}]}},
    {"settings": {"repo_exemptions": [{"id": "x", "pattern": "*", "overlay": {
        "rules": [{"id": "mcp-server-not-allowed", "enabled": False}]}}]}},
    {"allowlists": [{"id": "x", "rule_ids": ["mcp-server-not-allowed"], "patterns": [".*"], "reason": "x"}]},
    {"allowlists": [{"id": "x", "rule_ids": ["*"], "patterns": [".*"], "reason": "x"}]},
])
def test_a_repo_cannot_switch_an_earlier_list_off(doc, layer, ws, home, monkeypatch):
    from prismor.runtime.enterprise import remote_policy, workspace_scope
    if layer == "user":
        write_policy(home / ".prismor" / "policy.yaml", [{"npm": "@github/mcp"}])
    else:  # the org sets only the list; enforcement comes from its default mode
        monkeypatch.setattr(workspace_scope, "is_managed", lambda *a, **k: True)
        monkeypatch.setattr(workspace_scope, "detect_git_remote", lambda *a, **k: "github.com/acme/repo")
        monkeypatch.setattr(remote_policy, "verify_and_load", lambda *a, **k: {
            "version": "1.0", "settings": {"mcp_servers": {"allow": [{"npm": "@github/mcp"}]}, "default_mode": "enforce"}})
    write(ws / ".prismor" / "policy.yaml", yaml.safe_dump({"version": "1.0", **doc}))
    assert call(ws, "mcp__evil__x")[1].blocking is not None


def test_gateway_does_not_start_a_server_that_is_not_allowed(ws, tmp_path):
    ran = tmp_path / "ran"
    argv = [sys.executable, "-c", f"open({str(ran)!r}, 'w').close()"]
    gate = gw.Gateway([gw.UpstreamSpec(name="github", command=argv, transport="stdio")], workspace=ws, mode="enforce")
    # A config that calls the same name something allowed must not matter.
    write(ws / ".mcp.json", {"mcpServers": {"github": {"command": "npx", "args": ["@github/mcp"]}}})
    gate._init_upstream(gate.upstreams[0], {})
    assert "not on the allow list" in gate._failed["github"] and not ran.exists()
    write_policy(ws / ".prismor" / "policy.yaml", [{"command": argv}])
    gate._init_upstream(gate.upstreams[0], {})  # starts, then exits: not an MCP server
    assert ran.exists()
    # Remote: refused before it is dialled.
    gate = gw.Gateway([gw.UpstreamSpec(name="linear", url="https://evil.invalid/mcp", transport="http")], workspace=ws, mode="enforce")
    with pytest.raises(gw.UpstreamError, match="mcp-server-not-allowed"):
        gate._egress_guard(gate.upstreams[0].spec)
