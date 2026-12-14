"""Consensus fixes from the peer sweep (Snyk agent-scan, Cisco mcp-scanner,
NeMo Guardrails, Agent Governance Toolkit, OWASP ASI 2026)."""
import json
from pathlib import Path

import yaml

from prismor.runtime.discover import _extra_mcp_configs
from prismor.runtime.inventory.collectors.mcp_files import servers_from_mapping

ROOT = Path(__file__).resolve().parents[1]


def test_claude_json_local_scope_servers_are_read():
    data = {"mcpServers": {"user-srv": {"command": "a"}},
            "projects": {"/p": {"mcpServers": {"local-srv": {"command": "b"}}},
                         "/q": {"allowedTools": []}}}
    names = {s["name"] for s in servers_from_mapping(data)}
    assert {"user-srv", "local-srv"} <= names


def test_cli_agent_and_vscode_variant_configs_are_found(tmp_path):
    home = tmp_path / "home"
    for rel in (".claude.json", ".cursor/mcp.json",
                ".config/Code - Insiders/User/mcp.json",
                ".config/VSCodium/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"):
        p = home / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"mcpServers": {}}))
    (home / ".codex").mkdir()
    (home / ".codex" / "config.toml").write_text("")
    ws = tmp_path / "ws"
    ws.mkdir()
    found = {(c["agent"], Path(c["path"]).relative_to(home).as_posix())
             for c in _extra_mcp_configs(ws, home, system="Linux")
             if str(c["path"]).startswith(str(home))}
    assert ("claude-code", ".claude.json") in found
    assert ("cursor", ".cursor/mcp.json") in found
    assert ("codex", ".codex/config.toml") in found
    assert ("vscode", ".config/Code - Insiders/User/mcp.json") in found
    assert any(a == "cline" and "VSCodium" in p for a, p in found)


def test_prompt_injection_maps_to_asi01_goal_hijack():
    t10 = yaml.safe_load((ROOT / "prismor/runtime/checklists/owasp-agentic-t10.v1.yaml").read_text())
    text = json.dumps(t10)
    assert "ASI01" in text and "Goal Hijack" in text
    cw = yaml.safe_load((ROOT / "prismor/runtime/checklists/crosswalk.v1.yaml").read_text())
    flat = json.dumps(cw)
    assert "owasp-agentic-t10:ASI01" in flat
