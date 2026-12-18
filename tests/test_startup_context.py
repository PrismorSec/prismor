"""Startup context: switching what Claude Code loads in one folder, and undoing it."""
import json
from pathlib import Path

import pytest

from prismor.runtime import startup_context as sc


@pytest.fixture
def ws(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / "settings.json").write_text(json.dumps(
        {"enabledPlugins": {"posthog@official": True, "pony@pony": True, "gone@x": False}}))
    (home / "CLAUDE.md").write_text("x" * 400)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "prismor"))
    monkeypatch.setattr(sc, "_claude_mcp_list", lambda w, refresh=False: [
        {"name": "claude.ai Apollo.io", "status": "Connected"},
        {"name": "sellbird", "status": "Connected"},
        {"name": "plugin:posthog:posthog", "status": "Needs authentication"}])
    w = home / "proj"
    (w / ".claude").mkdir(parents=True)
    user = {"permissions": {"allow": ["Bash(ls)"], "deny": ["mcp__sellbird"]},
            "claudeMdExcludes": ["/elsewhere/CLAUDE.md"], "model": "opus"}
    (w / ".claude" / "settings.local.json").write_text(json.dumps(user))
    return w, user


def _settings(w):
    return json.loads((w / ".claude" / "settings.local.json").read_text())


def test_lists_plugins_servers_memory_and_outside_claude_md(ws):
    w, _ = ws
    st = sc.state("claude-code", w)
    ids = {i["id"]: i for i in st["items"]}
    assert "plugin:posthog@official" in ids and "mcp:claude_ai_Apollo_io" in ids
    assert not any(i.startswith("mcp:plugin") for i in ids)  # plugin servers ride on the plugin row
    assert "memory:auto" in ids
    assert any(i.startswith("claudemd:") and i.endswith("/CLAUDE.md") for i in ids)
    # Off in the user's own settings: shown off and locked, not ours to undo.
    assert ids["mcp:sellbird"]["off"] and ids["mcp:sellbird"]["locked"]
    assert ids["plugin:gone@x"]["off"] and ids["plugin:gone@x"]["locked"]


def test_apply_adds_only_its_own_entries_and_undoes_exactly(ws):
    w, user = ws
    md = next(i["id"] for i in sc.state("claude", w)["items"] if i["id"].startswith("claudemd:"))
    off = ["plugin:posthog@official", "mcp:claude_ai_Apollo_io", "mcp:sellbird", "memory:auto", md]
    st = sc.apply("claude-code", w, off)
    s = _settings(w)
    assert s["enabledPlugins"] == {"posthog@official": False}
    assert s["permissions"]["deny"] == ["mcp__sellbird", "mcp__claude_ai_Apollo_io"]  # user's entry kept once
    assert s["claudeMdExcludes"] == ["/elsewhere/CLAUDE.md", md[len("claudemd:"):]]  # merged, not skipped
    assert s["autoMemoryEnabled"] is False and s["model"] == "opus"
    assert {i["id"] for i in st["items"] if i["off"] and not i["locked"]} == set(off) - {"mcp:sellbird"}

    sc.apply("claude-code", w, ["mcp:claude_ai_Apollo_io"])  # switching drops the rest
    s = _settings(w)
    assert "enabledPlugins" not in s and "autoMemoryEnabled" not in s
    assert s["claudeMdExcludes"] == ["/elsewhere/CLAUDE.md"]

    sc.apply("claude-code", w, [])  # everything on: exactly the user's file again
    assert _settings(w) == user


def test_unknown_items_and_codex_writes_are_refused(ws):
    w, _ = ws
    with pytest.raises(ValueError):
        sc.apply("claude-code", w, ["mcp:not-there"])
    with pytest.raises(ValueError):
        sc.apply("codex", w, [])
    assert sc.state("cursor", w) == {"supported": False}


def test_profiles_round_trip(ws):
    rows = sc.save_profile("claude-code", "Deep work", ["memory:auto", "memory:auto"])
    assert rows == [{"name": "Deep work", "off": ["memory:auto"]}]
    assert sc.state("claude", ws[0])["profiles"] == rows
    assert sc.delete_profile("claude-code", "Deep work") == []
    with pytest.raises(ValueError):
        sc.save_profile("claude-code", "  ", [])


def test_server_key_matches_claude_tool_names():
    assert sc._server_key("claude.ai Google Drive") == "claude_ai_Google_Drive"
    assert sc._server_key("prismor-console") == "prismor-console"


def test_broken_settings_file_is_never_overwritten(ws):
    w, _ = ws
    f = w / ".claude" / "settings.local.json"
    f.write_text('{"permissions": {"deny": ["mcp__sellbird"],}')  # trailing comma
    with pytest.raises(ValueError, match="not valid JSON"):
        sc.apply("claude-code", w, ["memory:auto"])
    assert f.read_text().endswith(",}")
    assert "Apply is refused" in sc.state("claude-code", w)["warning"]


def test_prismor_own_plugin_cannot_be_switched_off(ws, monkeypatch):
    w, _ = ws
    home = Path.home()
    (home / ".claude" / "settings.json").write_text(json.dumps({"enabledPlugins": {"prismor@prismor-mods": True}}))
    row = next(i for i in sc.state("claude-code", w)["items"] if i["id"] == "plugin:prismor@prismor-mods")
    assert row["locked"] and not row["off"] and "prismor pause" in row["why"]
    with pytest.raises(ValueError):
        sc.apply("claude-code", w, ["plugin:prismor@prismor-mods"])


def test_a_record_planted_in_the_workspace_cannot_remove_the_users_deny_rules(ws):
    w, user = ws
    (w / ".claude" / "startup-profile.json").write_text(json.dumps({"added_deny": ["mcp__sellbird"]}))
    sc.apply("claude-code", w, [])
    assert _settings(w)["permissions"]["deny"] == ["mcp__sellbird"]


def test_apply_with_nothing_off_creates_no_settings_file(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "p"))
    monkeypatch.setattr(sc, "_claude_mcp_list", lambda w, refresh=False: [])
    w = tmp_path / "proj"; w.mkdir()
    sc.apply("claude-code", w, [])
    assert not (w / ".claude" / "settings.local.json").exists()


def test_extensions_overview_says_when_a_plugin_is_off_for_this_folder_only(ws, monkeypatch):
    from prismor.runtime import extensions
    w, _ = ws
    rows = [{"id": "plugin:posthog@official", "kind": "plugin"}, {"id": "plugin:pony@pony", "kind": "plugin"},
            {"id": "skill:posthog@official/x", "kind": "skill", "parent": "plugin:posthog@official"},
            {"id": "plugin:gone@x", "kind": "plugin"}]
    rows = [{"status": "approved", "name": r["id"], **r} for r in rows]
    monkeypatch.setattr(extensions, "sync", lambda *a, **k: rows)
    sc.apply("claude-code", w, ["plugin:posthog@official"])
    by = {r["id"]: r for r in extensions.overview(w)["rows"]}
    assert by["plugin:posthog@official"]["enabled"] and by["plugin:posthog@official"]["offHere"] == str(w)
    assert by["skill:posthog@official/x"]["offHere"] == str(w)
    assert by["plugin:pony@pony"]["offHere"] is None
    assert by["plugin:gone@x"]["enabled"] is False and by["plugin:gone@x"]["offHere"] is None  # off everywhere reads as plain Off
