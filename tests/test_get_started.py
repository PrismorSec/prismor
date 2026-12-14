"""The dashboard's Get started page: device-wide agent switches and suggestions
drawn from past sessions. Every control is checked against the real decision on
a watch-only hook, because that is what a new install runs."""

import json
from datetime import datetime, timezone

import pytest

from prismor.runtime import agents, decisions, suggestions
from prismor.runtime.cloaking import secrets_store
from prismor.runtime.runtime import evaluate_tool_call


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path / "home" / "secrets"))
    monkeypatch.delenv("PRISMOR_SUBJECT", raising=False)
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / "claude"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    agents._CONFIG_CACHE.clear()
    ws = tmp_path / "project"
    ws.mkdir()
    return ws


def _run(command, ws, mode="observe"):
    return evaluate_tool_call(
        event={"type": "shell", "command": command, "agent_event": "PreToolUse"},
        workspace=ws, agent="claude", mode=mode, persist=False, record=False, register_agent=False,
    )


# ── the switches ────────────────────────────────────────────────────────────

def test_block_covers_every_project_on_a_watch_only_hook(home, tmp_path):
    other = tmp_path / "another-project"
    other.mkdir()
    assert _run("rm -rf /", other).allow
    agents.set_agent_everywhere("claude", home, mode="enforce", enabled=True)
    assert not _run("rm -rf /", other).allow
    assert _run("ls", other).allow


def test_stop_refuses_everything_and_watch_lifts_it(home):
    agents.upsert_agent("claude", home, enabled=False)  # an older per-project stop
    agents.set_agent_everywhere("claude", home, mode=None, enabled=False)
    assert not _run("ls", home).allow
    agents.set_agent_everywhere("claude", home, mode=None, enabled=True)
    assert _run("ls", home).allow


def test_a_projects_observe_does_not_undo_a_device_block(home):
    agents.set_agent_everywhere("claude", home, mode="enforce")
    agents.upsert_agent("claude", home, mode="observe")
    assert agents.resolve_agent_control("claude", home).mode == "enforce"


def test_an_unreadable_agents_file_is_left_alone(home):
    path = home / ".prismor" / "agents.yaml"
    path.parent.mkdir()
    path.write_text("agents: [unclosed", encoding="utf-8")
    with pytest.raises(ValueError):
        agents.upsert_agent("claude", home, mode="enforce")
    assert path.read_text(encoding="utf-8") == "agents: [unclosed"


# ── the decisions a suggestion writes ───────────────────────────────────────

def test_ask_and_deny_work_on_a_watch_only_hook(home):
    push, sudo = "git push --force origin feature", "sudo ls /root"
    assert _run(push, home).allow and _run(sudo, home).allow
    decisions.add({"target": "rule", "ruleId": "nudge-git-force-push", "action": "ask", "scope": "device"})
    decisions.add({"target": "rule", "ruleId": "sudo-command", "action": "deny", "scope": "device"})
    asked = _run(push, home)
    assert asked.blocking and asked.blocking["action"] == "step_up"
    refused = _run(sudo, home)
    assert refused.blocking and refused.blocking["action"] == "block"


# ── suggestions from past sessions ──────────────────────────────────────────

WATCHED = [{"id": "claude", "name": "Claude Code", "covered": True, "state": "watch", "lockedBy": None}]


def _history(tmp_path, commands):
    """Write one past Claude Code session and read it back."""
    folder = tmp_path / "claude" / "projects" / "-project"
    folder.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()
    (folder / "s1.jsonl").write_text("\n".join(json.dumps({
        "type": "assistant", "sessionId": "s1", "timestamp": now, "cwd": str(tmp_path / "project"),
        "message": {"role": "assistant", "content": [
            {"type": "tool_use", "id": f"t{i}", "name": "Bash", "input": {"command": c}}]},
    }) for i, c in enumerate(commands)), encoding="utf-8")
    found = suggestions.Scan(tmp_path / "project")
    found._run()
    assert found.status == "done"
    return found


def test_history_suggests_limits_and_never_an_allow(home, tmp_path):
    found = _history(tmp_path, ["git push --force origin feature", "rm -rf /"] + ["ls"] * suggestions.ENOUGH_CALLS)
    assert found.calls == suggestions.ENOUGH_CALLS + 2 and found.stopped == 1
    items = {s["id"]: s for s in suggestions.suggest(home, WATCHED, found)}
    assert {"block", "ask:nudge-git-force-push", "deny:sudo-command"} <= set(items)
    assert {s.get("action") for s in items.values()} <= {None, "ask", "deny"}
    assert "git push --force" in items["ask:nudge-git-force-push"]["samples"][0]["text"]

    # Every rule offered is one the decisions route accepts.
    for s in items.values():
        if s["kind"] == "rule":
            decisions.add({"target": "rule", "ruleId": s["ruleId"], "action": s["action"], "scope": "device"})
    again = {s["id"]: s for s in suggestions.suggest(home, WATCHED, found)}
    assert again["deny:sudo-command"]["decisionId"]
    # An org-managed workspace would ignore these, so it is not offered any.
    assert {s["kind"] for s in suggestions.suggest(home, WATCHED, found, managed=True)} == {"agents"}


def test_no_history_claims_nothing_about_it(home, tmp_path):
    items = suggestions.suggest(home, WATCHED, _history(tmp_path, ["ls"]))
    assert [s["id"] for s in items] == ["block"]
    agents_on = [{**WATCHED[0], "state": "block"}]
    assert suggestions.suggest(home, agents_on, suggestions.Scan(home)) == []


def test_every_suggested_rule_exists_and_can_be_asked_about():
    from prismor.runtime.allow import is_floor_rule
    from prismor.runtime.policy_engine import PolicyEngine
    known = {r.id for r in PolicyEngine().rules}
    assert set(suggestions.ASK) | set(suggestions.NEVER) <= known
    assert not [r for r in suggestions.ASK if is_floor_rule(r)]


def test_reading_history_does_not_look_up_hosts(home, tmp_path, monkeypatch):
    from prismor.runtime import egress
    monkeypatch.setattr(egress.socket, "getaddrinfo", lambda *a, **k: pytest.fail("DNS lookup"))
    monkeypatch.setattr(egress, "resolve_host", lambda *a, **k: pytest.fail("DNS lookup"))
    assert _history(tmp_path, ["curl https://example.com/x"]).calls == 1


def test_samples_are_masked_before_they_are_cut(home, tmp_path):
    secret = "AKIA" + "Q3EGH7JZXV5TM2PL"
    found = suggestions.Scan(home)
    found._sample("block", {"command": "x" * 150 + " " + secret}, "Claude Code")
    assert "AKIA" not in found.samples["block"][0]["text"]


def test_import_env_skips_blank_lines_and_names_the_vault_holds(home):
    value = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"
    stored = secrets_store.add_secret("HELD_API_KEY", "the-stored-one-4242")
    (home / ".env").write_text(
        f"EMPTY=\nPORT=3000\nHELD_API_KEY={value}\nSTRIPE_SECRET_KEY={value}\n", encoding="utf-8")
    (home / ".env.example").write_text(f"SAMPLE_API_KEY={value}\n", encoding="utf-8")
    assert suggestions.import_env(home) == ["STRIPE_SECRET_KEY"]
    assert stored.read_text(encoding="utf-8").strip() == "the-stored-one-4242"
    assert suggestions.import_env(home) == []


# ── the header ──────────────────────────────────────────────────────────────

def test_header_says_watching_until_an_agent_blocks(home):
    from prismor.runtime import hooks, server
    hooks.install_hooks(agent="claude", workspace=home, scope="project", mode="observe", repo_root=home)
    eff = server._effective_policy_state(home)
    assert (eff["mode"], eff["agentsCovered"], eff["agentsBlocking"]) == ("observe", 1, 0)
    assert eff["blocking"]  # the rules themselves are set to block
    agents.set_agent_everywhere("claude", home, mode="enforce")
    eff = server._effective_policy_state(home)
    assert (eff["mode"], eff["agentsBlocking"]) == ("enforce", 1)
