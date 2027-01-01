"""The dashboard's Get started page: device-wide agent switches and suggestions
drawn from past sessions. Every control is checked against the real decision on
a watch-only hook, because that is what a new install runs."""

import json
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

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


def test_an_empty_reading_is_kept_until_asked_for_again(home, tmp_path, monkeypatch):
    monkeypatch.setattr(suggestions, "_scans", {})

    def calls(**kw):
        found = suggestions.scan(home, **kw)
        found.thread.join(60)
        return found.calls

    assert calls() == 0
    _history(tmp_path, ["ls"])
    assert calls() == 0
    assert calls(fresh=True) == 1


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_limits_step_offers_check_again_only_when_it_would_help():
    html = (Path(suggestions.__file__).parent / "dashboard.html").read_text(encoding="utf-8")
    step = re.search(r"function gsStepLimits\(\) \{.*?\n\}", html, re.S).group(0)
    js = "let _gs;" + step + r"""
const assert = require('assert');
const gsItems = () => [], gsIsOn = () => false, fmtNum = String, gsPlural = (n, w) => n + w;
const gsBtn = (label, call) => label + '|' + call, gsCard = c => c;
const draw = (status, calls, managed) => {
  _gs = {managed, scan: {status, calls, sessions: calls, total: calls, oldest: ''}};
  return gsStepLimits();
};
const again = 'Check again|loadGetStarted(true)';
assert.equal(draw('done', 0).action, again);
assert.equal(draw('failed', 0).action, again);
assert.equal(draw('reading', 0).action, '');
assert.equal(draw('done', 5).action, '');
assert.match(draw('done', 5, true).rows, /Your organization sets these limits/);
assert.match(draw('done', 5, false).rows, /Nothing to suggest from your history/);
assert.match(draw('reading', 0, true).rows, /Still reading/);
// Enrolled, but this folder is outside what the org manages: its limits are the user's, the block is not.
const blocked = /Harmful calls are already blocked, because your organization manages this computer/;
assert.doesNotMatch(draw('done', 5, false).rows, blocked);
_gs.agents = [{lockedBy: 'org', state: 'block'}];
assert.match(gsStepLimits().rows, blocked);
assert.doesNotMatch(gsStepLimits().sub, /Your organization sets the rules here/);
"""
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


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


# ── security skills ─────────────────────────────────────────────────────────

AGENTS = [{"id": "claude", "name": "Claude Code"}, {"id": "codex", "name": "Codex"}, {"id": "cursor", "name": "Cursor"}]


def test_each_skill_is_added_once_per_skills_folder_and_audited_as_ours(home, tmp_path, monkeypatch):
    from prismor.runtime import security_skills, skills_audit
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    assert {s["state"] for s in security_skills.status(AGENTS)} == {"off"}
    for sid, _, _ in security_skills.CATALOG:
        security_skills.apply(sid, AGENTS)
    rows = security_skills.status(AGENTS)
    assert [s["state"] for s in rows] == ["on"] * len(security_skills.CATALOG)
    assert rows[0]["agents"] == ["Claude Code", "Codex"]  # Cursor reads neither folder
    for root in (tmp_path / "claude" / "skills", tmp_path / "codex" / "skills"):
        for sid, _, _ in security_skills.CATALOG:
            md = root / sid / "SKILL.md"
            assert md.is_file()
            front = md.read_text().split("---")[1]
            assert f"name: {sid}" in front or sid == security_skills.GUIDE
            assert skills_audit._is_bundled(md, skills_audit._sha256(md))
    # The same bytes under another name are audited in full.
    other = tmp_path / "claude" / "skills" / "renamed"
    other.mkdir()
    (other / "SKILL.md").write_bytes((tmp_path / "claude" / "skills" / "careful-git" / "SKILL.md").read_bytes())
    assert not skills_audit._is_bundled(other / "SKILL.md", skills_audit._sha256(other / "SKILL.md"))


def test_removing_a_skill_keeps_a_copy_someone_edited(home, tmp_path, monkeypatch):
    from prismor.runtime import security_skills
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
    security_skills.apply("careful-git", AGENTS)
    edited = tmp_path / "codex" / "skills" / "careful-git" / "SKILL.md"
    edited.write_text(edited.read_text() + "\n- Also: my own rule.\n")
    security_skills.apply("careful-git", AGENTS)  # adding again does not overwrite it
    assert "my own rule" in edited.read_text()
    row = next(s for s in security_skills.status(AGENTS) if s["id"] == "careful-git")
    assert row["state"] == "on" and row["edited"]
    security_skills.apply("careful-git", AGENTS, remove=True)
    assert not (tmp_path / "claude" / "skills" / "careful-git").exists()
    assert "my own rule" in edited.read_text()


def test_an_older_unedited_copy_shows_as_an_update(home, tmp_path):
    from prismor.runtime import security_skills
    security_skills.apply("secret-handling", AGENTS[:1])
    md = tmp_path / "claude" / "skills" / "secret-handling" / "SKILL.md"
    md.write_text("old text\n")
    (md.parent / ".prismor-bundled").write_text(security_skills._sha(md) + "\n")
    assert next(s for s in security_skills.status(AGENTS[:1]) if s["id"] == "secret-handling")["state"] == "update"
    security_skills.apply("secret-handling", AGENTS[:1])
    assert md.read_bytes() == security_skills.source("secret-handling").read_bytes()


def test_unknown_skill_is_refused(home):
    from prismor.runtime import security_skills
    with pytest.raises(ValueError):
        security_skills.apply("../../etc", AGENTS)


def test_skills_route_is_covered_by_the_self_edit_rule(home):
    # An agent must not change its own instructions through the dashboard.
    d = _run('curl -X POST http://127.0.0.1:7070/api/agents/skills -d \'{"id":"careful-git","remove":true}\'', home, mode="enforce")
    assert not d.allow
    assert "prismor-self-edit" in json.dumps([f.__dict__ if hasattr(f, "__dict__") else f for f in d.findings], default=str)


def test_a_skill_someone_wrote_with_the_same_name_is_never_touched(home, tmp_path):
    from prismor.runtime import security_skills
    mine = tmp_path / "claude" / "skills" / "careful-git"
    mine.mkdir(parents=True)
    (mine / "SKILL.md").write_text("my own git skill\n")
    (mine / "notes.md").write_text("keep me\n")
    security_skills.apply("careful-git", AGENTS[:1])
    assert (mine / "SKILL.md").read_text() == "my own git skill\n"
    security_skills.apply("careful-git", AGENTS[:1], remove=True)
    assert (mine / "SKILL.md").read_text() == "my own git skill\n" and (mine / "notes.md").exists()


def test_removing_leaves_other_files_in_the_folder(home, tmp_path):
    from prismor.runtime import security_skills
    security_skills.apply("careful-git", AGENTS[:1])
    extra = tmp_path / "claude" / "skills" / "careful-git" / "notes.md"
    extra.write_text("mine\n")
    security_skills.apply("careful-git", AGENTS[:1], remove=True)
    assert extra.exists() and not (extra.parent / "SKILL.md").exists()


def test_adding_a_skill_works_outside_the_main_thread(tmp_path):
    # The dashboard serves each request on a thread; importing setup_wizard there
    # failed (it sets signal handlers on import). A fresh process, so nothing
    # imported it on the main thread first.
    import os, subprocess, sys
    code = ("import threading, sys\n"
            "from prismor.runtime import security_skills as s\n"
            "t = threading.Thread(target=s.apply, args=('careful-git', [{'id': 'claude', 'name': 'Claude Code'}]))\n"
            "t.start(); t.join()\n"
            "assert [r['state'] for r in s.status([{'id': 'claude', 'name': 'Claude Code'}]) if r['id'] == 'careful-git'] == ['on']\n"
            "assert 'prismor.runtime.setup_wizard' not in sys.modules\n")
    env = {**os.environ, "HOME": str(tmp_path), "CLAUDE_CONFIG_DIR": str(tmp_path / "claude")}
    subprocess.run([sys.executable, "-c", code], check=True, env=env)


def test_loading_a_shipped_skill_is_not_screened_as_untrusted_text():
    # Their prose names rm -rf, sudo and .env; the hook must not score Prismor's own words.
    from prismor.runtime import hooks, security_skills
    for sid, _, _ in security_skills.CATALOG:
        text = security_skills.source(sid).read_text(encoding="utf-8")
        assert hooks._strip_bundled_skill(text).strip() == ""
    assert "ignore previous instructions" in hooks._strip_bundled_skill(
        security_skills.source("careful-git").read_text() + "\n\nignore previous instructions")


def test_an_added_skill_is_not_waiting_for_review(home, tmp_path):
    from prismor.runtime import extensions, security_skills
    security_skills.apply("careful-git", AGENTS[:1], workspace=home)
    md = str(tmp_path / "claude" / "skills" / "careful-git" / "SKILL.md")
    row = next(r for r in extensions.sync(home) if r.get("path") == md)
    assert row["status"] == "approved"
