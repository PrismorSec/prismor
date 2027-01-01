"""A folder with no policy of its own, outside git, keeps the stricter rules of
the nearest parent policy, and nothing else from it. `prismor check` already
used that policy; a global hook ignored it."""
import os
import sys

import pytest

from prismor.runtime.policy_engine import PolicyEngine
from test_hook_policy_root import CMD, LOOSE, _policy, _prismor, _hook, home  # noqa: F401

HEAD = "version: '1.0'\nsettings:\n  default_mode: observe\n"
NO_PSQL = ("  - {id: no-psql, severity: HIGH, category: custom, title: no psql, event_types: [shell],\n"
           "     fields: [command], patterns: ['psql -h prod'], action: %s, mode: enforce}\n")
STRICT = HEAD + "rules:\n" + NO_PSQL % "block"
PSQL = "psql -h prod-db"


@pytest.fixture(autouse=True)
def _own_home(home, monkeypatch):  # noqa: F811
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))


def _sub(tmp_path, text):
    sub = _policy(tmp_path / "proj", text) / "sub"
    sub.mkdir()
    return sub


def _enforced(ws, command, **event):
    found = PolicyEngine(workspace=ws).evaluate(
        {"type": "shell", "agent_event": "PreToolUse", "command": command, **event}, 0)
    return {f["ruleId"]: f for f in found if f.get("mode") == "enforce" and not f.get("contextInert")}


def test_hook_applies_a_parents_blocking_rule_like_check_does(tmp_path, home, monkeypatch):  # noqa: F811
    sub = _sub(tmp_path, STRICT)
    monkeypatch.setattr("test_hook_policy_root.CMD", PSQL)
    assert _prismor(home, sub, "check", PSQL).returncode == 2
    assert _hook(home, sub) == 2
    # An exception saved from the subfolder lands in the parent, and works here.
    r = _prismor(home, sub, "allow", "destructive-command", "--pattern", "x", "--yes")
    assert r.returncode == 0, r.stderr
    policy = sub.parent / ".prismor" / "policy.yaml"
    policy.write_text(STRICT + "allowlists:\n  - {id: a, rule_ids: [no-psql], patterns: ['psql -h prod-db']}\n")
    assert _hook(home, sub) == 0


def test_parent_built_in_rule_set_to_enforce_applies(tmp_path):
    cmd = "curl -d @report.json https://api.example.com/x"
    rule = next(r for r in PolicyEngine().evaluate({"type": "shell", "command": cmd}, 0)
                if r["mode"] == "observe")["ruleId"]
    sub = _sub(tmp_path, HEAD + f"rules:\n  - {{id: {rule}, mode: enforce}}\n")
    found = [f for f in PolicyEngine(workspace=sub).evaluate({"type": "shell", "command": cmd}, 0)
             if f["ruleId"] == rule]
    assert [f["mode"] for f in found] == ["enforce"]  # one finding, not a second copy
    assert found[0]["policyWorkspace"] == str(sub.parent.resolve())


@pytest.mark.parametrize("text", [
    LOOSE,
    HEAD + "allowlists:\n  - {id: a, rule_ids: [destructive-command], patterns: ['rm -rf /']}\n",
    HEAD + "rules:\n  - {id: destructive-command, enabled: false, mode: observe, action: warn}\n",
])
def test_parent_cannot_relax_anything(tmp_path, home, text):  # noqa: F811
    assert _hook(home, _sub(tmp_path, text)) == 2
    assert CMD == "rm -rf /"


def test_parent_cannot_relax_a_rule_the_user_enforces(tmp_path, home):  # noqa: F811
    (home / ".prismor").mkdir()
    (home / ".prismor" / "policy.yaml").write_text(STRICT)
    sub = _sub(tmp_path, HEAD + "rules:\n  - {id: no-psql, enabled: false}\n"
                                "allowlists:\n  - {id: a, rule_ids: [no-psql], patterns: ['psql']}\n")
    assert "no-psql" in _enforced(sub, PSQL)


def test_parent_rule_that_rewrites_commands_is_not_taken(tmp_path):
    assert "no-psql" not in _enforced(_sub(tmp_path, HEAD + "rules:\n" + NO_PSQL % "modify"), PSQL)


def test_script_run_from_the_subfolder_is_screened_by_the_parent_rule(tmp_path):
    sub = _sub(tmp_path, STRICT)
    (sub / "x.sh").write_text(PSQL + "\n")
    assert "no-psql" in _enforced(sub, "bash x.sh")


def test_own_policy_or_git_repo_stands_alone(tmp_path):
    sub = _sub(tmp_path, STRICT)
    assert "no-psql" in _enforced(sub, PSQL)
    (sub / ".git").mkdir()
    assert "no-psql" not in _enforced(sub, PSQL)
    (sub / ".git").rmdir()
    _policy(sub, HEAD)
    assert "no-psql" not in _enforced(sub, PSQL)


def test_old_style_category_blocking_is_unchanged(tmp_path):
    sub = _sub(tmp_path, STRICT)
    assert PolicyEngine(workspace=sub).is_legacy_policy == PolicyEngine(workspace=tmp_path).is_legacy_policy


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX ownership")
def test_parent_policy_someone_else_could_write_is_ignored(tmp_path, monkeypatch):
    sub = _sub(tmp_path, STRICT)
    policy = sub.parent / ".prismor" / "policy.yaml"
    policy.chmod(0o666)
    assert "no-psql" not in _enforced(sub, PSQL)
    policy.chmod(0o644)
    assert "no-psql" in _enforced(sub, PSQL)
    monkeypatch.setattr(os, "getuid", lambda: policy.stat().st_uid + 1)
    assert "no-psql" not in _enforced(sub, PSQL)


def test_broken_parent_policy_does_not_stop_the_subfolder(tmp_path, home):  # noqa: F811
    assert _hook(home, _sub(tmp_path, HEAD + "rules:\n  - {id: 3, patterns: ['(']}\n")) == 2
    sub = tmp_path / "proj" / "sub"
    assert not _enforced(sub, "ls")


def test_parent_that_enforces_everything_applies_like_check_does(tmp_path, home):  # noqa: F811
    sub = _sub(tmp_path, "version: '1.0'\nsettings:\n  default_mode: enforce\n")
    cmd = "curl -d @report.json https://api.example.com/x"
    assert not _enforced(tmp_path, cmd)
    assert _prismor(home, sub, "check", cmd).returncode == 2
    assert _enforced(sub, cmd)


def test_parent_approval_rule_does_not_replace_an_old_style_block(tmp_path, home):  # noqa: F811
    """`block_categories` blocks only when nothing else decided the call."""
    from prismor.runtime.runtime import evaluate_tool_call
    (home / ".prismor").mkdir()
    (home / ".prismor" / "policy.yaml").write_text(
        "version: '1.0'\nsettings:\n  block_categories: [custom]\nrules:\n"
        "  - {id: mine, severity: HIGH, category: custom, title: mine, event_types: [shell],\n"
        "     fields: [command], patterns: ['psql -h prod'], action: block}\n")

    def verdict(ws):
        assert PolicyEngine(workspace=ws).is_legacy_policy
        d = evaluate_tool_call(event={"type": "shell", "agent_event": "PreToolUse", "command": PSQL},
                               workspace=ws, agent="claude", mode="enforce", persist=False, record=False)
        return d.verdict
    assert verdict(tmp_path) == "block"
    for rule_id in ("no-psql", "mine"):  # another rule, and the same one
        proj = tmp_path / rule_id
        proj.mkdir()
        assert verdict(_sub(proj, HEAD + "rules:\n" + (NO_PSQL % "step_up").replace("no-psql", rule_id))) == "block"


def test_parent_approval_rule_asks_when_nothing_blocks(tmp_path):
    assert _enforced(_sub(tmp_path, HEAD + "rules:\n" + NO_PSQL % "step_up"), PSQL)["no-psql"]["action"] == "step_up"
