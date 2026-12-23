"""A second Claude or Codex account runs from its own folder, which the global hook must reach."""
import json
import os
from pathlib import Path

import pytest

from prismor.runtime import cloaking, hooks
from prismor.runtime.agent_accounts import account_homes

REPO = Path(__file__).resolve().parents[1]


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    for var in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "T3CODE_HOME"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: h))
    # A machine-wide install on the machine running the tests would hide gaps.
    monkeypatch.setattr(hooks, "SYSTEM_HOOK_PATHS",
                        {a: tmp_path / "system" / a for a in hooks.SYSTEM_HOOK_PATHS})
    return h


def _claude_account(home, name=".claude-work", settings=None):
    d = home / name
    d.mkdir()
    (d / ".claude.json").write_text("{}")
    if settings is not None:
        (d / "settings.json").write_text(settings if isinstance(settings, str) else json.dumps(settings))
    return d


def _install(home, agent, mode="enforce"):
    return hooks.install_hooks(repo_root=REPO, workspace=home / "repo", agent=agent, scope="global", mode=mode)[0]


def _shadow(home, name="shadow"):
    """A second Codex account the way T3 Code builds it: links back to ~/.codex."""
    d = home / name
    d.mkdir()
    (home / ".codex").mkdir(exist_ok=True)
    try:
        for f in ("hooks.json", "config.toml"):
            (d / f).symlink_to(home / ".codex" / f)
    except OSError:
        pytest.skip("no symlinks here")
    return d


def _t3(home, instances):
    d = home / ".t3" / "userdata"
    d.mkdir(parents=True)
    (d / "settings.json").write_text(json.dumps({"providerInstances": instances}))


def test_finds_folders_from_the_environment_t3_and_siblings(home, monkeypatch):
    sibling = _claude_account(home)
    for name in ("from-env", "t3-path", "t3-env"):
        (home / name).mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / "from-env"))
    _t3(home, {
        "a": {"driver": "claudeAgent", "config": {"homePath": "~/t3-path"}},
        "b": {"driver": "claudeAgent", "environment": [{"name": "CLAUDE_CONFIG_DIR", "value": str(home / "t3-env")}]},
        "c": {"driver": "claudeAgent", "config": {"homePath": "~/not-created"}},
        "d": {"driver": "claudeAgent", "config": {"homePath": "relative"}},
        "e": {"driver": "cursor", "config": {"homePath": "~/from-env"}},
        "f": None,
    })
    monkeypatch.setattr(os.path, "expanduser", lambda p: str(p).replace("~", str(home), 1))
    assert set(account_homes("claude")) == {home / "from-env", home / "t3-path", home / "t3-env", sibling}


def test_ignores_the_default_folder_and_unrelated_folders(home, monkeypatch):
    (home / ".claude").mkdir()
    (home / ".claude" / ".claude.json").write_text("{}")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / ".claude"))
    (home / ".claude-notes").mkdir()
    assert account_homes("claude") == []
    assert account_homes("cursor") == []


def test_one_bad_entry_does_not_hide_the_others(home):
    acct = _claude_account(home, ".claude-gold")
    _t3(home, {"a": {"driver": "claudeAgent", "config": {"homePath": "~no-such-user-here/x"}},
               "b": {"driver": "claudeAgent", "config": {"homePath": "bad\x00path"}}})
    assert account_homes("claude") == [acct]


def test_the_normal_codex_folder_counts_when_codex_home_points_elsewhere(home, monkeypatch):
    (home / ".codex").mkdir()
    (home / "other").mkdir()
    monkeypatch.setenv("CODEX_HOME", str(home / "other"))
    assert account_homes("codex") == [home / ".codex"]


def test_a_broken_t3_settings_file_is_ignored(home):
    d = home / ".t3" / "userdata"
    d.mkdir(parents=True)
    for text in ("{not json", "[]", '{"providerInstances": []}'):
        (d / "settings.json").write_text(text)
        assert account_homes("claude") == []


def test_claude_install_reaches_the_account_and_keeps_its_own_settings(home):
    own = {"type": "command", "command": "my-linter"}
    acct = _claude_account(home, settings={"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [own]}]}})
    result = _install(home, "claude")
    assert result["accountPaths"] == [str(acct / "settings.json")] and not result["accountErrors"]
    first = (acct / "settings.json").read_text()
    data = json.loads(first)
    commands = [h["command"] for e in data["hooks"]["PreToolUse"] for h in e["hooks"]]
    assert data["model"] == "opus" and "my-linter" in commands
    assert sum("hook-dispatch" in c for c in commands) == 1
    _install(home, "claude")
    assert (acct / "settings.json").read_text() == first  # a second run adds nothing


def test_project_install_leaves_accounts_alone(home):
    acct = _claude_account(home)
    (home / "repo").mkdir()
    hooks.install_hooks(repo_root=REPO, workspace=home / "repo", agent="claude", scope="project", mode="observe")
    assert not (acct / "settings.json").exists()


def test_an_unreadable_account_is_reported_and_not_overwritten(home):
    acct = _claude_account(home, settings="{oops")
    result = _install(home, "claude")
    assert "settings.json" in result["accountErrors"][0]
    assert (acct / "settings.json").read_text() == "{oops"
    assert hooks.hook_installed("claude", "global", home)


def test_uninstall_removes_only_our_hook_from_the_account(home):
    own = {"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "my-notify"}]}]}}
    acct = _claude_account(home, settings=own)
    _install(home, "claude")
    cloaking.install(workspace=home, scope="user")
    assert "decloak" in (acct / "settings.json").read_text()
    hooks.uninstall_hooks(repo_root=REPO, workspace=home, agent="claude", scope="global")
    text = (acct / "settings.json").read_text()
    assert "my-notify" in text and "hook-dispatch" not in text and "decloak" not in text


def test_status_warns_until_the_account_is_covered(home):
    _install(home, "claude")
    assert hooks.account_gaps(home) == []
    acct = _claude_account(home)  # added after the install
    gap, = hooks.account_gaps(home)
    assert gap["home"] == str(acct) and "not screened" in gap["problem"]
    row, = [r for r in hooks.hook_health(home) if str(acct) in str(r.get("detail"))]
    assert row["state"] == "warn" and row["configured"] is False
    _install(home, "claude")
    assert hooks.account_gaps(home) == []


def test_no_warning_without_a_global_hook(home):
    _claude_account(home)
    assert hooks.account_gaps(home) == []


def test_cloaking_is_part_of_coverage(home):
    acct = _claude_account(home)
    _install(home, "claude")
    cloaking.install(workspace=home, scope="user")
    assert hooks.account_gaps(home) == []
    cloaking.uninstall(workspace=home, scope="user", config_path=acct / "settings.json")
    gap, = hooks.account_gaps(home)
    assert "cloak" in gap["fix"]


def test_a_new_account_gets_cloaking_from_the_hook_install(home):
    _install(home, "claude")
    cloaking.install(workspace=home, scope="user")
    acct = _claude_account(home)
    _install(home, "claude")
    assert "decloak" in (acct / "settings.json").read_text()


def test_self_heal_covers_a_new_account_in_the_same_mode(home, monkeypatch):
    _install(home, "claude", mode="enforce")
    acct = _claude_account(home)
    monkeypatch.setattr(hooks, "unguarded_agents", lambda ws: [])
    assert hooks.ensure_global_coverage(repo_root=REPO, workspace=home, mode="observe") == ["claude"]
    text = (acct / "settings.json").read_text()
    assert "--mode enforce" in text and "--mode observe" not in text
    assert hooks.ensure_global_coverage(repo_root=REPO, workspace=home, mode="observe") == []


def test_a_linked_codex_account_is_trusted_by_its_own_path(home):
    _install(home, "codex")
    shadow = _shadow(home)
    _t3(home, {"x": {"driver": "codex", "config": {"shadowHomePath": str(shadow)}}})
    gap, = hooks.account_gaps(home)  # the file is there, but Codex skips it
    assert "not trusted" in gap["problem"]
    _install(home, "codex")
    assert hooks.account_gaps(home) == []
    state = hooks._codex_trust_state(home / ".codex" / "config.toml")
    for folder in (home / ".codex", shadow):
        assert any(key.startswith(str(folder.resolve() / "hooks.json") + ":pre_tool_use:") for key in state)
    assert (shadow / "hooks.json").is_symlink() and (shadow / "config.toml").is_symlink()


@pytest.mark.parametrize("shared_name", [".codex", "work-codex"])
def test_missing_links_in_a_t3_account_are_linked_not_written(home, shared_name):
    """T3 refuses to start a linked account that holds a regular hooks.json."""
    shared, shadow = home / shared_name, home / "shadow"
    (shared / "sessions").mkdir(parents=True)
    shadow.mkdir()
    try:
        (shadow / "sessions").symlink_to(shared / "sessions")
    except OSError:
        pytest.skip("no symlinks here")
    _t3(home, {"x": {"driver": "codex", "config": {"shadowHomePath": str(shadow)}}})
    assert not _install(home, "codex")["accountErrors"]
    for name in ("hooks.json", "config.toml"):
        assert (shadow / name).is_symlink() and (shadow / name).resolve() == (shared / name).resolve()
    assert "hook-dispatch" in (shared / "hooks.json").read_text()
    assert hooks.account_gaps(home) == []


def test_a_separate_codex_account_gets_its_own_hook_and_config(home):
    acct = home / ".codex_personal"
    acct.mkdir()
    (acct / "auth.json").write_text("{}")
    _install(home, "codex")
    assert "hook-dispatch" in (acct / "hooks.json").read_text()
    assert hooks._codex_hooks_feature_on(acct)
    assert hooks.codex_hook_trust(home / "repo", codex_home=acct)["status"] == "trusted"
    (acct / "config.toml").write_text("[features]\nhooks = false\n")
    gap, = hooks.account_gaps(home)
    assert "turned off" in gap["problem"]
    _install(home, "codex")  # must replace the flag, not add a second key
    assert hooks._codex_hooks_feature_on(acct) and hooks.account_gaps(home) == []


@pytest.mark.parametrize("before", [
    "[features]\nhooks = false\n",
    "[features]\nother = true\nhooks = false # off\n\n[x]\nhooks = false\n",
    "[features]\nother = true\n\n[x]\nhooks = false\n",
    "[features]\nhooks = false",
    "features.other = true\n[x]\nhooks = false\n",
    "features.hooks = true\n",
])
def test_turning_the_codex_flag_on_keeps_the_file_valid(tmp_path, before):
    path = tmp_path / "config.toml"
    path.write_text(before)
    hooks._ensure_codex_hooks_feature_enabled(path)
    after = hooks._toml_loads(path.read_text())
    assert after["features"]["hooks"] is True
    assert after.get("x") == hooks._toml_loads(before).get("x")
    assert after["features"].get("other") == hooks._toml_loads(before)["features"].get("other")
