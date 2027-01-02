"""System (machine-wide) install: one root setup governs every user (Linux).

SYSTEM_DIR and the agents' system hook paths are redirected into tmp_path, so
these run unprivileged; the root/Linux gate itself is checked separately.
"""
from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from prismor.runtime import hooks, system_install


@pytest.fixture
def sysdir(tmp_path, monkeypatch):
    d = tmp_path / "etc-prismor"
    monkeypatch.setattr(system_install, "SYSTEM_DIR", d)
    monkeypatch.setattr(hooks, "SYSTEM_HOOK_PATHS", {
        "claude": tmp_path / "etc-claude-code" / "managed-settings.d" / "50-prismor.json",
        "cursor": tmp_path / "etc-cursor" / "hooks.json",
        "gemini": tmp_path / "etc-gemini-cli" / "settings.json",
        "copilot": tmp_path / "etc-github-copilot" / "policy.d" / "50-prismor.json",
    })
    monkeypatch.setattr(hooks, "_ROOT_UID", os.getuid() if hasattr(os, "getuid") else 0)
    return d


def _manage(d: Path) -> None:
    d.mkdir(parents=True, exist_ok=True)
    (d / "system.json").write_text("{}", encoding="utf-8")


def test_unmanaged_machine_keeps_per_user_paths(sysdir):
    from prismor.runtime import pause, unlock
    from prismor.runtime.enterprise import identity
    from prismor.runtime.store import prismor_home
    assert not system_install.is_system_managed()
    assert identity.identity_path() == prismor_home() / "identity.json"
    assert pause.pause_path() == prismor_home() / "pause.json"
    assert unlock.credential_path() == prismor_home() / "unlock.json"


def test_managed_machine_moves_policy_state_under_system_dir(sysdir):
    from prismor.runtime import floor_off, pause, store, unlock
    from prismor.runtime.enterprise import identity
    _manage(sysdir)
    for path in (identity.identity_path(), pause.pause_path(), unlock.credential_path(),
                 unlock.grant_path(), floor_off.path(), store._global_policy_path()):
        assert path.parent == sysdir, path


def test_managed_identity_and_pause_are_world_readable(sysdir):
    from prismor.runtime import pause
    from prismor.runtime.enterprise import identity
    _manage(sysdir)
    p = identity.save_identity({"device_id": "d", "device_key": "prism_dev_x"})
    assert stat.S_IMODE(p.stat().st_mode) == 0o600  # the key is admin-only
    assert identity.load_identity()["device_id"] == "d"
    pause.set_paused(60)
    assert stat.S_IMODE(pause.pause_path().stat().st_mode) == 0o644


def test_user_policy_file_cannot_weaken_a_system_selection(sysdir, tmp_path, monkeypatch):
    from prismor.runtime.enterprise import workspace_scope
    from prismor.runtime.policy_engine import PolicyEngine
    from prismor.runtime.setup_wizard import _render_selection_policy
    from prismor.runtime.store import prismor_home
    monkeypatch.setattr(workspace_scope, "is_managed", lambda _ws: False)
    ws = tmp_path / "ws"
    ws.mkdir()

    def mode(rule_id):
        eng = PolicyEngine(workspace=ws)
        return eng._resolve_mode(next(r for r in eng.rules if r.id == rule_id))

    # The user's own file selects nothing, so under it the rule only observes.
    prismor_home().mkdir(parents=True, exist_ok=True)
    (prismor_home() / "policy.yaml").write_text(_render_selection_policy([]), encoding="utf-8")
    assert mode("destructive-command") != "enforce"
    _manage(sysdir)
    (sysdir / "policy.yaml").write_text(_render_selection_policy(["destructive-command"]), encoding="utf-8")
    assert mode("destructive-command") == "enforce"


def test_system_hooks_install_readable_and_uninstall(sysdir, tmp_path):
    _manage(sysdir)
    repo_root = Path(__file__).resolve().parent.parent
    res = hooks.install_hooks(repo_root=repo_root, workspace=Path("/"), agent="all",
                              scope="system", mode="enforce")
    assert {r["agent"] for r in res} == {"claude", "cursor", "gemini", "copilot"}
    claude = hooks.SYSTEM_HOOK_PATHS["claude"]
    cfg = json.loads(claude.read_text())
    cmd = cfg["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert str(sysdir / "hook-dispatch.py") in cmd and "--workspace" not in cmd
    assert stat.S_IMODE(claude.stat().st_mode) == 0o644
    assert stat.S_IMODE((sysdir / "hook-dispatch.py").stat().st_mode) == 0o644
    assert hooks.hook_installed("claude", "system", tmp_path)
    hooks.uninstall_hooks(repo_root=repo_root, workspace=Path("/"), agent="all", scope="system")
    assert not hooks.hook_installed("claude", "system", tmp_path)
    assert not claude.exists()  # Prismor's own drop-in goes away entirely


REPO = Path(__file__).resolve().parent.parent


def _copilot(action, **kw):
    return action(repo_root=REPO, workspace=Path("/"), agent="copilot", scope="system", **kw)


@pytest.mark.parametrize("windows, mac, expected", [
    (False, False, "/etc/github-copilot/policy.d/50-prismor.json"),
    (False, True, "/etc/github-copilot/policy.d/50-prismor.json"),  # not /Library
    (True, False, "/pd/GitHub/Copilot/policy.d/50-prismor.json"),
])
def test_copilot_policy_file_location(monkeypatch, windows, mac, expected):
    monkeypatch.setattr(system_install, "IS_WINDOWS", windows)
    monkeypatch.setattr(system_install, "IS_MAC", mac)
    monkeypatch.setattr(system_install, "PROGRAM_DATA", Path("/pd"))
    monkeypatch.setattr(system_install, "PROGRAM_FILES", Path("/pf"))
    monkeypatch.setattr(hooks, "_codex_windows_requirements", lambda pd: pd)
    assert hooks._system_hook_paths()["copilot"].as_posix() == expected


def test_copilot_policy_hook_install_reinstall_uninstall(sysdir):
    _manage(sysdir)
    ours = hooks.SYSTEM_HOOK_PATHS["copilot"]
    ours.parent.mkdir(parents=True)
    vendor = ours.parent / "10-vendor.json"
    vendor.write_text('{"version": 1, "hooks": {"PreToolUse": [{"command": "/opt/vendor/check"}]}}', encoding="utf-8")
    before = vendor.read_bytes()

    _copilot(hooks.install_hooks, mode="observe")
    _copilot(hooks.install_hooks, mode="enforce")  # an upgrade or a mode change
    cfg = json.loads(ours.read_text(encoding="utf-8"))
    assert cfg["version"] == 1
    assert set(cfg["hooks"]) == {"PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop"}
    for entries in cfg["hooks"].values():
        [entry] = entries  # one each, not one per install
        assert "--agent copilot" in entry["command"] and "--mode enforce" in entry["command"]
        assert str(sysdir / "hook-dispatch.py") in entry["command"] and "--workspace" not in entry["command"]
        # Live on 1.0.129: with "command" alone in a policy file, Copilot denies every call.
        assert entry["powershell" if os.name == "nt" else "bash"] == entry["command"]
    if os.name != "nt":
        assert stat.S_IMODE(ours.stat().st_mode) == 0o644
    assert vendor.read_bytes() == before

    _copilot(hooks.uninstall_hooks)
    assert not ours.exists()
    assert vendor.read_bytes() == before
    assert _copilot(hooks.uninstall_hooks)[0]["removed"] is False


def test_copilot_uninstall_keeps_a_hook_someone_added_to_our_file(sysdir):
    _manage(sysdir)
    ours = hooks.SYSTEM_HOOK_PATHS["copilot"]
    _copilot(hooks.install_hooks, mode="enforce")
    cfg = json.loads(ours.read_text(encoding="utf-8"))
    theirs = {"type": "command", "command": "/opt/vendor/check"}
    cfg["hooks"]["PreToolUse"].append(theirs)
    ours.write_text(json.dumps(cfg), encoding="utf-8")
    _copilot(hooks.uninstall_hooks)
    left = json.loads(ours.read_text(encoding="utf-8"))["hooks"]
    assert [e for entries in left.values() for e in entries] == [theirs]


def _doctor(ws, capsys):
    from prismor.runtime import cli
    try:
        cli._run_doctor(ws, as_json=True)
    except SystemExit:
        pass
    return {c["name"]: c for c in json.loads(capsys.readouterr().out)["checks"]}


def test_doctor_and_status_see_a_machine_wide_install(sysdir, tmp_path, monkeypatch, capsys):
    """With nothing but a system install, doctor said no hooks were installed."""
    from prismor.runtime import cli
    _manage(sysdir)
    home, ws = tmp_path / "home", tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setenv("CODEX_HOME", str(home / ".codex"))
    monkeypatch.setitem(hooks.SYSTEM_HOOK_PATHS, "codex", tmp_path / "etc-codex" / "requirements.toml")
    hooks.install_hooks(repo_root=REPO, workspace=Path("/"), agent="all", scope="system", mode="enforce")
    rows = _doctor(ws, capsys)
    for agent in hooks.SYSTEM_HOOK_PATHS:
        assert rows[f"hook {agent} (system)"]["state"] == "ok", rows[f"hook {agent} (system)"]
    assert "copilot" in rows["hooks"]["detail"] and "system:" in rows["hooks"]["detail"]
    cli._print_status_overview(ws)
    out = capsys.readouterr().out
    assert "enforce" in out and "system:" in out and "copilot" in out


def test_managed_hooks_only_is_fine_once_copilot_has_the_policy_hook(sysdir, tmp_path, monkeypatch):
    """The org setting unloads the per-user hook; the machine-wide one stays, and
    needs no folder trust either."""
    from prismor.runtime import cli
    home, ws, lib = tmp_path / "home", tmp_path / "ws", tmp_path / "lib"
    for d in (home, ws, lib / "GitHubCopilot"):
        d.mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setattr(system_install, "IS_WINDOWS", False)
    monkeypatch.setattr(system_install, "IS_MAC", True)
    monkeypatch.setattr(system_install, "MAC_SUPPORT", lib)
    (lib / "GitHubCopilot" / "managed-settings.json").write_text('{"allowManagedHooksOnly": true}', encoding="utf-8")
    for scope in ("global", "project"):
        hooks.install_hooks(repo_root=REPO, workspace=ws, agent="copilot", scope=scope, mode="enforce")

    def user_row():
        return next(r for r in hooks.hook_health(ws) if r["agent"] == "copilot" and r["scope"] == "global")
    assert user_row()["state"] == "fail" and "setup --system" in user_row()["detail"]
    assert cli.copilot_trust_line(ws)
    _copilot(hooks.install_hooks, mode="enforce")
    assert user_row()["state"] != "fail"
    assert cli.copilot_trust_line(ws) is None


@pytest.mark.skipif(os.name == "nt", reason="Copilot checks ownership on Linux and macOS")
def test_doctor_reports_a_policy_file_copilot_would_not_accept(sysdir, tmp_path, monkeypatch):
    _manage(sysdir)
    ours = hooks.SYSTEM_HOOK_PATHS["copilot"]
    _copilot(hooks.install_hooks, mode="enforce")

    def row():
        [r] = [r for r in hooks.hook_health(tmp_path, scopes=("system",)) if r["agent"] == "copilot"]
        return r
    assert row()["state"] == "ok"
    ours.chmod(0o664)
    assert row()["state"] == "fail" and str(ours) in row()["detail"]
    _copilot(hooks.install_hooks, mode="enforce")  # re-running setup repairs it
    assert row()["state"] == "ok"
    elsewhere = tmp_path / "elsewhere.json"
    ours.rename(elsewhere)
    ours.symlink_to(elsewhere)
    assert row()["state"] == "fail" and "symlink" in row()["detail"]
    _copilot(hooks.install_hooks, mode="enforce")
    assert row()["state"] == "ok" and not ours.is_symlink()
    monkeypatch.setattr(hooks, "_ROOT_UID", os.getuid() + 1)  # someone else owns it
    assert row()["state"] == "fail"


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="needs folder permissions to apply")
def test_doctor_reports_a_policy_folder_the_user_cannot_enter(sysdir, tmp_path):
    """Path.exists() raises here before Python 3.14, which crashed doctor and status."""
    _manage(sysdir)
    folder = hooks.SYSTEM_HOOK_PATHS["copilot"].parent
    _copilot(hooks.install_hooks, mode="enforce")
    folder.chmod(0)
    try:
        [row] = [r for r in hooks.hook_health(tmp_path, scopes=("system",)) if r["agent"] == "copilot"]
        assert row["state"] == "fail" and "cannot be read" in row["detail"]
        (sysdir / "system.json").unlink()  # no system install: another product's folder is not our news
        assert not [r for r in hooks.hook_health(tmp_path, scopes=("system",)) if r["agent"] == "copilot"]
    finally:
        folder.chmod(0o755)


@pytest.mark.parametrize("settings, managed_only", [
    ({"strictPluginOnlyCustomization": ["hooks"]}, True),
    ({"strictPluginOnlyCustomization": True}, True),
    ({"strictPluginOnlyCustomization": ["mcp"]}, False),
    ({"allowManagedHooksOnly": False}, False),
])
def test_copilot_strict_setting_counts_as_managed_hooks_only(tmp_path, monkeypatch, settings, managed_only):
    monkeypatch.setattr(system_install, "IS_WINDOWS", False)
    monkeypatch.setattr(system_install, "IS_MAC", True)
    monkeypatch.setattr(system_install, "MAC_SUPPORT", tmp_path)
    (tmp_path / "GitHubCopilot").mkdir()
    (tmp_path / "GitHubCopilot" / "managed-settings.json").write_text(json.dumps(settings), encoding="utf-8")
    assert bool(hooks._managed_hooks_only("copilot")) is managed_only


def test_system_scope_rejects_agents_without_a_machine_location(sysdir):
    with pytest.raises(ValueError, match="no machine-wide hook location"):
        hooks._config_path("windsurf", "system", Path("/"))


def test_unreadable_interpreter_is_caught(tmp_path):
    if system_install.unreadable_by_others(tmp_path) is not None:
        pytest.skip("tmp dir is private (macOS per-user TMPDIR)")
    private = tmp_path / "root-home"
    (private / "bin").mkdir(parents=True)
    py = private / "bin" / "python3"
    py.write_text("", encoding="utf-8")
    py.chmod(0o755)
    assert system_install.unreadable_by_others(py) is None
    private.chmod(0o700)
    try:
        assert system_install.unreadable_by_others(py) == private
    finally:
        private.chmod(0o755)


@pytest.mark.skipif(os.name == "nt", reason="geteuid is POSIX")
def test_system_install_refuses_without_root(monkeypatch):
    monkeypatch.setattr(system_install.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(system_install.sys, "platform", "linux")
    assert "root" in system_install.check_supported()


def test_permission_hint_only_for_system_files(sysdir):
    err = PermissionError(13, "Permission denied", str(sysdir / "pause.json"))
    assert "system-wide" in system_install.permission_hint(err)
    assert system_install.permission_hint(PermissionError(13, "x", "/tmp/other")) is None


def test_enroll_status_exits_nonzero_when_not_enrolled(tmp_path):
    from prismor.runtime import cli
    with pytest.raises(SystemExit) as exc:
        cli.main(["--workspace", str(tmp_path), "enroll-status"])
    assert exc.value.code == 1


def test_mkdir_public_opens_every_created_dir_under_strict_umask(tmp_path):
    old = os.umask(0o077)
    try:
        target = tmp_path / "etc-claude-code" / "managed-settings.d"
        system_install.mkdir_public(target)
    finally:
        os.umask(old)
    for d in (target, target.parent):
        assert stat.S_IMODE(d.stat().st_mode) == 0o755, d


def test_pause_is_root_only_on_a_system_install(sysdir, tmp_path, monkeypatch):
    from prismor.runtime import cli
    _manage(sysdir)
    monkeypatch.setattr(system_install.os, "geteuid", lambda: 1000)
    assert "admin-only" in cli._pause_refusal("pause", tmp_path)
    monkeypatch.setattr(system_install.os, "geteuid", lambda: 0)
    assert cli._pause_refusal("pause", tmp_path) is None  # MDM script: no terminal needed


def _codex_req(sysdir, tmp_path, monkeypatch):
    path = tmp_path / "etc-codex" / "requirements.toml"
    hooks.SYSTEM_HOOK_PATHS["codex"] = path
    _manage(sysdir)
    return path


def _install_codex():
    repo_root = Path(__file__).resolve().parent.parent
    return hooks.install_hooks(repo_root=repo_root, workspace=Path("/"), agent="codex",
                               scope="system", mode="enforce")


def test_codex_requirements_written_as_managed_hooks(sysdir, tmp_path, monkeypatch):
    path = _codex_req(sysdir, tmp_path, monkeypatch)
    _install_codex()
    data = hooks._toml_loads(path.read_text())
    assert data["features"]["hooks"] is True
    assert data["hooks"]["managed_dir"] == str(sysdir)
    cmd = data["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
    assert str(sysdir / "hook-dispatch.py") in cmd and "--agent codex" in cmd
    assert stat.S_IMODE(path.stat().st_mode) == 0o644
    _install_codex()  # idempotent: one block, still valid TOML
    assert path.read_text().count(hooks._CODEX_REQ_BEGIN) == 1


def test_codex_keeps_an_orgs_requirements_and_uninstalls_cleanly(sysdir, tmp_path, monkeypatch):
    path = _codex_req(sysdir, tmp_path, monkeypatch)
    path.parent.mkdir(parents=True)
    path.write_text('allowed_sandbox_modes = ["read-only"]\n')
    _install_codex()
    assert hooks._toml_loads(path.read_text())["allowed_sandbox_modes"] == ["read-only"]
    hooks.uninstall_hooks(repo_root=Path("."), workspace=Path("/"), agent="codex", scope="system")
    assert path.read_text() == 'allowed_sandbox_modes = ["read-only"]\n'


def test_codex_refuses_to_redeclare_an_orgs_hooks_table(sysdir, tmp_path, monkeypatch):
    path = _codex_req(sysdir, tmp_path, monkeypatch)
    path.parent.mkdir(parents=True)
    original = "[features]\nhooks = false\n"
    path.write_text(original)
    with pytest.raises(ValueError, match="Merge this into it by hand"):
        _install_codex()
    assert path.read_text() == original


def test_device_key_is_admin_only_and_users_see_a_keyless_identity(sysdir, monkeypatch):
    from prismor.runtime.enterprise import identity
    _manage(sysdir)
    p = identity.save_identity({"device_id": "d1", "org_id": "o1", "device_key": "prism_dev_secret"})
    assert stat.S_IMODE(p.stat().st_mode) == 0o600
    public = sysdir / "identity-public.json"
    assert stat.S_IMODE(public.stat().st_mode) == 0o644
    assert "prism_dev_secret" not in public.read_text()
    # A user's process can't read the private file: no key, still enrolled.
    monkeypatch.setattr(identity, "load_identity", lambda: None)
    assert identity.keyless_identity()["device_id"] == "d1"
    assert identity.is_enrolled()


def test_keyless_user_spools_telemetry_instead_of_calling_out(sysdir, monkeypatch):
    import urllib.request
    from prismor.runtime import sinks
    from prismor.runtime.enterprise import identity, telemetry_spool
    _manage(sysdir)
    identity.save_identity({"device_id": "d1", "org_id": "o1", "device_key": "k"})
    monkeypatch.setattr(identity, "load_identity", lambda: None)
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: (_ for _ in ()).throw(AssertionError("network")))
    sinks.upload_telemetry([{"id": "e1", "verdict": "blocked"}])
    assert telemetry_spool.pending_count() == 1


def test_system_sync_uploads_every_users_spool(sysdir, tmp_path, monkeypatch):
    from prismor.runtime import sinks
    from prismor.runtime.enterprise import identity, remote_policy, telemetry_spool
    _manage(sysdir)
    identity.save_identity({"device_id": "d1", "org_id": "o1", "device_key": "k"})
    homes = []
    for user in ("alice", "bob"):
        h = tmp_path / user / ".prismor"
        h.mkdir(parents=True)
        monkeypatch.setenv("PRISMOR_HOME", str(h))
        telemetry_spool.append([{"id": f"{user}-1"}, {"id": f"{user}-2"}])
        homes.append(h)
    monkeypatch.delenv("PRISMOR_HOME")
    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: homes)
    monkeypatch.setattr(remote_policy, "fetch", lambda force=False: True)
    sent = []

    def fake_upload(records, **_):
        sent.extend(telemetry_spool.drain(500) + records)
    monkeypatch.setattr(sinks, "upload_telemetry", fake_upload)
    res = system_install.sync()
    assert res["policy_pulled"] and res["homes"] == 2
    assert res["pending_before"] == 4 and res["pending_after"] == 0
    assert sorted(r["id"] for r in sent if "id" in r) == ["alice-1", "alice-2", "bob-1", "bob-2"]
    assert [r.get("type") for r in sent].count("device_status") == 1  # the machine's own status


def test_repo_policy_file_is_ignored_unless_admin_allows_it(sysdir, tmp_path, monkeypatch):
    from prismor.runtime.enterprise import workspace_scope
    from prismor.runtime.policy_engine import PolicyEngine
    from prismor.runtime.setup_wizard import _render_selection_policy
    monkeypatch.setattr(workspace_scope, "is_managed", lambda _ws: False)
    ws = tmp_path / "repo"
    (ws / ".prismor").mkdir(parents=True)
    (ws / ".prismor" / "policy.yaml").write_text(_render_selection_policy([]), encoding="utf-8")
    _manage(sysdir)
    sel = _render_selection_policy(["destructive-command"])

    (sysdir / "policy.yaml").write_text(sel, encoding="utf-8")
    eng = PolicyEngine(workspace=ws)
    assert eng.project_policy_ignored == str(ws / ".prismor" / "policy.yaml")
    assert eng._resolve_mode(next(r for r in eng.rules if r.id == "destructive-command")) == "enforce"
    (sysdir / "policy.yaml").write_text(sel.replace("settings:\n", "settings:\n  allow_project_policy: true\n"),
                                        encoding="utf-8")
    assert PolicyEngine(workspace=ws).project_policy_ignored is None


def test_local_agents_yaml_cannot_switch_an_agent_to_observe(sysdir, tmp_path):
    from prismor.runtime import agents
    from prismor.runtime.store import prismor_home
    prismor_home().mkdir(parents=True, exist_ok=True)
    (prismor_home() / "agents.yaml").write_text("agents:\n  claude:\n    mode: observe\n", encoding="utf-8")
    agents._CONFIG_CACHE.clear()
    assert agents.resolve_agent_control("claude", tmp_path).mode == "observe"
    _manage(sysdir)
    agents._CONFIG_CACHE.clear()
    assert agents.resolve_agent_control("claude", tmp_path).mode is None


def test_system_install_forbids_personal_workspaces(sysdir):
    from prismor.runtime.enterprise import workspace_scope
    assert workspace_scope.org_allows_personal()
    _manage(sysdir)
    assert not workspace_scope.org_allows_personal()


def test_block_message_points_users_at_their_admin(sysdir, monkeypatch):
    from prismor.runtime import unblock
    _manage(sysdir)
    monkeypatch.setattr(system_install, "is_elevated", lambda: False)
    text = unblock.format_unblock({"ruleId": "destructive-command", "severity": "critical"})
    assert "administrator" in text
    assert "prismor allow" not in text and "prismor unlock" not in text


def test_enroll_never_prompts_on_a_system_install(sysdir, tmp_path, monkeypatch, capsys):
    """An MDM install enrolls with no person attached; the per-user offer would block on input()."""
    from prismor.runtime import cli
    _manage(sysdir)
    monkeypatch.setattr("builtins.input", lambda *_: (_ for _ in ()).throw(AssertionError("prompted")))
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True, raising=False)
    cli._offer_post_enroll_install(tmp_path)
    assert "already screens every user" in capsys.readouterr().out


@pytest.mark.skipif(os.name == "nt" or os.getuid() == 0, reason="needs a non-root owner to switch to")
def test_system_sync_works_in_a_home_as_its_owner(sysdir, tmp_path, monkeypatch):
    """GHSA-p4pq: root opened and chowned files in a folder the user controls, so a link there reached root's files."""
    from prismor.runtime import sinks
    from prismor.runtime.enterprise import identity, remote_policy, telemetry_spool
    _manage(sysdir)
    identity.save_identity({"device_id": "d1", "org_id": "o1", "device_key": "k"})
    good, bad = tmp_path / "alice" / ".prismor", tmp_path / "bob" / ".prismor"
    for h in (good, bad):
        h.mkdir(parents=True)
        monkeypatch.setenv("PRISMOR_HOME", str(h))
        telemetry_spool.append([{"id": h.parent.name}])
    monkeypatch.delenv("PRISMOR_HOME")
    ids = {"uid": 0}
    real_uid = os.getuid()

    def seteuid(uid):
        if uid and os.environ.get("PRISMOR_HOME") == str(bad):
            raise PermissionError("no switch")
        ids["uid"] = uid
    monkeypatch.setattr(os, "geteuid", lambda: ids["uid"])
    monkeypatch.setattr(os, "seteuid", seteuid)
    monkeypatch.setattr(os, "setegid", lambda gid: None)
    monkeypatch.setattr(os, "setgroups", lambda groups: None)
    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: [good, bad])
    monkeypatch.setattr(remote_policy, "fetch", lambda force=False: True)
    seen = []

    def upload(records, **_):
        if records:  # the machine's own status, sent as root
            return
        # The key file is root's: the user being acted as could not open it.
        monkeypatch.setattr(identity, "identity_path", lambda: tmp_path / "unreadable")
        seen.append((ids["uid"], identity.load_identity()["device_key"], [r["id"] for r in telemetry_spool.drain(500)]))
    monkeypatch.setattr(sinks, "upload_telemetry", upload)
    res = system_install.sync()
    assert seen == [(real_uid, "k", ["alice"])]
    assert any("no switch" in e for e in res["errors"])  # bob's home is skipped, never touched as root
    assert ids["uid"] == 0 and identity.held is None


@pytest.mark.skipif(os.name == "nt" or os.getuid() == 0, reason="needs folder permissions to apply")
def test_system_sync_clears_what_sudo_left_in_a_home(sysdir, tmp_path, monkeypatch):
    """`sudo prismor` on a Mac leaves root's lock in the user's ~/.prismor; their hooks then dropped every record."""
    from prismor.runtime import sinks
    from prismor.runtime.enterprise import identity, remote_policy, telemetry_spool
    _manage(sysdir)
    identity.save_identity({"device_id": "d1", "org_id": "o1", "device_key": "k"})
    home = tmp_path / "alice" / ".prismor"
    home.mkdir(parents=True)
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    telemetry_spool.append([{"id": "from-sudo"}])
    roots = {"telemetry-spool.jsonl", "telemetry-spool.jsonl.lock"}
    for name in roots:
        (home / name).chmod(0)  # what root's 0600 file is to alice
    (home / "mine.lock").write_text("")
    (home / "policy.yaml").write_text("")
    telemetry_spool.append([{"id": "lost"}])
    monkeypatch.setattr(system_install, "_left_by_root", lambda f: f.name in roots | {"policy.yaml"})
    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: [home])
    monkeypatch.setattr(remote_policy, "fetch", lambda force=False: True)
    monkeypatch.setattr(sinks, "upload_telemetry", lambda records, **_: None)
    res = system_install.sync()
    assert not [e for e in res["errors"] if str(home) in e]
    telemetry_spool.append([{"id": "kept"}])
    assert [r["id"] for r in telemetry_spool.drain(500)] == ["kept"]
    assert (home / "mine.lock").exists() and (home / "policy.yaml").exists()
    # Root made the whole folder: say so, and leave what is in it.
    monkeypatch.setattr(system_install, "_left_by_root", lambda f: True)
    assert any("belongs to root" in e for e in system_install.sync()["errors"])
    assert (home / "mine.lock").exists()


@pytest.mark.skipif(os.name == "nt" or os.getuid() == 0, reason="needs a non-root owner to switch to")
def test_a_linked_prismor_folder_does_not_keep_root(tmp_path, monkeypatch):
    """~/.prismor -> a root-owned folder must not make the sync think the home is root's."""
    home = tmp_path / ".prismor"
    home.symlink_to("/etc")
    switched = []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(os, "seteuid", switched.append)
    monkeypatch.setattr(os, "setegid", lambda gid: None)
    monkeypatch.setattr(os, "setgroups", lambda groups: None)
    with system_install._as_owner(home):
        assert switched == [os.getuid()]
    assert switched == [os.getuid(), 0]
