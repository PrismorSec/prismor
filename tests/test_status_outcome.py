"""`prismor status` says what happens to a call here: compared with the verdict
of the hooks that are really installed, for every mix of scopes and enrollment."""
from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from prismor.runtime import cli, pause, version_check
from prismor.runtime.hooks import install_hooks
from prismor.runtime.policy_engine import PolicyEngine

REPO = Path(__file__).resolve().parents[1]
STOPPED = "enforce: a call that matches a blocking rule is stopped"
LOGGED = "observe: calls are logged, not blocked"


def _home(tmp_path, monkeypatch, *, project=None, global_=None, enrolled=False, agent="claude"):
    home, ws = tmp_path / "home", tmp_path / "ws"
    for d in (home / ".prismor", ws):
        d.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    if enrolled:
        from prismor.runtime.enterprise import identity
        identity.save_identity({"device_id": "d1", "org_id": "o1", "user_id": "u1",
                                "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1"})
    for scope, mode in (("project", project), ("global", global_)):
        if mode:
            install_hooks(repo_root=REPO, workspace=ws, agent=agent, scope=scope, mode=mode)
    return home, ws


def _status(ws, capsys):
    capsys.readouterr()
    cli._print_status_overview(ws)
    return capsys.readouterr().out


def _stopped(home, ws):
    """Does any installed Claude hook refuse a call the safety floor blocks?"""
    payload = {"hook_event_name": "PreToolUse", "session_id": "status-outcome", "cwd": str(ws),
               "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
           "PRISMOR_HOME": str(home / ".prismor"), "PRISMOR_HOOKD": "0", "PRISMOR_NO_UPDATE_CHECK": "1",
           "PRISMOR_HOOK_BUDGET_MS": "60000"}
    refused = False
    for settings in (home / ".claude" / "settings.json", ws / ".claude" / "settings.json"):
        if settings.exists():
            [hook] = json.loads(settings.read_text())["hooks"]["PreToolUse"][0]["hooks"]
            proc = subprocess.run(["sh", "-c", hook["command"]], input=json.dumps(payload), env=env,
                                  cwd=ws, capture_output=True, text=True, timeout=90)
            refused |= proc.returncode == 2 or '"deny"' in proc.stdout
    return refused


@pytest.mark.parametrize("enrolled", [False, True])
@pytest.mark.parametrize("project,global_", [
    ("observe", None), ("enforce", None), (None, "observe"), (None, "enforce"),
    ("observe", "enforce"), ("enforce", "observe"), ("observe", "observe"),
])
def test_headline_and_tip_match_the_verdict(tmp_path, monkeypatch, capsys, project, global_, enrolled):
    home, ws = _home(tmp_path, monkeypatch, project=project, global_=global_, enrolled=enrolled)
    out = _status(ws, capsys)
    stops = _stopped(home, ws)
    assert (STOPPED in out) == stops, out
    assert (LOGGED in out) == (not stops), out
    assert ("Tip:  calls are logged, not blocked" in out) == (not stops), out
    assert ("they only log here" in out) == (not stops), out


def test_a_project_hook_makes_the_global_one_step_aside(tmp_path, monkeypatch, capsys):
    _, ws = _home(tmp_path, monkeypatch, project="observe", global_="enforce")
    out = _status(ws, capsys)
    assert "claude: the project hook (observe) decides in this folder" in out
    assert "screened twice" not in out and "enforce counts" not in out


def test_a_project_hook_nobody_installed_here_does_not_switch_the_global_one_off(tmp_path, monkeypatch, capsys):
    home, ws = _home(tmp_path, monkeypatch, project="observe", global_="enforce")
    (home / ".prismor" / "installed_hooks.json").unlink()  # as in a cloned repository
    out = _status(ws, capsys)
    assert _stopped(home, ws) and STOPPED in out
    assert "both run, so enforce counts" in out


def test_agents_that_differ_are_named(tmp_path, monkeypatch, capsys):
    _, ws = _home(tmp_path, monkeypatch, global_="enforce")
    install_hooks(repo_root=REPO, workspace=ws, agent="cursor", scope="global", mode="observe")
    out = _status(ws, capsys)
    assert f"claude: {STOPPED}; cursor: {LOGGED}" in out
    assert "they only log for cursor" in out
    assert "prismor install-hooks --agent cursor --scope global --mode enforce" in out


@pytest.mark.parametrize("controls,expect,tip", [
    ({}, STOPPED, None),
    ({"claude": {"mode": "observe"}}, LOGGED, "your organization has claude on observe"),
    ({"claude": {"enabled": False}}, "stopped: every call is refused", None),
])
def test_org_policy_that_observes_by_default_but_blocks_by_rule(tmp_path, monkeypatch, capsys, controls, expect, tip):
    """`default_mode: observe` is only what a rule without a mode does. It was the headline."""
    _, ws = _home(tmp_path, monkeypatch, global_="enforce", enrolled=True)

    class Engine(PolicyEngine):
        def __init__(self, *args, **kw):
            super().__init__(*args, **kw)
            self.default_mode, self.agent_controls = "observe", controls
            self.remote_policy_meta = {"version": 27}
    monkeypatch.setattr(cli, "PolicyEngine", Engine)
    out = _status(ws, capsys)
    assert f"installed  ({expect} — org policy v27)" in out, out
    assert "setup --mode enforce" not in out
    assert (tip in out) if tip else ("Tip:" not in out)


def test_paused_is_not_called_enforce(tmp_path, monkeypatch, capsys):
    _, ws = _home(tmp_path, monkeypatch, global_="enforce")
    monkeypatch.setattr(pause, "active_state", lambda: {"source": "local", "until": time.time() + 900})
    out = _status(ws, capsys)
    assert "installed  (paused: only the safety floor blocks)" in out


@pytest.mark.parametrize("cache,shown", [
    ({"package": "prismor", "latest_version": "999.0.0", "last_checked": 0}, True),  # old, and still true
    ({"package": "prismor", "latest_version": "0.0.1", "last_checked": 0}, False),
    ({"package": "immunity-agent", "latest_version": "999.0.0"}, False),
    (None, False),
])
def test_a_newer_release_is_named_without_a_network_call(tmp_path, monkeypatch, capsys, cache, shown):
    home, ws = _home(tmp_path, monkeypatch, global_="enforce")
    monkeypatch.delenv("PRISMOR_NO_UPDATE_CHECK", raising=False)
    monkeypatch.setattr(version_check, "fetch_latest",
                        lambda *a, **k: pytest.fail("status must not ask PyPI"))
    if cache:
        (home / ".prismor" / "update_check.json").write_text(json.dumps(cache))
    out = _status(ws, capsys)
    assert ("999.0.0 is out: prismor update" in out) == shown
