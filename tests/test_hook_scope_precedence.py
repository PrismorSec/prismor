"""Same agent hooked at project and global scope (table item 7): the project
hook takes precedence and the global one steps aside."""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path

import pytest

from prismor.runtime import cli, hook_dispatch, hooks

REPO_ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    ws = tmp_path / "ws"
    (ws / ".git").mkdir(parents=True)
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr("sys.stdin", io.StringIO())
    from prismor.runtime.enterprise import identity
    monkeypatch.setattr(identity, "is_enrolled", lambda: False)
    return home, ws


def _install(ws, scope, mode="observe", portable=False):
    cli._cmd_install_hooks(argparse.Namespace(agent="claude", scope=scope, mode=mode, portable=portable), ws, REPO_ROOT)


def _yields(ws, cwd=None, ws_value=None):
    return hook_dispatch._global_hook_yields("claude", {"cwd": str(cwd or ws)}, ws_value)


def test_global_hook_yields_to_recorded_project_hook(env):
    home, ws = env
    _install(ws, "user", "enforce")
    _install(ws, "project", "observe")
    assert _yields(ws)
    (ws / "sub").mkdir()
    assert _yields(ws, cwd=ws / "sub")  # a subfolder of the repo the project hook was installed in


def test_project_invocation_never_yields(env):
    home, ws = env
    _install(ws, "user")
    _install(ws, "project")
    assert not _yields(ws, ws_value=str(ws))


def test_no_project_hook_global_runs(env):
    home, ws = env
    _install(ws, "user")
    assert not _yields(ws)


def test_committed_project_hook_not_installed_here_does_not_switch_global_off(env):
    home, ws = env
    _install(ws, "user", "enforce")
    _install(ws, "project", "observe")
    from prismor.runtime import hook_drift
    hook_drift.record("hook", "claude", "project", ws, installed=False)  # as if the file came from a clone
    assert not _yields(ws)


def test_portable_project_hook_cannot_take_precedence(env):
    home, ws = env
    _install(ws, "user")
    _install(ws, "project", portable=True)
    assert not _yields(ws)


def test_enrolled_device_keeps_global(env, monkeypatch):
    home, ws = env
    _install(ws, "user", "enforce")
    _install(ws, "project", "observe")
    from prismor.runtime.enterprise import identity
    monkeypatch.setattr(identity, "is_enrolled", lambda: True)
    assert not _yields(ws)


def test_install_notes_precedence(env, capsys):
    home, ws = env
    _install(ws, "user", "enforce")
    _install(ws, "project", "observe")
    out = capsys.readouterr().out
    assert "project hook takes precedence (observe mode)" in out
    assert "screened twice" not in out


def test_install_warns_when_precedence_cannot_apply(env, capsys):
    home, ws = env
    _install(ws, "user")
    _install(ws, "project", portable=True)
    assert "screened twice" in capsys.readouterr().out


def test_hook_mode_reads_each_scope(env):
    home, ws = env
    _install(ws, "user", "enforce")
    assert hooks.hook_mode("claude", "global", ws) == "enforce"
    assert hooks.hook_mode("claude", "project", ws) is None


def _dispatch(home, ws, *extra):
    import os, subprocess, sys
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s", "tool_use_id": "t1",
               "cwd": str(ws), "tool_input": {"command": "rm -rf ~/"}}
    env = {**os.environ, "HOME": str(home), "PRISMOR_HOME": str(home / ".prismor"),
           "PYTHONPATH": str(REPO_ROOT), "PRISMOR_DOGFOOD": "0"}
    env.pop("PRISMOR_WORKSPACE", None)
    return subprocess.run([sys.executable, "-m", "prismor.runtime.cli", "hook-dispatch", "--agent", "claude",
                           "--mode", "enforce", *extra], input=json.dumps(payload), capture_output=True,
                          text=True, cwd=str(ws), env=env, timeout=120)


def test_global_enforce_steps_aside_end_to_end(env):
    home, ws = env
    _install(ws, "user", "enforce")
    _install(ws, "project", "observe")
    glob = _dispatch(home, ws)
    assert (glob.returncode, glob.stdout.strip()) == (0, "")
    proj = _dispatch(home, ws, "--workspace", str(ws))  # the project hook still screens
    assert proj.returncode == 2 or "deny" in proj.stdout
