"""Tests for PrismorSec/prismor#1218:
- Warn on `prismor uninstall-hooks` when the device is enrolled (ensure_global_coverage
  will re-install removed global hooks on the next policy refresh unless `prismor logout`
  is run first).
- Do not print the enrolled warning on non-enrolled devices.
- Note remaining non-hook Prismor entries in Claude Code's settings.json
  (`permissions.allow`, `enabledPlugins`, `extraKnownMarketplaces`).
"""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path

import pytest

from prismor.runtime import cli, hooks

REPO_ROOT = Path(__file__).resolve().parent.parent


class _FakeTTY(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setattr("sys.stdin", _FakeTTY())
    return home, ws


def _run_uninstall(ws: Path, *, agent: str = "claude", scope: str = "user") -> None:
    args = argparse.Namespace(
        command="uninstall-hooks",
        agent=agent,
        scope=scope,
        workspace=str(ws),
    )
    cli._cmd_uninstall_hooks(args, workspace=ws, repo_root=REPO_ROOT)


def test_uninstall_hooks_warns_when_enrolled_global(env, monkeypatch, capsys):
    _home, ws = env
    hooks.install_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="global", mode="observe")
    monkeypatch.setattr("prismor.runtime.enterprise.identity.is_enrolled", lambda: True)

    _run_uninstall(ws, agent="claude", scope="user")
    out = capsys.readouterr().out

    assert "Removed claude hooks" in out
    assert "enrolled" in out.lower()
    assert "ensure_global_coverage" in out
    assert "prismor logout" in out


def test_uninstall_hooks_no_enrolled_warning_when_not_enrolled(env, monkeypatch, capsys):
    _home, ws = env
    hooks.install_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="global", mode="observe")
    monkeypatch.setattr("prismor.runtime.enterprise.identity.is_enrolled", lambda: False)

    _run_uninstall(ws, agent="claude", scope="user")
    out = capsys.readouterr().out

    assert "Removed claude hooks" in out
    assert "ensure_global_coverage" not in out
    assert "prismor logout" not in out
    assert "enrolled" not in out.lower()


def test_uninstall_hooks_enrolled_project_scope_only_warns_when_unguarded(env, monkeypatch, capsys):
    _home, ws = env
    monkeypatch.setattr("prismor.runtime.enterprise.identity.is_enrolled", lambda: True)

    # Case 1: global hook still present -> project uninstall does not leave agent unguarded.
    hooks.install_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="global", mode="observe")
    hooks.install_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="project", mode="observe")
    _run_uninstall(ws, agent="claude", scope="project")
    out_with_global = capsys.readouterr().out
    assert "still hooked at global scope" in out_with_global
    assert "ensure_global_coverage" not in out_with_global

    # Case 2: remove global hook, re-install project hook, then uninstall project hook
    # -> agent is now completely unguarded, so enrolled self-healing warning fires.
    hooks.uninstall_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="global")
    hooks.install_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="project", mode="observe")
    _run_uninstall(ws, agent="claude", scope="project")
    out_unguarded = capsys.readouterr().out
    assert "ensure_global_coverage" in out_unguarded
    assert "prismor logout" in out_unguarded


def test_find_claude_non_hook_prismor_entries(tmp_path):
    missing = tmp_path / "missing.json"
    assert hooks.find_claude_non_hook_prismor_entries(missing) == []

    broken = tmp_path / "broken.json"
    broken.write_text("{not valid json", encoding="utf-8")
    assert hooks.find_claude_non_hook_prismor_entries(broken) == []

    clean = tmp_path / "clean.json"
    clean.write_text(
        json.dumps({
            "permissions": {"allow": ["Read", "Bash(git status)"]},
            "enabledPlugins": {"other@vendor": True},
            "extraKnownMarketplaces": {"vendor-mods": {"source": "git"}},
        }),
        encoding="utf-8",
    )
    assert hooks.find_claude_non_hook_prismor_entries(clean) == []

    populated = tmp_path / "populated.json"
    populated.write_text(
        json.dumps({
            "permissions": {
                "allow": [
                    "Read",
                    "Bash(prismor status*)",
                    "Bash(prismor check*)",
                ]
            },
            "enabledPlugins": {
                "prismor@prismor-mods": True,
                "other@vendor": True,
            },
            "extraKnownMarketplaces": {
                "prismor-mods": {"source": {"source": "github", "repo": "PrismorSec/prismor-mods"}},
            },
        }),
        encoding="utf-8",
    )
    assert hooks.find_claude_non_hook_prismor_entries(populated) == [
        "permissions.allow (2 Prismor entries)",
        "enabledPlugins.prismor@prismor-mods",
        "extraKnownMarketplaces.prismor-mods",
    ]


def test_uninstall_hooks_notes_remaining_claude_non_hook_entries(env, monkeypatch, capsys):
    home, ws = env
    monkeypatch.setattr("prismor.runtime.enterprise.identity.is_enrolled", lambda: False)
    hooks.install_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="global", mode="observe")

    settings_path = home / ".claude" / "settings.json"
    cfg = json.loads(settings_path.read_text(encoding="utf-8"))
    cfg["permissions"] = {"allow": ["Bash(prismor status*)", "Read"]}
    cfg["enabledPlugins"] = {"prismor@prismor-mods": True}
    cfg["extraKnownMarketplaces"] = {"prismor-mods": {"source": "github"}}
    settings_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")

    _run_uninstall(ws, agent="claude", scope="user")
    out = capsys.readouterr().out

    assert "Removed claude hooks" in out
    assert "Non-hook Prismor entries still remain" in out
    assert "permissions.allow (1 Prismor entry)" in out
    assert "enabledPlugins.prismor@prismor-mods" in out
    assert "extraKnownMarketplaces.prismor-mods" in out

    # Non-hook entries remain untouched in settings.json while hooks are gone.
    after = json.loads(settings_path.read_text(encoding="utf-8"))
    assert "hook-dispatch" not in json.dumps(after)
    assert after["enabledPlugins"]["prismor@prismor-mods"] is True
    assert "prismor-mods" in after["extraKnownMarketplaces"]
    assert "Bash(prismor status*)" in after["permissions"]["allow"]


def test_uninstall_hooks_no_note_when_claude_settings_has_no_leftovers(env, monkeypatch, capsys):
    _home, ws = env
    monkeypatch.setattr("prismor.runtime.enterprise.identity.is_enrolled", lambda: False)
    hooks.install_hooks(repo_root=REPO_ROOT, workspace=ws, agent="claude", scope="global", mode="observe")

    _run_uninstall(ws, agent="claude", scope="user")
    out = capsys.readouterr().out

    assert "Removed claude hooks" in out
    assert "Non-hook Prismor entries" not in out
