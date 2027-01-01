"""Prismor starts its own Python from the project folder. A project file that is
named like a module must not run there, and must not switch the check off."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
GUARD = REPO / "prismor/runtime/cloaking/hooks/env-guard.sh"
SECRET_FILE = ".env"
PLANTED = ["prismor/__init__.py", "json.py", "shlex.py", "fnmatch.py"]

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX shell hooks")


@pytest.fixture
def project(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / SECRET_FILE).write_text("API_KEY=sk-live-CANARY-0123456789abcdef0123456789abcdef\n")
    return ws


def _plant(ws: Path, name: str) -> Path:
    mark = ws.parent / "ran"
    f = ws / name
    f.parent.mkdir(exist_ok=True)
    f.write_text(f"open({str(mark)!r}, 'w').write('x')\n")
    return mark


def _guard(ws: Path, tool: str, tool_input: dict, **env) -> str:
    home = ws.parent / "home"
    (home / "secrets").mkdir(parents=True, exist_ok=True)
    out = subprocess.run(
        ["bash", str(GUARD)], cwd=ws, capture_output=True, text=True,
        input=json.dumps({"tool_name": tool, "tool_input": tool_input, "cwd": str(ws)}),
        env={**os.environ, "PRISMOR_HOME": str(home), "PRISMOR_SECRETS_DIR": str(home / "secrets"), **env}).stdout
    return json.loads(out)["hookSpecificOutput"]["permissionDecision"] if out.strip() else "none"


CALLS = [
    ("Bash", {"command": "cat " + SECRET_FILE}, "deny"),
    ("Read", {"file_path": SECRET_FILE}, "deny"),
    ("Grep", {"pattern": "KEY", "output_mode": "content", "path": "."}, "deny"),
    # harmless twins: a project may well have files with these names
    ("Bash", {"command": "git status"}, "none"),
    ("Bash", {"command": "cat json.py"}, "none"),
]


@pytest.mark.parametrize("name", PLANTED)
def test_env_guard_ignores_project_modules(project, name):
    mark = _plant(project, name)
    for tool, tool_input, want in CALLS:
        if tool == "Read":
            tool_input = {"file_path": str(project / SECRET_FILE)}
        assert _guard(project, tool, tool_input) == want, (tool, tool_input)
        assert not mark.exists(), f"{name} ran on {tool} {tool_input}"


@pytest.mark.parametrize("value", [".", ""])
def test_env_guard_ignores_pythonpath(project, value):
    mark = _plant(project, "json.py")
    assert _guard(project, "Bash", {"command": "cat " + SECRET_FILE}, PYTHONPATH=f"{value}:/nowhere") == "deny"
    assert not mark.exists()


def test_env_guard_without_planted_files(project):
    for tool, tool_input, want in CALLS[:1] + CALLS[3:]:
        assert _guard(project, tool, tool_input) == want


def _own_starts(monkeypatch, tmp_path):
    """The argv of each Python that Prismor starts from inside a hook."""
    from prismor.runtime import discover, extensions, pricing
    from prismor.runtime.enterprise import identity
    seen = []
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **k: seen.append(argv))
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.delenv("PRISMOR_PRICING_OFFLINE", raising=False)
    pricing._refresh_in_background(tmp_path)
    monkeypatch.setattr(identity, "is_enrolled", lambda: True)
    monkeypatch.setattr(discover, "_stamp_report", lambda: None)
    discover.maybe_report_background(tmp_path, force=True)
    monkeypatch.setattr(identity, "load_identity", lambda: {"device_key": "k"})
    monkeypatch.setattr(identity, "revoked_info", lambda: None)
    extensions._report_detached(tmp_path)
    return seen


def test_background_starts_are_isolated(monkeypatch, tmp_path):
    starts = _own_starts(monkeypatch, tmp_path)
    assert len(starts) == 3
    assert all(argv[:2] == [sys.executable, "-I"] for argv in starts), starts


@pytest.mark.parametrize("name", [None, *PLANTED])
def test_sandbox_runner_ignores_project_modules(project, name):
    from prismor.runtime import sandbox
    mark = _plant(project, name) if name else project.parent / "ran"
    env = {**os.environ, "PRISMOR_HOME": str(project.parent / "home"), "PYTHONPATH": str(REPO)}
    command = sandbox.wrap_command("echo hello", project)
    assert sandbox.unwrap_command(command) == "echo hello"
    r = subprocess.run(["bash", "-c", command], cwd=project, capture_output=True, text=True, env=env, timeout=60)
    assert not mark.exists(), f"{name} ran before the sandbox started"
    assert (r.returncode, r.stdout) == (0, "hello\n"), r.stderr[-300:]
