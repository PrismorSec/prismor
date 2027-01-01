"""With no Prismor password set, the installer and `prismor status` say so."""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from prismor.runtime import cli, system_install, unlock

_REPO = Path(__file__).resolve().parents[1]
_SET = "prismor unlock --set-password"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    for name, value in (("PRISMOR_HOME", "home"), ("HOME", "user"), ("USERPROFILE", "user")):
        monkeypatch.setenv(name, str(tmp_path / value))
    (tmp_path / "user").mkdir()
    w = tmp_path / "ws"
    w.mkdir()
    return w


def _run(ws, *args):
    r = subprocess.run([sys.executable, "-m", "prismor.runtime.cli", *args], capture_output=True, text=True,
                       cwd=ws, stdin=subprocess.DEVNULL, timeout=120,
                       env={**os.environ, "PYTHONPATH": str(_REPO), "PRISMOR_NO_UPDATE_CHECK": "1"})
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


@pytest.mark.parametrize("args", [
    ("install-hooks", "--agent", "claude", "--workspace", "{ws}"),
    ("setup", "{ws}", "--non-interactive", "--agents", "claude", "--no-backfill"),
    ("status", "--workspace", "{ws}"),
])
def test_shown_only_while_no_password_is_set(ws, args):
    args = [a.format(ws=ws) for a in args]
    out = _run(ws, *args)
    assert out.count("Password:") == 1 and _SET in out
    unlock.set_password("a-test-only-passphrase")
    assert "Password:" not in _run(ws, *args)


def test_a_system_install_has_no_password_to_set(ws, monkeypatch, capsys):
    monkeypatch.setattr(system_install, "is_system_managed", lambda: True)
    assert unlock.no_password_notice() is None
    cli._print_no_password_notice()
    assert capsys.readouterr().out == ""
