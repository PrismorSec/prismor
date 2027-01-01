"""CLI paths that crashed or acted on --help (st3ve CLI run, 2026-12-07)."""
import os
import subprocess
import sys

import pytest
from pathlib import Path

from prismor.runtime import cli


def test_bare_inference_hook_prints_help(capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["inference-hook"])
    assert e.value.code == 0
    assert "serve" in capsys.readouterr().out


def test_policy_edit_without_a_terminal_refuses(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    with pytest.raises(SystemExit) as e:
        cli.main(["--workspace", str(tmp_path), "policy", "edit"])
    assert e.value.code == 2
    assert "needs a terminal" in capsys.readouterr().err


def test_supplychain_harden_help_changes_nothing(tmp_path):
    (tmp_path / "package.json").write_text('{"name":"x"}\n')
    before = sorted(p.name for p in tmp_path.iterdir())
    out = subprocess.run([sys.executable, "-c", "from supplychain.cli import run_supply; run_supply(['harden', '--help', '.'])"],
                         cwd=tmp_path, env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1])}, capture_output=True, text=True, check=True).stdout
    assert "Usage: prismor supplychain harden" in out
    assert sorted(p.name for p in tmp_path.iterdir()) == before


def test_supply_help_lists_every_manager():
    from prismor.runtime.immunity_cli import _SUPPLY_ACTIONS
    from supplychain.ecosystems.detector import is_known_manager
    for m in ("bun", "poetry", "bundle", "mvn"):
        assert m in _SUPPLY_ACTIONS and is_known_manager([m, "install", "x"])
