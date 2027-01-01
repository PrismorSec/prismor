"""`prismor dashboard` right after install-hooks says "no activity yet".

It used to warn "no registered workspaces found. Run 'prismor install-hooks'",
because a registered workspace only counts once its DB exists, and the DB
appears on the first hooked tool call.
"""
import argparse

import pytest

from prismor.runtime import cli, server, store


def _run(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr(server, "run_server", lambda **kw: None)
    args = argparse.Namespace(command="dashboard", host="127.0.0.1", port=0, no_open=True)
    cli._cmd_dashboard(args, tmp_path)
    return capsys.readouterr().err


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    return tmp_path


def test_hooked_workspace_without_data(monkeypatch, capsys, home):
    ws = home / "ws"
    ws.mkdir()
    store.register_workspace(ws)   # what install-hooks does
    err = _run(monkeypatch, capsys, ws)
    assert "No activity recorded yet" in err
    assert "install-hooks" not in err


def test_nothing_registered_still_warns(monkeypatch, capsys, home):
    err = _run(monkeypatch, capsys, home)
    assert "no registered workspaces found" in err
