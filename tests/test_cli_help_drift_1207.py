"""Every visible command sits in a help group; aliases stay hidden; pause --indefinite."""
import types

import pytest

from prismor.runtime import cli, immunity_cli


def test_no_command_falls_into_other():
    sections = dict((t, [n for n, *_ in items]) for t, items in immunity_cli._help_sections())
    assert sections.get("Other", []) == []


def test_aliases_are_hidden():
    names = {n for _, items in immunity_cli._help_sections() for n, *_ in items}
    assert not names & {"info", "serve", "inference-hook-server", "pause-hard"}


def test_pause_indefinite_parses_and_conflicts_with_for(monkeypatch):
    args = cli.build_parser().parse_args(["pause", "--indefinite"])
    assert args.indefinite and args.command == "pause"
    monkeypatch.setattr(cli, "_pause_refusal", lambda *a, **k: None)
    from prismor.runtime import pause as _pause
    monkeypatch.setattr(_pause, "needs_password", lambda: False)
    with pytest.raises(SystemExit) as e:
        cli._cmd_pause(args=types.SimpleNamespace(command="pause", indefinite=True, duration="5m", hard=False, reason=""),
                       workspace=None)
    assert e.value.code == 2
