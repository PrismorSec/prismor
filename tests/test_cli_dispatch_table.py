"""cli.main() dispatches through cli._COMMANDS: every command needs a handler it can call."""
import argparse
import inspect

from prismor.runtime import cli

# What main() passes to a handler.
CONTEXT = {"args", "parser", "workspace", "repo_root", "ws_value"}


def test_every_parser_command_has_a_handler():
    parser = cli.build_parser()
    subparsers = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))
    assert set(subparsers.choices) == set(cli._COMMANDS)


def test_handlers_take_only_what_main_passes():
    for name, handler in cli._COMMANDS.items():
        params = inspect.signature(handler).parameters.values()
        named = {p.name for p in params if p.kind is not p.VAR_KEYWORD}
        assert named <= CONTEXT, f"{name}: {sorted(named - CONTEXT)}"
        assert any(p.kind is p.VAR_KEYWORD for p in params), f"{name}: needs **_ for the values it does not read"
