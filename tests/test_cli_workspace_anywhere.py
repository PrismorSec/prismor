"""`--workspace X` works after any subcommand, as main() resolves it for all."""
import pytest

from prismor.runtime import cli


@pytest.mark.parametrize("tail", [["sandbox", "status"], ["attest", "coverage"], ["setup", "--non-interactive"],
                                  ["sandbox", "check"], ["rate", "status"]])
def test_workspace_after_subcommand_parses(tmp_path, tail):
    p = cli.build_parser()
    for form in (["--workspace", str(tmp_path)], [f"--workspace={tmp_path}"]):
        args = cli._parse_with_workspace_anywhere(p, tail + form)
        assert args.command == tail[0]


def test_other_unknown_flags_still_error(tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        cli._parse_with_workspace_anywhere(cli.build_parser(), ["sandbox", "status", "--bogus"])
    assert e.value.code == 2


def test_workspace_value_reaches_the_handler(tmp_path, monkeypatch):
    seen = {}
    monkeypatch.setitem(cli._COMMANDS, "sandbox", lambda **kw: seen.update(ws=kw["workspace"]))
    cli.main(["sandbox", "status", "--workspace", str(tmp_path)])
    assert seen["ws"] == tmp_path.resolve()
