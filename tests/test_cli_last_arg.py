"""`--last N` takes 1 or more: 0 and negatives used to pick the wrong rows."""
import pytest

from prismor.runtime.cli import main

COMMANDS = [["egress", "report"], ["tags", "list"], ["tags", "coverage"],
            ["tags", "test"], ["trail", "show"]]


@pytest.mark.parametrize("command", COMMANDS)
@pytest.mark.parametrize("value", ["0", "-1"])
def test_last_must_be_positive(command, value, capsys):
    with pytest.raises(SystemExit) as exc:
        main([*command, "--last", value])
    assert exc.value.code == 2
    assert "must be 1 or greater" in capsys.readouterr().err