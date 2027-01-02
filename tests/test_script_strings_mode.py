"""A mode's command list and the strings of a Python script file.

The script scan reads each line as shell, so a word list, a regex or a table
naming `sudo` stopped `python3 check.py` under dev-safe. The same script given
inline was already read as text.
"""
from __future__ import annotations

import pytest

from prismor.runtime import hooks, modes
from prismor.runtime.policy_engine import PolicyEngine

TABLE = 'RISKY = ("curl", "x|sudo y")\nHELP = """\nsudo reboot\n"""\nprint(len(RISKY), HELP)\n'


@pytest.fixture()
def stops(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    ws = tmp_path / "ws"
    (ws / ".prismor").mkdir(parents=True)
    (ws / ".prismor/policy.yaml").write_text(modes.compile_mode(modes.get_mode("dev-safe")))

    def ask(command: str, **files: str) -> bool:
        for name, body in files.items():
            (ws / f"{name}.py").write_text(body)
        event = {"agent_event": "PreToolUse", "type": "shell", "tool_name": "Bash",
                 "command": command, "metadata": {"cwd": str(ws)}}
        return any(f["ruleId"] == "mode-dev-safe-deny-commands" and not f.get("contextInert")
                   and hooks.should_block([f], event) for f in PolicyEngine(ws).evaluate(event, 0, "s"))
    return ask


@pytest.mark.parametrize("command", [
    "python3 x.py", "python3 -I x.py 2>&1 | tail -3", "python3 x.py > out.txt; wc -l out.txt",
])
def test_words_in_strings_are_text(stops, command):
    assert not stops(command, x=TABLE)


@pytest.mark.parametrize("body", [
    'import os\nos.system("sudo reboot")\n',
    'import subprocess\nsubprocess.run("sudo reboot", shell=True)\n',
    'from os import system as s\ns("sudo reboot")\n',
    'eval("sudo reboot")\n',
    'print(f"{__import__(\'os\').system(\'sudo reboot\')}")\n',
    'x = "sudo reboot\n',  # does not parse
])
def test_script_that_can_run_a_string_still_stops(stops, body):
    assert stops("python3 x.py", x=body)


@pytest.mark.parametrize("command", [
    "python3 x.py | sh", "python3 x.py > y.sh; bash y.sh", "$(python3 x.py)",
    "python3 x.py > y.sh; . y.sh", "python3 x.py > y.sh; ./y.sh", "sh x.py", "python3 x.py; sh x.py",
    "sudo python3 x.py",
])
def test_output_that_reaches_a_shell_still_stops(stops, command):
    assert stops(command, x=TABLE)


def test_script_that_writes_the_next_one_still_stops(stops):
    body = 'open("y.py", "w").write("import os; os.system(\'x|sudo y\')")\n'
    assert stops("python3 x.py && python3 y.py", x=body)
