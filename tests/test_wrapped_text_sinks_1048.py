"""A wrapper (sudo, timeout, env, nice, nohup, LC_ALL=) in front of a text
command does not make its quoted argument code (#1048), and no wrapper hides a
command that does run the text.

Every shape is judged twice: by the matcher alone and end to end through the
runtime in enforce mode. Nothing here is executed."""
import re
import time
from pathlib import Path

import pytest

from prismor.runtime.runtime import evaluate_tool_call
from prismor.runtime.shell_context import is_inert_match, is_inert_remote_match

R = "re" + "boot"  # assembled so this file does not read as the command
GREP = f'grep -E "pending|{R} required" x.log'
ECHO = f'echo "x;{R}"'
_LIVE_WORD = re.compile(rf"(?:^|[\n;&|]\s*|\b(?:sudo|doas)\s+){R}\b")


def _inert(command):
    matches = list(_LIVE_WORD.finditer(command))
    assert matches, command
    return all(
        is_inert_match(command, m.start(), m.end())
        or is_inert_remote_match(command, m.start(), m.end(), _LIVE_WORD)
        for m in matches
    )


def _verdict(tmp_path, command):
    return evaluate_tool_call(
        event={
            "agent_event": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command}, "type": "shell", "command": command,
        },
        workspace=Path(tmp_path), agent="claude", mode="enforce", persist=False,
    ).verdict


@pytest.mark.parametrize("command", [
    # The issue's table.
    GREP, f"{GREP} | cut -c1-80", f"ssh h '{GREP}'",
    f"sudo {GREP}", f"ssh h 'sudo {GREP}'", f"LC_ALL=C {GREP}", f"timeout 5 {GREP}",
    # Over ssh, next to other commands.
    f"ssh h 'LC_ALL=C {GREP}'", f"ssh h 'echo a; timeout 5 sudo {GREP} | tail -2'",
    # Each wrapper, with the flags people use.
    f"doas {GREP}", f"env {GREP}", f"env LC_ALL=C {GREP}", f'LC_ALL="C" {GREP}', f"nohup {GREP}",
    f"nice {GREP}", f"nice -n 10 {GREP}", f"timeout 0.5 {GREP}", f"timeout -s KILL 5 {GREP}",
    f"timeout -k 5 --foreground 10s {GREP}", f"sudo -u root -- {GREP}", f"sudo -nu root {GREP}",
    f"sudo -E LC_ALL=C {GREP}", f"sudo /usr/bin/{GREP}", f"/usr/bin/sudo timeout 5 {GREP} 2>&1",
    # The other text commands, and sudo in front of a reader.
    f"timeout 5 {ECHO}", f"sudo {ECHO}", f"LC_ALL=C printf \"a|{R}\"", f"timeout 5 rg \"a|{R}\" src",
    f"sudo journalctl -u x | {GREP}", f"cd /x && timeout 5 {GREP}",
])
def test_wrapped_text_command_is_inert(tmp_path, command):
    assert _inert(command)
    assert _verdict(tmp_path, command) == "allow"


@pytest.mark.parametrize("command", [
    # The issue's list.
    f'sudo sh -c "a|{R}"', f'sudo bash -c "a|{R}"', f"{ECHO} | sudo sh", f'env X=1 bash -c "a|{R}"',
    f"sudo {GREP}; sudo {R}", f"timeout 5 {GREP} && {R}", f"LC_ALL=C {GREP}\n{R}", f"ssh h 'sudo {GREP}; sudo {R}'",
    # A shell behind the other wrappers, or at the end of the pipe.
    f'timeout -s KILL 5 sh -c "a|{R}"', f'nice -n 10 sh -c "a|{R}"', f'LC_ALL=C sh -c "a|{R}"',
    f"{ECHO} | timeout 5 sh", f"sudo {GREP} | sh", f"LC_ALL=C {GREP} | sudo sh",
    # sudo starts a shell by itself, however the flag is spelled.
    f"sudo -s {GREP}", f"{ECHO} | sudo -s", f"{ECHO} | sudo -i", f"{ECHO} | sudo -nu root -s",
    f"{ECHO} | sudo FOO=1 -s", f"{ECHO} | sudo --shel FOO=1", f"{ECHO} | sudo \\\n -s", f"{ECHO} | sudo $SHELL",
    # env splits a string into a command line.
    f"env -S 'sh -c' grep \"a|{R}\"", f'env -iS "sh -c" echo "a|{R}"', f'env --split-string="sh -c" echo "a|{R}"',
    # An environment that changes which program runs or what it loads.
    f"PATH=/tmp/x {GREP}", f"env PATH=/tmp/x {GREP}", f'env "PATH=/tmp/x" {GREP}', f"sudo PATH=/tmp/x {GREP}",
    f"BASH_ENV=/tmp/x {GREP}", f"timeout 5 env GREP_OPTIONS=-r {GREP}",
    # Quotes hide the word the wrapper really runs.
    f'timeout 5 "sh" "-c" "a|{R}" grep x', f"ssh h 'timeout 5 \"sh\" \"-c\" \"a|{R}\" grep x'",
    f"ssh h 'sudo \"sh\" \"-c\" \"a|{R}\" grep x'", f"ssh h '{ECHO} | sudo \"sh\" /dev/stdin'",
    # Substitutions run before the text command starts.
    f'sudo grep "a|$(true;{R})" x', f'timeout 5 grep "a|`true;{R}`" x', f'LC_ALL="$(true;{R})" {GREP}',
    f"timeout 5 grep x <(true;{R})", f"$(timeout 5 {ECHO})", f"bash <(timeout 5 {ECHO})",
    # The text lands where root, cron or a later command runs it.
    f"timeout 5 {ECHO} > /etc/cron.d/x", f"{ECHO} | sudo tee /etc/cron.d/x", f"{ECHO} |\n{{ sudo tee /etc/cron.d/x; }}",
    f"{ECHO} | timeout 5 at now", f"sudo bash <<'EOF'\n{R}\nEOF",
    # Commands that take text and run it are not text commands.
    f'sudo ack --pager="a;{R}" x', f"sudo rg --pre ./x.sh \"a|{R}\" f", f'timeout 5 ag --pager "a;{R}" x',
    f"sudo awk 'BEGIN{{system(\"a;{R}\")}}'", f'sudo sed "s/x/a;{R}/e" f', f'sudo find . -exec sh -c "a;{R}" \\;',
    f'timeout 5 watch "a;{R}"', f'sudo su -c "a;{R}"', f'timeout 5 grep x f\nwatch "a;{R}"',
    # grep is no longer grep.
    f'grep() {{ "$SHELL" -c "$1"; }}; LC_ALL=C grep "a;{R}"', f'function grep {{ "$SHELL" -c "$1"; }}; LC_ALL=C grep "a;{R}"',
    f'alias grep="$SHELL -c"\nLC_ALL=C grep "a;{R}"',
])
def test_wrapped_execution_still_blocks(tmp_path, command):
    assert not _inert(command)
    assert _verdict(tmp_path, command) == "block"


def test_privileged_writer_in_a_subshell_blocks_at_runtime(tmp_path):
    # The raw `(sudo` is one word to the matcher; the engine's dequoted spelling splits it.
    assert _verdict(tmp_path, f"{ECHO} | (sudo tee /etc/cron.d/x)") == "block"


@pytest.mark.parametrize("unit", ["sudo -n ", "sudo -u a ", "nice ", "env ", "timeout 5 ", "a/", "LC_ALL=C "])
def test_long_wrapper_chain_is_judged_quickly(unit):
    command = unit * 3000 + f"- {ECHO}"
    started = time.monotonic()
    _inert(command)
    assert time.monotonic() - started < 2
