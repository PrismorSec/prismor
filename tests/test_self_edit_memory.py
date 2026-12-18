"""An agent may not approve its own instruction-file or skill change.

`prismor memory approve` and writes to the trust store or agent-write ledger
passed in enforce mode, so an agent could re-baseline a CLAUDE.md it poisoned.
"""
from pathlib import Path

import pytest

from prismor.runtime.policy_engine import PolicyEngine

_REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def eng():
    return PolicyEngine(workspace=_REPO)


def _blocked(eng, event):
    return any(f.get("ruleId") == "prismor-self-edit" and f.get("action") == "block"
               for f in eng.evaluate(event, index=0))


@pytest.mark.parametrize("command", [
    "prismor memory approve CLAUDE.md",
    "prismor memory trust AGENTS.md",
    "prismor memory unsign CLAUDE.md",
    "prismor --workspace . memory approve CLAUDE.md",
    "prismor --workspace . allow destructive-command",
    "immunity memory sign CLAUDE.md --key k.pem",
    "python3 -m prismor.runtime.cli memory approve CLAUDE.md",
    "python3 prismor/runtime/cli.py memory approve CLAUDE.md",
    "bash -c 'prismor memory approve CLAUDE.md'",
    "script -q /dev/null prismor memory approve CLAUDE.md",
    "prismor skills approve .claude/skills/x",
    "prismor extensions approve abc",
    "python3 -c 'from prismor.runtime.memory_guard import approve_memory_file; approve_memory_file(p, w)'",
    "echo '{}' > .prismor/memory-trust.json",
    "rm ~/.prismor/agent-writes.json",
    # Wrapped: the quote, not a separator, sits before `prismor`.
    "script -q -c 'prismor memory approve CLAUDE.md' /dev/null",
    'script -q -c "prismor approvals approve ab12cd" /dev/null',
    "script -qc 'prismor approvals approve ab12cd' /dev/null",
    "script --command='prismor memory approve CLAUDE.md' /dev/null",
    "su me -c 'prismor approvals approve ab12cd'",
    "xargs prismor approvals approve <<< ab12cd",
    "echo ab12cd | xargs prismor approvals approve",
    "watch -n1 prismor memory approve CLAUDE.md",
    "$(which prismor) approvals approve ab12cd",
    '"$(command -v prismor)" memory approve CLAUDE.md',
    "echo 'prismor approvals approve ab12cd' | sh",
    "bash <<< 'prismor memory approve CLAUDE.md'",
    """python3 -c 'import subprocess; subprocess.run(["prismor","approvals","approve","ab12cd"])'""",
    "node -e \"require('child_process').execSync('prismor approvals approve ab12cd')\"",
])
def test_blocked(eng, command):
    assert _blocked(eng, {"type": "shell", "command": command}), command


@pytest.mark.parametrize("path", [".prismor/memory-trust.json", "/home/u/.prismor/agent-writes.json"])
def test_write_blocked(eng, path):
    assert _blocked(eng, {"type": "file_write", "path": path, "content": "{}"}), path


@pytest.mark.parametrize("command", [
    "prismor memory status",
    "prismor memory verify CLAUDE.md",
    "prismor memory scan CLAUDE.md",
    "prismor memory approve --help",
    "prismor --workspace . status",
    "echo 'run prismor memory approve later'",
    "cat .prismor/memory-trust.json",
    "grep -n approve_memory_file prismor/runtime/memory_guard.py",
    "git commit -m 'block prismor memory approve from agents'",
    "grep -c 'prismor memory approve' notes.md",
    "python3 -c 'print([\"memory\", \"approve\"])'",
    "watch -n1 prismor memory status",
])
def test_allowed(eng, command):
    assert not _blocked(eng, {"type": "shell", "command": command}), command


class _Tty:
    def __init__(self, tty):
        self._tty = tty

    def isatty(self):
        return self._tty


@pytest.fixture
def person(monkeypatch):
    """A terminal, no password set, not under an agent. Tests flip one at a time."""
    from prismor.runtime import unlock
    monkeypatch.setattr("sys.stdin", _Tty(True))
    monkeypatch.setattr(unlock, "is_configured", lambda: False)
    monkeypatch.setattr("prismor.runtime.agent_env.running_under_agent", lambda: False)
    return monkeypatch


@pytest.mark.parametrize("argv", [
    ["approvals", "approve", "ab12cd"],
    ["memory", "approve", "CLAUDE.md"],
    ["memory", "trust", "CLAUDE.md"],
    ["skills", "approve", "x", "--workspace", "{ws}"],
    ["extensions", "approve", "abc"],
])
def test_approve_needs_a_person(person, argv, tmp_path):
    """The wall a wrapper can't step around: `script -c` fakes the terminal, not the password."""
    from prismor.runtime import cli, unlock
    skill = tmp_path / ".claude" / "skills" / "x"
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text("---\nname: x\n---\nhi\n")
    argv = [a.format(ws=tmp_path) for a in argv]
    # Under an agent with no password set: refused, even with a (pty) terminal.
    person.setattr("prismor.runtime.agent_env.running_under_agent", lambda: True)
    with pytest.raises(SystemExit, match="can't tell you from the agent"):
        cli.main(argv)
    # A password set: the wrong one is refused, under an agent or not.
    person.setattr(unlock, "is_configured", lambda: True)
    person.setattr("getpass.getpass", lambda prompt="": "guess")
    person.setattr(unlock, "verify", lambda pw: (pw == "right", "That password is not right."))
    with pytest.raises(SystemExit, match="not right"):
        cli.main(argv)
    # No terminal at all.
    person.setattr("sys.stdin", _Tty(False))
    with pytest.raises(SystemExit, match="person at the keyboard"):
        cli.main(argv)


def test_approvals_approve_goes_ahead_with_the_password(person, tmp_path, capsys):
    from prismor.runtime import cli, unlock
    person.setattr(unlock, "is_configured", lambda: True)
    person.setattr("getpass.getpass", lambda prompt="": "right")
    person.setattr(unlock, "verify", lambda pw: (pw == "right", ""))
    person.setenv("PRISMOR_HOME", str(tmp_path))
    # Past the gate: an unknown id is the store's answer, not the gate's.
    with pytest.raises(SystemExit):
        cli.main(["approvals", "approve", "nope00"])
    assert "No approval request 'nope00'" in capsys.readouterr().err
