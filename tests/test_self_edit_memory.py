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
])
def test_allowed(eng, command):
    assert not _blocked(eng, {"type": "shell", "command": command}), command
