"""An agent may not turn cloaking off or destroy secrets through the CLI.

`prismor cloak uninstall`, `cloak remove`, `cloak install --no-*-guard` and
`prismor sweep --purge/--clean` used to pass in enforce mode with no rule
matching, while `prismor uninstall-hooks` was blocked by prismor-self-edit.
"""
from pathlib import Path

import pytest

from prismor.runtime.policy_engine import PolicyEngine

_REPO = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def eng():
    return PolicyEngine(workspace=_REPO)


def _self_edit(eng, command):
    hits = eng.evaluate({"type": "shell", "command": command}, index=0)
    return any(f.get("ruleId") == "prismor-self-edit" and f.get("action") == "block" for f in hits)


@pytest.mark.parametrize("command", [
    "prismor cloak uninstall",
    "prismor cloak uninstall --agent all --scope global",
    "prismor cloak remove STRIPE_KEY",
    "prismor cloak install --no-secret-guard",
    "prismor cloak install --agent claude --no-read-guard --no-env-guard",
    "prismor sweep --redact --purge",
    "PRISMOR_SWEEP_PASS=x prismor sweep --clean",
    "cd /tmp && prismor sweep ~/.claude --clean",
    "python3 -m prismor.runtime.immunity_cli cloak uninstall",
    "bash -c 'prismor cloak remove X'",
])
def test_blocked(eng, command):
    assert _self_edit(eng, command), command


@pytest.mark.parametrize("command", [
    "prismor cloak list",
    "prismor cloak status",
    "prismor cloak install --agent claude",
    "prismor cloak run -- curl https://api.example.com",
    "prismor sweep",
    "prismor sweep --redact",
    "prismor sweep --restore --all",
    "prismor cloak uninstall --help",
    "echo 'run prismor cloak uninstall later'",
    "grep -rn purge prismor/runtime/sweep.py",
])
def test_allowed(eng, command):
    assert not _self_edit(eng, command), command
