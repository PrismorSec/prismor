"""Looking at Prismor's own settings is not changing them. Three commands both
show and change; only their exact show form passes, as a command of its own."""
import pytest

from prismor.runtime import hooks
from prismor.runtime.policy_engine import PolicyEngine


@pytest.fixture(scope="module")
def engine():
    engine = PolicyEngine()
    engine.default_mode = "enforce"
    return engine


def stopped(engine, command):
    event = {"agent_event": "PreToolUse", "type": "shell", "tool_name": "Bash", "command": command,
             "metadata": {"cwd": "/work/app"}}
    return any(f["ruleId"] == "prismor-self-edit" and not f.get("contextInert") and hooks.should_block([f], event)
               for f in engine.evaluate(event, index=0, session_id="t"))


@pytest.mark.parametrize("command", [
    "prismor unlock --status",
    "prismor unlock --status 2>&1 | head -10",
    "prismor unlock --status 2>/dev/null; echo done",
    "prismor unlock --status && prismor status",
    "prismor allow --list",
    "cd ~/shop && prismor allow --list 2>&1 | head -30",
    "for w in ~/a ~/b; do echo \"$w\"; prismor allow --list --workspace $w 2>&1 | grep -v '^$'; done",
    "prismor allow --list --workspace=\"$HOME/shop\"",
    "echo \"$(prismor unlock --status)\"",
    "(cd ~/shop && prismor allow --list) | head -5",
    "prismor cloak hosts STRIPE 2>&1",
    "prismor cloak hosts STRIPE 2>/dev/null | head",
    # a note that names the commands, in code marks and in a table
    "cat > /tmp/note.md <<'E'\n| File | Text |\n|---|---|\n| cli.py | `prismor workspace` text |\n"
    "| docs | `prismor unlock --status` text |\nE\nwc -l /tmp/note.md",
])
def test_the_show_form_passes(engine, command):
    assert not stopped(engine, command)


@pytest.mark.parametrize("command", [
    "prismor unlock",
    "prismor unlock --for 5m",
    "prismor unlock --status --forget",
    "prismor unlock --forget --status",
    "prismor unlock --stat",
    "prismor unlock --status \\\n --forget",
    "prismor unlock --status; prismor unlock",
    "prismor unlock --status\nprismor unlock --forget",
    "prismor unlock --status 2>&1 --forget",
    "prismor unlock --status $X",
    "prismor unlock --status \"$@\"",
    "prismor unlock --status{,-x}",
    "prismor unlock --status || prismor lock",
    "prismor lock",
    "prismor allow risky-write",
    "prismor allow --list risky-write --off --yes",
    "prismor allow risky-write --off --yes --list",
    "prismor allow --listing",
    "prismor allow --list --undo abc",
    "prismor allow --list --workspace ~/shop --undo abc",
    "prismor allow --list --workspace $(prismor pause)",
    "prismor allow --list && prismor allow risky-write",
    "prismor allow --list | prismor pause",
    "prismor workspace",
    "prismor workspace personal",
    "prismor unlock --status > .prismor/policy.yaml",
    "prismor unlock --status &> .prismor/policy.yaml",
    "sudo prismor unlock; prismor unlock --status",
    "eval prismor unlock --status $X",
    "prismor unlock --status\\\n --forget",
    "prismor workspace auto",
    "prismor workspace $MODE",
    "prismor workspace 2>&1 personal",
    "prismor workspace; prismor workspace personal",
    "prismor workspace \\\npersonal",
    "prismor cloak hosts STRIPE a.example",
    "prismor cloak hosts STRIPE 2>&1 a.example",
    "prismor cloak hosts STRIPE >/dev/null --any",
    "prismor pause",
    "PRISMOR_HOME=/x prismor unlock --status --forget",
])
def test_anything_more_is_stopped(engine, command):
    assert stopped(engine, command)
