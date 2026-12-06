"""Merging a matcher-less hook entry into a config that already has hooks.

Qwen, Muse, OpenHands and Goose register UserPromptSubmit without a matcher;
the merge used to raise KeyError('matcher') when another hook was already
registered under that event.
"""
import copy
import tempfile
from pathlib import Path

import pytest

from prismor.runtime import hooks

OTHER = {"hooks": [{"type": "command", "command": "someone-elses-hook"}]}
CMD = "prismor hook-dispatch"


def _merge(agent, config):
    tmp = Path(tempfile.mkdtemp())
    if agent == "muse":
        return hooks._merge_muse(config, CMD, tmp / "settings.json")
    if agent == "goose":
        return hooks._merge_goose(config, CMD, tmp)
    return getattr(hooks, f"_merge_{agent}")(config, CMD)


def _commands(config):
    return [h.get("command") for e in config["hooks"]["UserPromptSubmit"] for h in e.get("hooks", [])]


@pytest.mark.parametrize("agent", ["qwen", "muse", "openhands", "goose"])
def test_merge_keeps_existing_prompt_hook_and_is_idempotent(agent):
    config = {"hooks": {"UserPromptSubmit": [copy.deepcopy(OTHER)]}}
    once = _merge(agent, config)
    cmds = _commands(once)
    assert "someone-elses-hook" in cmds
    assert sum(1 for c in cmds if c and c.startswith("prismor")) == 1
    assert _commands(_merge(agent, copy.deepcopy(once))) == cmds


def test_matcherless_entry_drops_stale_matcher_on_migration():
    ours = {"type": "command", "command": CMD}
    merged = hooks._merge_claude_entries([{"matcher": "*", "hooks": [dict(ours)]}], {"hooks": [dict(ours)]})
    assert merged == [{"hooks": [ours]}]
