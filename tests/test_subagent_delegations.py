"""Delegation records: launch caps (subagent.number), expiry (subagent.age),
and data-boundary screening of what an agent hands a subagent."""
from __future__ import annotations

import pytest
import yaml

from prismor.runtime import agents, delegations, runtime


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    agents._CONFIG_CACHE.clear()
    yield


def _policy(tmp_path, *rules, settings=None):
    home = tmp_path / ".prismor"
    home.mkdir(exist_ok=True)
    (home / "policy.yaml").write_text(yaml.safe_dump(
        {"version": "1.0", "rules": list(rules), **({"settings": settings} if settings else {})}))


def _rule(when, rid="cap"):
    return {"id": rid, "severity": "HIGH", "category": "custom-authz", "title": rid,
            "event_types": ["shell", "subagent_spawn"], "when": when, "action": "block", "mode": "enforce"}


def _sub_call(ws, sub_id, *, sid="s1", parent="support-bot", mode="enforce", record=True):
    return runtime.evaluate_tool_call(
        event={"type": "shell", "agent_event": "PreToolUse", "command": "q",
               "metadata": {"tool_name": "lookup", "subagent_id": sub_id, "subagent_type": "researcher",
                            "parent_agent_name": parent}},
        workspace=ws, agent="openai-agents", agent_name="researcher", mode=mode,
        session_id=sid, persist=False, record=record)


def _spawn(ws, prompt="look around", *, sid="cc1", sub_type="Explore", mode="enforce"):
    return runtime.evaluate_tool_call(
        event={"type": "subagent_spawn", "agent_event": "PreToolUse", "subagent_type": sub_type,
               "description": "d", "prompt": prompt, "metadata": {"tool_name": "Agent"}},
        workspace=ws, agent="claude", mode=mode, session_id=sid, persist=False)


def test_launch_cap_blocks_later_subagents_not_earlier_ones(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 2"))
    assert _sub_call(tmp_path, "a").allow and _sub_call(tmp_path, "b").allow
    assert not _sub_call(tmp_path, "c").allow           # the third subagent
    assert _sub_call(tmp_path, "a").allow                # the first keeps working
    assert not _sub_call(tmp_path, "d").allow            # a refused one used no number
    assert [r["number"] for r in delegations.records("s1")] == [1, 2]


def test_cap_counts_per_parent_and_session(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 1"))
    assert _sub_call(tmp_path, "a").allow
    assert _sub_call(tmp_path, "b", parent="other-bot").allow
    assert _sub_call(tmp_path, "c", sid="s2").allow


def test_claude_code_spawn_cap(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 2"))
    assert _spawn(tmp_path).allow and _spawn(tmp_path).allow
    third = _spawn(tmp_path)
    assert not third.allow and third.blocking["ruleId"] == "cap"
    assert [r["kind"] for r in delegations.records("cc1")] == ["spawn", "spawn"]


def test_dry_runs_record_nothing(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 1"))
    assert _sub_call(tmp_path, "a", record=False).allow
    assert delegations.records("s1") == []


def test_expiry_by_age(tmp_path, monkeypatch):
    _policy(tmp_path, _rule("subagent.age > 60"))
    clock = [1000.0]
    monkeypatch.setattr(delegations.time, "time", lambda: clock[0])
    assert _sub_call(tmp_path, "a").allow
    clock[0] += 30
    assert _sub_call(tmp_path, "a").allow
    clock[0] += 60
    assert not _sub_call(tmp_path, "a").allow           # 90s after it started
    assert _sub_call(tmp_path, "b").allow                # a new subagent starts fresh


def test_post_tool_use_does_not_count(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 1"))
    runtime.evaluate_tool_call(
        event={"type": "subagent_spawn", "agent_event": "PostToolUse", "subagent_type": "Explore",
               "prompt": "x", "metadata": {"tool_name": "Agent"}},
        workspace=tmp_path, agent="claude", mode="enforce", session_id="cc1", persist=False)
    assert _spawn(tmp_path).allow


# ── data boundary on handoffs ───────────────────────────────────────────────

_HANDOFFS = {"data_boundary": {"enabled": True, "mode": "enforce", "handoffs": {
    "secret": "block", "email": "warn", "per_subagent": {"billing": {"email": "allow", "card": "allow"}},
    "card": "block"}}}
_KEY = "sk-proj-" + "Ab3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6kM9nP2rS5uV8"


def test_spawn_prompt_with_a_secret_is_blocked(tmp_path):
    _policy(tmp_path, settings=_HANDOFFS)
    d = _spawn(tmp_path, f"use the key {_KEY} to call the API")
    assert not d.allow and d.blocking["ruleId"] == "secret-to-subagent"
    assert _spawn(tmp_path, "summarise the README").allow


def test_handoff_classes_follow_per_subagent_overrides(tmp_path):
    _policy(tmp_path, settings=_HANDOFFS)
    mail = "Email the receipt to dana.whitfield@northwind-trading.co"
    warn = _spawn(tmp_path, mail, sub_type="researcher")
    assert warn.allow and any(f["ruleId"] == "pii-to-subagent" for f in warn.findings)
    allowed = _spawn(tmp_path, mail, sub_type="billing")
    assert allowed.allow and not any(f["ruleId"] == "pii-to-subagent" for f in allowed.findings)
    card = "charge 4539 1488 0343 6467"
    assert not _spawn(tmp_path, card, sub_type="researcher").allow
    assert _spawn(tmp_path, card, sub_type="billing").allow


def test_adapter_marked_handoff_is_screened(tmp_path):
    _policy(tmp_path, settings=_HANDOFFS)
    d = runtime.evaluate_tool_call(
        event={"type": "shell", "agent_event": "PreToolUse", "command": f"token {_KEY}",
               "metadata": {"tool_name": "ask_researcher", "handoff_to": "researcher",
                            "kwargs": {"input": f"token {_KEY}"}}},
        workspace=tmp_path, agent="openai-agents", agent_name="support-bot", mode="enforce",
        session_id="h1", persist=False)
    assert not d.allow
    assert any(f["ruleId"] == "secret-to-subagent" for f in d.findings)


def test_handoffs_inert_unless_configured(tmp_path):
    _policy(tmp_path, settings={"data_boundary": {"enabled": True, "mode": "enforce"}})
    d = _spawn(tmp_path, "Email dana.whitfield@northwind-trading.co")
    assert not any(f["ruleId"].endswith("-to-subagent") for f in d.findings)


def test_a_secret_handoff_is_blocked_by_default(tmp_path):
    _policy(tmp_path, settings={"data_boundary": {"enabled": True, "mode": "enforce"}})
    assert _spawn(tmp_path, f"use the key {_KEY}").blocking["ruleId"] == "secret-to-subagent"
    _policy(tmp_path, settings={"data_boundary": {"enabled": True, "mode": "enforce", "handoffs": {"email": "warn"}}})
    assert not _spawn(tmp_path, f"use the key {_KEY}").allow
    _policy(tmp_path, settings={"data_boundary": {"enabled": True, "mode": "enforce", "handoffs": {"secret": "allow"}}})
    assert _spawn(tmp_path, f"use the key {_KEY}").allow


def test_an_a2a_message_is_left_to_the_proxys_mask(tmp_path):
    """The proxy masks a key on its way to another agent (docs/llm-proxy.md), so the default must not refuse it."""
    _policy(tmp_path, settings={"data_boundary": {"enabled": True, "mode": "enforce"}})
    d = runtime.evaluate_tool_call(
        event={"type": "prompt", "agent_event": "PreA2AMessage", "prompt": f"use {_KEY}",
               "metadata": {"tool_name": "llm_request", "provider": "a2a", "handoff_to": "planner"}},
        workspace=tmp_path, agent="proxy", mode="enforce", session_id="a2a", persist=False)
    assert not any(f["ruleId"] == "secret-to-subagent" for f in d.findings)


def test_handoff_block_explains_the_handoff_setting(tmp_path):
    from prismor.runtime.unblock import data_boundary_steps
    steps = "\n".join(data_boundary_steps({"handoffTo": "researcher", "dataClasses": ["email"]}, tmp_path))
    assert "handoffs.per_subagent" in steps and '"researcher": {email: allow}' in steps
    assert "per_domain" not in steps


def test_parallel_launches_each_reserve_their_own_number(tmp_path):
    """Claude Code starts several subagents at once: each hook must see the
    others' reservations, or a cap of one lets them all through."""
    from concurrent.futures import ThreadPoolExecutor
    _policy(tmp_path, _rule("subagent.number > 1"))

    def launch(i):
        return runtime.evaluate_tool_call(
            event={"type": "subagent_spawn", "agent_event": "PreToolUse", "subagent_type": "Explore",
                   "prompt": "x", "metadata": {"tool_name": "Agent", "raw": {"tool_use_id": f"tu-{i}"}}},
            workspace=tmp_path, agent="claude", mode="enforce", session_id="par", persist=False).allow
    with ThreadPoolExecutor(max_workers=4) as pool:
        allowed = list(pool.map(launch, range(4)))
    assert allowed.count(True) == 1
    assert [r["number"] for r in delegations.records("par")] == [1]   # the refused three were released


def test_second_install_of_one_agent_reads_the_same_number(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 1"))
    ev = lambda: {"type": "subagent_spawn", "agent_event": "PreToolUse", "subagent_type": "Explore",
                  "prompt": "x", "metadata": {"tool_name": "Agent", "raw": {"tool_use_id": "tu-1"}}}
    first = runtime.evaluate_tool_call(event=ev(), workspace=tmp_path, agent="claude", mode="enforce",
                                       session_id="dup", persist=False)
    second = runtime.evaluate_tool_call(event=ev(), workspace=tmp_path, agent="claude", mode="enforce",
                                        session_id="dup", persist=False, record=False)
    assert first.allow and second.allow


# ── Antigravity /swarm: workers launched by `swarm add`, briefed on a board ──

def _agy(ws, tool, args, sid="sw1"):
    from prismor.runtime.hooks import _normalize_antigravity
    ev = _normalize_antigravity({"toolCall": {"name": tool, "args": args}, "workspacePaths": [str(ws)]}, sid, ws)
    return runtime.evaluate_tool_call(event=ev, workspace=ws, agent="antigravity", mode="enforce",
                                      session_id=sid, persist=False)


def test_swarm_add_counts_every_worker_it_launches(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 3"))
    assert _agy(tmp_path, "swarm", {"action": "add", "name": "parser", "brief": "own src/parser.rs"}).allow
    assert _agy(tmp_path, "swarm", {"action": "add", "name": "pair", "n": 2, "brief": "x"}).allow  # workers 2-3
    assert not _agy(tmp_path, "swarm", {"action": "add", "name": "pool", "n": 50, "brief": "crawl"}).allow
    assert _agy(tmp_path, "swarm", {"action": "status"}).allow
    assert [r["number"] for r in delegations.records("sw1")] == [1, 3]


def test_swarm_brief_and_board_posts_are_screened_handoffs(tmp_path):
    _policy(tmp_path, settings=_HANDOFFS)
    d = _agy(tmp_path, "swarm", {"action": "add", "name": "pusher", "brief": f"push with {_KEY}"})
    assert not d.allow and d.blocking["ruleId"] == "secret-to-subagent"
    d = _agy(tmp_path, "post_message", {"text": f"@pusher the key is {_KEY}"})
    assert not d.allow and d.blocking["ruleId"] == "secret-to-subagent"
    assert _agy(tmp_path, "post_message", {"text": "@parser the API is in src/api.rs:40"}).allow


_COORD = "0f65ded8-0000-4000-8000-000000000001"
_WRITER = "8fdbd946-0000-4000-8000-000000000002"
_READER = "b7ec941c-0000-4000-8000-000000000003"
_STRAY = "a5378754-0000-4000-8000-000000000004"


def _swarm_brain(tmp_path):
    """agy's on-disk layout for a coordinator with two workers (1.5.26), plus a
    conversation that got a message from the coordinator but is no member."""
    import json
    brain = tmp_path / "brain"
    swarm = brain / _COORD / ".system_generated" / "swarm"
    swarm.mkdir(parents=True)
    swarm.joinpath("members.json").write_text(json.dumps({"members": {
        "coordinator": {"conversation_id": _COORD, "role": "coordinator"},
        "writer": {"conversation_id": _WRITER, "role": "worker"},
        "reader": {"conversation_id": _READER, "role": "worker"}}}))
    for conv in (_WRITER, _READER, _STRAY):
        msgs = brain / conv / ".system_generated" / "messages"
        msgs.mkdir(parents=True)
        msgs.joinpath("read.json").write_text("{}")
        msgs.joinpath("m1.json").write_text(json.dumps({
            "recipient": conv, "sender": "system", "content": "[swarm] new board message #3",
            "sourceMetadata": {"conversationId": _COORD, "rootConversationId": _COORD}}))
    return brain


def _worker_call(brain, conv, ws, command="ls"):
    from prismor.runtime.hooks import _normalize_antigravity
    payload = {"toolCall": {"name": "run_command", "args": {"CommandLine": command}}, "conversationId": conv,
               "artifactDirectoryPath": str(brain / conv), "workspacePaths": [str(ws)]}
    ev = _normalize_antigravity(payload, conv, ws)
    return payload, ev, runtime.evaluate_tool_call(event=ev, workspace=ws, agent="antigravity", mode="enforce",
                                                   session_id=conv, persist=False)


def test_swarm_worker_is_a_subagent_of_its_coordinator(tmp_path):
    from prismor.runtime.hook_trace import parent_session
    brain = _swarm_brain(tmp_path)
    _policy(tmp_path, _rule("subagent.type == 'reader'"))
    payload, ev, d = _worker_call(brain, _WRITER, tmp_path)
    assert d.allow and ev["metadata"]["subagent_type"] == "writer"
    assert parent_session("antigravity", payload) == _COORD
    assert not _worker_call(brain, _READER, tmp_path)[2].allow       # a rule on the worker's name
    payload, ev, d = _worker_call(brain, _STRAY, tmp_path)            # not in members.json
    assert d.allow and "subagent_id" not in ev["metadata"] and parent_session("antigravity", payload) is None
    coordinator = {"conversationId": _COORD, "artifactDirectoryPath": str(brain / _COORD)}
    assert parent_session("antigravity", coordinator) is None
    # numbered in the coordinator's delegations; the blocked reader took no number
    assert [(r["kind"], r["id"], r["number"]) for r in delegations.records(_COORD)] == [("start", _WRITER, 1)]


def test_a_subagent_cannot_launch_past_the_cap(tmp_path):
    _policy(tmp_path, _rule("subagent.number > 2"))
    assert _spawn(tmp_path).allow and _spawn(tmp_path).allow
    nested = runtime.evaluate_tool_call(
        event={"type": "subagent_spawn", "agent_event": "PreToolUse", "subagent_type": "Explore",
               "description": "d", "prompt": "p",
               "metadata": {"tool_name": "Agent", "subagent_id": "child-1", "subagent_type": "Explore"}},
        workspace=tmp_path, agent="claude", mode="enforce", session_id="cc1", persist=False)
    assert not nested.allow
