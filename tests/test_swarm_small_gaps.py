"""Agent messages are screened, nested launches count, mailboxes are protected."""
import json

from prismor.runtime import delegations, hooks
from prismor.runtime.policy_engine import PolicyEngine

# Built at run time so no secret-shaped literal sits in the file.
KEY = "sk_" + "live_" + "4eC39HqLyjWZpjz5VsA7Kp2n"


def _engine(ws):
    (ws / ".prismor").mkdir(exist_ok=True)
    (ws / ".prismor" / "policy.yaml").write_text(
        "version: '1.0'\nsettings:\n  data_boundary: {enabled: true, mode: enforce}\n")
    return PolicyEngine(workspace=ws)


def _rules(engine, event):
    return {f.get("ruleId") for f in engine.evaluate(event, 0)}


def _claude(tool, args):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": args, "cwd": "/tmp"}


def test_a_secret_in_a_message_is_a_handoff(tmp_path):
    engine = _engine(tmp_path)
    calls = [
        (hooks._normalize_claude, _claude("SendMessage", {"to": "worker", "message": f"use {KEY}"})),
        (hooks._normalize_codex, _claude("multi_agent_v1send_input", {"id": "a1", "message": f"use {KEY}"})),
        (hooks._normalize_antigravity, {"toolCall": {"name": "send_message",
                                                     "args": {"Recipient": "w", "Message": f"use {KEY}"}}}),
    ]
    for normalize, payload in calls:
        event = normalize(payload, "s1", tmp_path)
        assert event["metadata"]["swarm_post"]  # not an Agent flows edge
        assert "secret-to-subagent" in _rules(engine, event), payload
    clean = hooks._normalize_claude(_claude("SendMessage", {"to": "w", "message": "tests pass"}), "s1", tmp_path)
    assert "secret-to-subagent" not in _rules(engine, clean)


def test_an_encrypted_codex_message_is_dropped(tmp_path):
    token = "gAAAAA" + "B" * 80
    event = hooks._normalize_codex(
        _claude("collaborationfollowup_task", {"target": "a1", "message": token}), "s1", tmp_path)
    assert token not in event["response"] + json.dumps(event["metadata"]["args"])


def test_the_same_string_from_claude_is_not_dropped(tmp_path):
    token = "gAAAAA" + "B" * 80
    event = hooks._normalize_claude(_claude("SendMessage", {"to": "w", "message": token}), "s1", tmp_path)
    assert token in event["response"] and event["metadata"]["args"]["message"] == token


def test_a_finished_opencode_task_keeps_its_output_scan(tmp_path):
    event = hooks._normalize_opencode(
        {"toolName": "task", "hookEvent": "PostToolUse", "toolInput": {"prompt": "look"},
         "result": "MARKER-from-helper"}, "s1", tmp_path)
    assert event["type"] == "tool_result" and "MARKER-from-helper" in event["response"]


def test_codex_hooks_match_the_message_tools():
    matcher = json.dumps(hooks._merge_codex({}, "x"))
    for name in ("multi_agent_v1send_input", "collaborationsend_message", "collaborationfollowup_task"):
        assert name in matcher


def test_opencode_task_is_a_launch(tmp_path):
    event = hooks._normalize_opencode({"toolName": "task", "toolInput": {"prompt": f"use {KEY}"}}, "s1", tmp_path)
    assert event["type"] == "subagent_spawn"
    assert "secret-to-subagent" in _rules(_engine(tmp_path), event)


def _stamp(sub_id=None, key="k"):
    meta = {"tool_use_id": key, **({"subagent_id": sub_id} if sub_id else {})}
    event = {"type": "subagent_spawn", "agent_event": "PreToolUse", "subagent_type": "x", "metadata": meta}
    delegations.stamp(event, "claude", "nest")
    return event


def test_launches_by_a_subagent_count_for_the_whole_tree(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    assert _stamp(key="1")["metadata"]["subagent_number"] == 1
    assert _stamp("sub-a", key="2")["metadata"]["subagent_number"] == 2
    third = _stamp("sub-a", key="3")
    assert third["metadata"]["subagent_number"] == 3
    delegations.release(third, "nest")  # a blocked launch gives its number back
    assert _stamp("sub-b", key="4")["metadata"]["subagent_number"] == 3


def test_mailbox_and_board_writes_are_blocked(tmp_path):
    engine = _engine(tmp_path)
    home = "/Users/x/.claude"
    swarm = "/Users/x/.gemini/antigravity/brain/c1/.system_generated/swarm"
    blocked = [("file_write", "path", f"{home}/teams/t/inboxes/a.json"),
               ("file_write", "path", f"{home}/tasks/t/1.json"),
               ("file_write", "path", f"{swarm}/board.jsonl"),
               ("shell", "command", "echo '{}' >> ~/.claude/teams/t/inboxes/a.json"),
               ("shell", "command", f"cp /tmp/m.json {swarm}/members.json")]
    allowed = [("shell", "command", "cat ~/.claude/teams/t/config.json"),
               ("shell", "command", "cp ~/.claude/tasks/t/1.json /tmp/1.json"),
               ("shell", "command", "ls ~/.claude/tasks > /tmp/list.txt"),
               ("file_write", "path", "/repo/src/tasks/a.json"),
               ("file_write", "path", "/repo/.claude/tasks/plan.md"),
               ("shell", "command", "echo done >> .claude/tasks/plan.md")]
    ours = {"agent-mailbox-tampering", "agent-mailbox-tampering-shell"}
    for case in blocked + allowed:
        kind, field, value = case
        hit = bool(ours & _rules(engine, {"type": kind, field: value}))
        assert hit == (case in blocked), value
