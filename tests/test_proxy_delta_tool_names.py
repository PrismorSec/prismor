"""A tool result in a delta request is judged and logged under its tool's name.

Live on st3ve (2026-12-18): Claude Code on a subscription login sends only the
new messages after a conversation's first call, so the body holds a tool_result
without the tool_use it answers. The proxy logged it as ``toolu_01Xa5…`` instead
of ``Bash``, and once more as ``Bash`` when the next-prompt suggestion resent the
whole history. The call itself went through the proxy one response earlier.
"""
from __future__ import annotations

import json

import pytest

from prismor.runtime.proxy import BLOCKED_TOOL, MAX_TRACKED_REQUESTS, StreamScreen, untrusted_parts
from tests.test_proxy import _screen, _sse, _stop_proxy_snapshot_writers  # noqa: F401
from tests.test_proxy_claude_code_class import _turn
from tests.test_proxy_coverage import rig  # noqa: F401

CC = {"x_claude_code_session_id": "cc-1", "x_claude_code_request_class": "main"}


def _result(call_id, text="hi"):
    return {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": call_id, "content": text}]}


def _reply(call_id, name="Bash", **args):
    return {"id": "msg", "type": "message", "role": "assistant", "stop_reason": "tool_use",
            "content": [{"type": "tool_use", "id": call_id, "name": name,
                         "input": args or {"command": "echo hi"}}]}


def _record(screen):
    """Tool names of the tool_result events the screen judges from here on."""
    names, real = [], screen.evaluate

    def evaluate(event, *a, **kw):
        if event.get("type") == "tool_result":
            names.append(event["metadata"]["tool_name"])
        return real(event, *a, **kw)

    screen.evaluate = evaluate
    return names


def test_buffered_call_names_the_result_in_the_next_delta_once(rig):  # noqa: F811
    r = rig()
    names = _record(r.screen)
    opening = {"role": "user", "content": "run echo hi"}
    r.post("/v1/messages", {"model": "m", "system": "main", "messages": [opening]},
           _reply("toolu_1"), **CC)
    r.post("/v1/messages", {"model": "m", "messages": [_result("toolu_1")]}, **CC)
    assert names == ["Bash"]
    # The suggestion resends the history: same result, same name, judged already.
    history = [opening, {"role": "assistant", "content": _reply("toolu_1")["content"]},
               _result("toolu_1"), {"role": "user", "content": "[SUGGESTION MODE: next]"}]
    r.post("/v1/messages", {"model": "m", "system": "main", "messages": history},
           **{**CC, "x_claude_code_request_class": "auxiliary"})
    assert names == ["Bash"]


def test_a_call_id_is_known_only_in_its_own_session(rig):  # noqa: F811
    r = rig()
    names = _record(r.screen)
    r.post("/v1/messages", {"model": "m", "messages": [{"role": "user", "content": "go"}]},
           _reply("call_0"), **CC)
    r.post("/v1/messages", {"model": "m", "messages": [_result("call_0")]},
           **{**CC, "x_claude_code_session_id": "cc-2"})
    assert names == ["call_0"]


def test_buffered_responses_call_names_the_output_after_previous_response_id(rig):  # noqa: F811
    r = rig()
    names = _record(r.screen)
    sess = {"x_prismor_session": "s1"}
    r.post("/v1/responses", {"model": "m", "input": "go"},
           {"id": "resp_1", "output": [{"type": "function_call", "id": "fc_1", "call_id": "call_1",
                                        "name": "shell", "arguments": "{\"command\": \"echo hi\"}"}]},
           **sess)
    r.post("/v1/responses", {"model": "m", "previous_response_id": "resp_1", "input": [
        {"type": "function_call_output", "call_id": "call_1", "output": "hi"}]},
        {"id": "resp_2", "output": []}, **sess)
    assert names == ["shell"]


@pytest.mark.parametrize("command, expected", [
    ("echo hi", "Bash"),
    # What the client was given, so the resent history carries the same name.
    ("rm -rf /", BLOCKED_TOOL + "__destructive-command"),
])
def test_streamed_anthropic_call_is_remembered_as_the_client_saw_it(
        monkeypatch, tmp_path, command, expected):
    screen, _ = _screen(monkeypatch, tmp_path, block_when="rm -rf")
    stream = StreamScreen(screen, "anthropic", "m", None, "sess")
    stream.cc_class = "main"
    out = _turn(stream, command)
    assert f'"name": "{expected}"'.encode() in out
    assert screen.tool_name_of("sess", "toolu_1") == expected


def test_streamed_responses_call_is_remembered(monkeypatch, tmp_path):
    screen, _ = _screen(monkeypatch, tmp_path)
    stream = StreamScreen(screen, "openai", "m", None, "sess")
    item = {"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "shell",
            "arguments": json.dumps({"command": "echo hi"})}
    for kind in ("added", "done"):
        stream.feed(_sse(f"response.output_item.{kind}", {
            "type": f"response.output_item.{kind}", "output_index": 0, "item": item}))
    assert screen.tool_name_of("sess", "call_1") == "shell"


def test_the_body_wins_and_memory_is_bounded(monkeypatch, tmp_path):
    body = {"messages": [{"role": "assistant", "content": _reply("toolu_1", "Read")["content"]},
                         _result("toolu_1"), _result("toolu_2"), _result("toolu_3")]}
    known = {"toolu_1": "Bash", "toolu_2": "Grep"}
    assert [n for n, _ in untrusted_parts(body, lambda ref: known.get(ref, ""))] == [
        "Read", "Grep", "toolu_3"]
    screen, _ = _screen(monkeypatch, tmp_path)
    for i in range(MAX_TRACKED_REQUESTS + 1):
        screen.note_tool_call("s", f"c{i}", "Bash")
    assert screen.tool_name_of("s", "c0") == "" and screen.tool_name_of("s", "c1") == "Bash"
