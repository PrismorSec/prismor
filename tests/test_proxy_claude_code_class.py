"""Claude Code request classes through the proxy.

Two live findings on st3ve (2026-12-18), Claude Code 2.1.341 under warp:

* A denied call replaced with refusal text ends the turn. Inside a subagent the
  refusal became its whole report, so the parent lost what it ran before.
  A main Claude Code turn now gets the call renamed to ``Blocked_by_Prismor__<rule>``:
  Claude Code answers it with an error tool_result and the model carries on.
* The next-prompt suggestion request (``x-claude-code-request-class:
  auxiliary``) carries the full tool list; the model proposed ``echo noop``,
  Claude Code dropped it, and the proxy logged a shell event that never ran.
"""
from __future__ import annotations

import json

from prismor.runtime.proxy import (
    BLOCKED_TOOL,
    StreamScreen,
    _strip_blocked_calls,
    claude_code_class,
)
from tests.test_proxy import _screen, _sse, _stop_proxy_snapshot_writers  # noqa: F401


def _turn(stream, command, index=0):
    out = stream.feed(_sse("content_block_start", {
        "type": "content_block_start", "index": index,
        "content_block": {"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": {}}}))
    out += stream.feed(_sse("content_block_delta", {
        "type": "content_block_delta", "index": index,
        "delta": {"type": "input_json_delta", "partial_json": json.dumps({"command": command})}}))
    out += stream.feed(_sse("content_block_stop", {"type": "content_block_stop", "index": index}))
    out += stream.feed(_sse("message_delta", {
        "type": "message_delta", "delta": {"stop_reason": "tool_use"}}))
    return out


def _events(out):
    return [json.loads(line[5:]) for line in out.split(b"\n") if line.startswith(b"data:")]


def test_request_class_comes_only_from_claude_code_and_fails_toward_main():
    cc = {"x-claude-code-session-id": "s1"}
    assert claude_code_class({}) == ""
    assert claude_code_class({"x-claude-code-request-class": "auxiliary"}) == ""
    assert claude_code_class(cc) == "main"
    assert claude_code_class({**cc, "x-claude-code-request-class": "Auxiliary "}) == "auxiliary"
    assert claude_code_class({**cc, "x-claude-code-request-class": "main"}) == "main"
    assert claude_code_class({**cc, "x-claude-code-request-class": "subagent"}) == "main"


def test_claude_code_main_turn_keeps_going_after_a_block(monkeypatch, tmp_path):
    screen, _ = _screen(monkeypatch, tmp_path, block_when="rm -rf")
    stream = StreamScreen(screen, "anthropic", "m", None)
    stream.cc_class = "main"
    out = _turn(stream, "rm -rf /", index=1)

    assert b"rm -rf" not in out, "the denied input must never reach the client"
    events = _events(out)
    start = next(e for e in events if e["type"] == "content_block_start")
    assert start["index"] == 1
    assert start["content_block"]["name"] == BLOCKED_TOOL + "__destructive-command"
    assert start["content_block"]["id"] == "toolu_1"
    args = json.loads(next(e for e in events if e["type"] == "content_block_delta")
                      ["delta"]["partial_json"])
    assert args["blocked_tool"] == "Bash" and "Blocked by Prismor" in args["reason"]
    stop = next(e for e in events if e["type"] == "message_delta")
    assert stop["delta"]["stop_reason"] == "tool_use", "the turn must not end on the refusal"


def test_other_clients_still_get_the_refusal_as_text(monkeypatch, tmp_path):
    screen, _ = _screen(monkeypatch, tmp_path, block_when="rm -rf")
    stream = StreamScreen(screen, "anthropic", "m", None)
    out = _turn(stream, "rm -rf /")
    assert BLOCKED_TOOL.encode() not in out and b"Blocked by Prismor" in out
    assert b'"end_turn"' in out


def test_auxiliary_tool_call_is_refused_unjudged_and_unlogged(monkeypatch, tmp_path):
    screen, seen = _screen(monkeypatch, tmp_path)
    stream = StreamScreen(screen, "anthropic", "m", None)
    stream.cc_class = "auxiliary"
    out = _turn(stream, "echo noop")

    assert seen == [], "a call Claude Code never runs must not be judged or logged"
    assert b"echo noop" not in out and b"tool_use\"" not in out.replace(b'"stop_reason": "end_turn"', b"")
    assert b'"end_turn"' in out


def test_buffered_claude_code_turn_renames_and_keeps_tool_use():
    call = {"type": "tool_use", "id": "toolu_9", "name": "Bash", "input": {"command": "rm -rf /"}}
    body = {"content": [{"type": "text", "text": "ok"}, call], "stop_reason": "tool_use"}
    out = _strip_blocked_calls("anthropic", body, {id(call): "Blocked by Prismor [x]: no"}, rename=True)
    assert out["stop_reason"] == "tool_use"
    renamed = out["content"][1]
    assert renamed["name"] == BLOCKED_TOOL + "__x" and renamed["id"] == "toolu_9"
    assert "rm -rf" not in json.dumps(out)
