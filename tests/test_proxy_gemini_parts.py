"""Gemini: several parts in one stream chunk, and both spellings of a tool result."""
import json

import pytest

from prismor.runtime import proxy
from tests.test_proxy_coverage import EVIL, FAKE_KEY, rig  # noqa: F401  (fixture)

STREAM = "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
REQUEST = {"contents": [{"role": "user", "parts": [{"text": "list the files"}]}]}


def _call(command):
    return {"functionCall": {"name": "run_shell", "args": {"command": command}}}


def _stream(r, *parts):
    frame = {"candidates": [{"index": 0, "finishReason": "STOP",
                             "content": {"role": "model", "parts": list(parts)}}],
             "usageMetadata": {"promptTokenCount": 3, "totalTokenCount": 5}}
    _, out, _ = r.post(STREAM, REQUEST, reply=f"data: {json.dumps(frame)}\n\n".encode(),
                       ctype="text/event-stream")
    events = [json.loads(line[5:]) for line in out.decode().splitlines() if line.startswith("data:")]
    return events, [p for e in events for p in e["candidates"][0]["content"]["parts"]]


@pytest.mark.parametrize("order", [("ls -la", EVIL), (EVIL, "ls -la")])
def test_denied_call_does_not_take_its_allowed_sibling_with_it(rig, order):  # noqa: F811
    events, parts = _stream(rig(), *[_call(c) for c in order])
    assert [p["functionCall"]["args"]["command"] for p in parts if "functionCall" in p] == ["ls -la"]
    assert any("Blocked by Prismor" in p.get("text", "") for p in parts)
    assert events[-1]["usageMetadata"]["totalTokenCount"] == 5


def test_every_denied_call_is_replaced(rig):  # noqa: F811
    _, parts = _stream(rig(), _call(EVIL), _call(EVIL))
    assert not [p for p in parts if "functionCall" in p]
    assert sum("Blocked by Prismor" in p.get("text", "") for p in parts) == 2


def test_text_beside_a_call_is_still_masked(rig):  # noqa: F811
    _, parts = _stream(rig(), {"text": f"using {FAKE_KEY} now"}, _call("ls -la"))
    assert FAKE_KEY not in json.dumps(parts)
    assert any("functionCall" in p for p in parts)


@pytest.mark.parametrize("call, result", [("functionCall", "functionResponse"),
                                          ("function_call", "function_response")])
def test_tool_turns_reach_the_screened_prompt_in_either_spelling(call, result):
    text = proxy.extract_prompt({"contents": [
        {"role": "model", "parts": [{call: {"name": "t", "args": {"q": "ARG-MARK"}}}]},
        {"role": "user", "parts": [{result: {"name": "t", "response": {"content": "RESULT-MARK"}}}]},
    ]})
    assert "ARG-MARK" in text and "RESULT-MARK" in text
