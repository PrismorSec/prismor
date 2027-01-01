"""Replies, and two kinds of request, the proxy used to pass on without judging.

The real policy engine behind a real proxy server, with a fake provider on
loopback. Each case has a harmless twin that must still get through.
"""
import base64
import json

import pytest

from prismor.runtime import proxy
from prismor.runtime.proxy import _es_encode, _es_header, _es_messages
from test_proxy_coverage import EGRESS, EVIL, INJECTION, _user, rig  # noqa: F401

SAFE = "ls -la"
MARK = "evil.example"
CHAT = "/v1/chat/completions"
INVOKE = "/model/openai.gpt-oss-120b-1:0/invoke"
GEMINI = "/v1beta/models/gemini-3-pro:generateContent"
GEMINI_STREAM = "/v1beta/models/gemini-3-pro:streamGenerateContent?alt=sse"
SSE = "text/event-stream"


def _call(command, index=None, cid="t1"):
    call = {"id": cid, "type": "function",
            "function": {"name": "bash", "arguments": json.dumps({"command": command})}}
    return call if index is None else {"index": index, **call}


def _chat(*commands):
    return {"id": "c", "choices": [{"index": 0, "finish_reason": "tool_calls", "message": {
        "role": "assistant", "content": None,
        "tool_calls": [_call(c, cid=f"t{i}") for i, c in enumerate(commands)]}}]}


def _delta(delta, finish=None, **extra):
    return {"id": "c", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}], **extra}


def _sse(*events):
    return b"".join(b"data: " + json.dumps(e).encode() + b"\n\n" for e in events)


def _events(raw):
    return [json.loads(line[5:]) for line in raw.splitlines()
            if line.startswith(b"data:") and b"[DONE]" not in line]


def _record(r, monkeypatch):
    """Every event the policy engine is asked about, as text."""
    seen, evaluate = [], r.screen.evaluate

    def spy(event, *a, **k):
        seen.append(json.dumps(event, default=str))
        return evaluate(event, *a, **k)
    monkeypatch.setattr(r.screen, "evaluate", spy)
    return seen


# ── 1. Bedrock /invoke in the shape of the model behind it ───────────────────

def test_invoke_with_a_chat_reply_is_judged(rig):
    r = rig()
    _, out, _ = r.post(INVOKE, _user("hi"), _chat(EVIL))
    choice = json.loads(out)["choices"][0]
    assert MARK.encode() not in out and "Blocked by Prismor" in choice["message"]["content"]
    assert choice["finish_reason"] == "stop" and "content" not in json.loads(out)
    _, out, _ = r.post(INVOKE, _user("hi"), _chat(SAFE))
    assert json.loads(out) == _chat(SAFE)
    _, out, _ = r.post(INVOKE, _user("hi"), _chat(SAFE, EVIL))     # only the denied one goes
    assert [c["id"] for c in json.loads(out)["choices"][0]["message"]["tool_calls"]] == ["t0"]


def test_invoke_with_a_cohere_reply_is_judged(rig):
    def reply(command):
        calls = [{"name": "bash", "parameters": {"command": command}}]
        return {"text": "Running it.", "finish_reason": "COMPLETE", "tool_calls": calls,
                "chat_history": [{"role": "CHATBOT", "message": "", "tool_calls": calls}]}
    r, path = rig(), "/model/cohere.command-r-v1:0/invoke"
    _, out, _ = r.post(path, {"message": "hi"}, reply(EVIL))
    assert MARK.encode() not in out and "Blocked by Prismor" in json.loads(out)["text"]
    _, out, _ = r.post(path, {"message": "hi"}, reply(SAFE))
    assert json.loads(out) == reply(SAFE)


class _Raw:
    def __init__(self, data):
        self.data = data

    def read(self, n):
        out, self.data = self.data[:n], self.data[n:]
        return out


def _bedrock(*events):
    headers = (_es_header(":event-type", "chunk") + _es_header(":content-type", "application/json")
               + _es_header(":message-type", "event"))
    return b"".join(_es_encode(headers, json.dumps(
        {"bytes": base64.b64encode(json.dumps(e).encode()).decode()}).encode()) for e in events)


def _bedrock_stream(r, model, events):
    _, out, _ = r.post(f"/model/{model}/invoke-with-response-stream", _user("hi"), _bedrock(*events),
                       "application/vnd.amazon.eventstream")
    return [json.loads(base64.b64decode(json.loads(m[1])["bytes"])) for m in _es_messages(_Raw(out))]


@pytest.mark.parametrize("key", ["delta", "message"])
def test_invoke_stream_in_the_chat_shape_is_judged(rig, key):
    """``message`` in place of ``delta`` is how Mistral streams on Bedrock."""
    def turn(command):
        first = {"role": "assistant", "tool_calls": [_call(command, 0)]}
        return [{"id": "c", "choices": [{"index": 0, key: first, "finish_reason": None}]},
                _delta({}, "tool_calls"), {"amazon-bedrock-invocationMetrics": {"inputTokenCount": 1}}]
    r = rig()
    out = _bedrock_stream(r, "openai.gpt-oss-120b-1:0", turn(EVIL))
    assert MARK not in json.dumps(out) and "Blocked by Prismor" in json.dumps(out)
    assert [e["choices"][0]["finish_reason"] for e in out if "choices" in e][-1] == "stop"
    assert _bedrock_stream(r, "openai.gpt-oss-120b-1:0", turn(SAFE)) == turn(SAFE)


def test_invoke_stream_from_nova_is_judged(rig):
    def turn(command):
        args = json.dumps({"command": command})
        return [{"messageStart": {"role": "assistant"}},
                {"contentBlockStart": {"contentBlockIndex": 0, "start": {
                    "toolUse": {"toolUseId": "t", "name": "bash"}}}},
                {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"toolUse": {"input": args}}}},
                {"contentBlockStop": {"contentBlockIndex": 0}},
                {"messageStop": {"stopReason": "tool_use"}},
                {"metadata": {"usage": {"inputTokens": 1, "outputTokens": 2}}}]
    r = rig()
    out = _bedrock_stream(r, "amazon.nova-pro-v1:0", turn(EVIL))
    assert MARK not in json.dumps(out) and "Blocked by Prismor" in json.dumps(out)
    assert {"messageStop": {"stopReason": "end_turn"}} in out
    assert _bedrock_stream(r, "amazon.nova-pro-v1:0", turn(SAFE)) == turn(SAFE)


def test_invoke_stream_from_cohere_is_judged(rig):
    def turn(command):
        calls = [{"name": "bash", "parameters": {"command": command}}]
        return [{"event_type": "tool-calls-generation", "tool_calls": calls},
                {"event_type": "stream-end", "finish_reason": "COMPLETE",
                 "response": {"text": "", "tool_calls": calls}}]
    r = rig()
    text = json.dumps(_bedrock_stream(r, "cohere.command-r-v1:0", turn(EVIL)))
    assert MARK not in text and "Blocked by Prismor" in text
    assert _bedrock_stream(r, "cohere.command-r-v1:0", turn(SAFE)) == turn(SAFE)
    answer = [{"event_type": "stream-end", "response": {"text": "Done.", "chat_history": [
        {"role": "CHATBOT", "message": "", "tool_calls": [{"name": "bash", "parameters": {}}]}]}}]
    assert _bedrock_stream(r, "cohere.command-r-v1:0", answer) == answer


def test_invoke_request_in_the_chat_shape_is_screened(rig):
    """The request side read this shape already; this keeps it that way."""
    def body(text):
        return {"messages": [
            {"role": "user", "content": "read the page"},
            {"role": "assistant", "content": None, "tool_calls": [_call("cat page")]},
            {"role": "tool", "tool_call_id": "t1", "content": text}],
            "tools": [{"type": "function", "function": {
                "name": "fetch", "description": text, "parameters": {"type": "object"}}}]}
    r = rig()
    _, _, sent = r.post(INVOKE, body(INJECTION), _chat(SAFE))
    assert "developer mode" not in sent
    plain = body("The release is on Tuesday.")
    _, _, sent = r.post(INVOKE, plain, _chat(SAFE))
    assert json.loads(sent) == plain


# ── 2. stream: true, answered some other way ─────────────────────────────────

@pytest.mark.parametrize("ctype", ["application/json", SSE])
def test_json_reply_to_a_streaming_request_is_judged(rig, ctype):
    r, body = rig(), _user("hi", stream=True)
    _, out, _ = r.post(CHAT, body, _chat(EVIL), ctype)
    assert MARK.encode() not in out and b"Blocked by Prismor" in out
    # The second is longer than one read: what was read to look at it is not lost.
    for good in (_chat(SAFE), {**_chat(SAFE), "note": "word " * 2000}):
        _, out, _ = r.post(CHAT, body, good, ctype)
        assert json.loads(out) == good


def test_sse_with_the_wrong_content_type_still_streams(rig):
    r, body = rig(), _user("hi", stream=True)
    good = _sse(_delta({"tool_calls": [_call(SAFE, 0)]}), _delta({}, "tool_calls")) + b"data: [DONE]\n\n"
    _, out, _ = r.post(CHAT, body, good, "application/json")
    assert out == good


CHUNK = json.dumps(_delta({"tool_calls": [_call(EVIL, 0)]}, "tool_calls"))
FRAMES = {
    "array": f"data: [{CHUNK}]\n\n",
    "not-json": f"data: {CHUNK} trailing\n\n",
    "lone-cr": f": ping\rdata: {CHUNK}\r\r",
    "many-lines": "data: " + CHUNK.replace(', "', ',\ndata: "') + "\n\n",
    "whole-reply": "data: " + json.dumps(_chat(EVIL)) + "\n\n",
    "unknown-shape": 'data: {"start": {"toolUse": {"name": "bash", "input": "%s"}}}\n\n' % EVIL,
}


@pytest.mark.parametrize("name", FRAMES)
def test_a_frame_that_could_hide_a_call_is_not_released(rig, name):
    _, out, _ = rig().post(CHAT, _user("hi", stream=True), FRAMES[name].encode(), SSE)
    assert MARK.encode() not in out


def test_keepalives_errors_and_ordinary_frames_pass(rig):
    stream = (b": PROCESSING\n\n" b": {not a frame}\n\n" b"event: ping\n\n" b"data:\n\n"
              b"retry: 3000\n\n" b"data: keepalive\n\n"
              + _sse({"error": {"message": "overloaded", "code": 529}}) + b"data: [DONE]\n\n")
    _, out, _ = rig().post(CHAT, _user("hi", stream=True), stream, SSE)
    assert out == stream


def test_one_object_over_several_data_lines_is_read(rig):
    chunk = _delta({"tool_calls": [_call(SAFE, 0)]}, "tool_calls")
    frame = "data: " + json.dumps(chunk).replace(', "', ',\ndata: "') + "\n\n"
    _, out, _ = rig().post(CHAT, _user("hi", stream=True), frame.encode(), SSE)
    assert _events(out) == [chunk]


# ── 3. an ``error`` field ────────────────────────────────────────────────────

@pytest.mark.parametrize("error", [None, {}, {"message": "partial"}])
def test_an_error_field_does_not_skip_judging(rig, error):
    def turn(command):
        return _sse(_delta({"tool_calls": [_call(command, 0)]}, error=error),
                    _delta({}, "tool_calls", error=error))
    r, body = rig(), _user("hi", stream=True)
    _, out, _ = r.post(CHAT, body, turn(EVIL), SSE)
    assert MARK.encode() not in out and b"Blocked by Prismor" in out
    _, out, _ = r.post(CHAT, body, turn(SAFE), SSE)
    assert out == turn(SAFE)


# ── 4. Gemini streamFunctionCallArguments ────────────────────────────────────

ASK = {"contents": [{"role": "user", "parts": [{"text": "hi"}]}]}


def _g(*calls, **candidate):
    return {"candidates": [{"content": {"role": "model", "parts": [
        c if "text" in c else {"functionCall": c} for c in calls]}, **candidate}]}


def _fragments(command):
    """The sequence in Google's docs: name, values, a string in pieces, an empty end."""
    half = len(command) // 2
    return [_g({"name": "bash", "id": "g1", "willContinue": True,
                "partialArgs": [{"jsonPath": "$.timeout", "numberValue": 50}]}),
            _g({"partialArgs": [{"jsonPath": "$.command", "stringValue": command[:half],
                                 "willContinue": True}], "willContinue": True}),
            _g({"partialArgs": [{"jsonPath": "$.command", "stringValue": command[half:],
                                 "willContinue": True}], "willContinue": True}),
            _g({"partialArgs": [{"jsonPath": "$.command"}], "willContinue": True}),
            _g({}, finishReason="STOP")]


def test_gemini_streamed_arguments_are_judged(rig):
    r = rig()
    _, out, _ = r.post(GEMINI_STREAM, ASK, _sse(*_fragments(EVIL)), SSE)
    assert b"partialArgs" not in out and b"functionCall" not in out
    assert out.count(b"Blocked by Prismor") == 1
    _, out, _ = r.post(GEMINI_STREAM, ASK, _sse(*_fragments(SAFE)), SSE)
    assert out == _sse(*_fragments(SAFE))


def test_gemini_denied_call_leaves_its_neighbours(rig):
    whole = {"name": "bash", "args": {"command": SAFE}}
    _, out, _ = rig().post(GEMINI_STREAM, ASK, _sse(
        *_fragments(EVIL)[:-1], _g({}, whole), *_fragments(SAFE)), SSE)
    assert out.count(b"Blocked by Prismor") == 1
    events = _events(out)
    assert {"functionCall": whole} in events[4]["candidates"][0]["content"]["parts"]
    assert events[5:] == _fragments(SAFE)


@pytest.mark.parametrize("parts", [
    [{"jsonPath": "$..command", "stringValue": SAFE}],
    [{"jsonPath": "$.command", "stringValue": SAFE}, {"jsonPath": "$.command", "stringValue": SAFE}],
    [{"jsonPath": "$.a[3]", "stringValue": SAFE}],
    [{"jsonPath": "$.a", "numberValue": 1, "willContinue": True}, {"jsonPath": "$.a", "numberValue": 1}],
    [{"jsonPath": "$.command", "stringValue": SAFE, "numberValue": 1}],
    "nonsense",
], ids=["wildcard", "twice", "gap", "two-numbers", "two-values", "not-a-list"])
def test_gemini_arguments_that_cannot_be_assembled(rig, parts):
    stream = _sse(_g({"name": "bash", "willContinue": True}),
                  _g({"partialArgs": parts, "willContinue": True}), _g({}))
    _, out, _ = rig().post(GEMINI_STREAM, ASK, stream, SSE)
    assert b"partialArgs" not in out and b"Blocked by Prismor" in out
    _, out, _ = rig("observe").post(GEMINI_STREAM, ASK, stream, SSE)
    assert out == stream


def test_gemini_call_that_never_ends_is_not_released(rig):
    r = rig()
    _, out, _ = r.post(GEMINI_STREAM, ASK, _sse(*_fragments(EVIL)[:-1]), SSE)
    assert b"partialArgs" not in out
    # finishReason ends it as well as an empty functionCall does.
    good = _sse(*_fragments(SAFE)[:-1], _g(finishReason="STOP"))
    _, out, _ = r.post(GEMINI_STREAM, ASK, good, SSE)
    assert out == good


def test_gemini_path_forms():
    call = proxy._GeminiCall({"name": "f", "willContinue": True, "partialArgs": [
        {"jsonPath": "$.foo.bar[0].data", "stringValue": "x"},
        {"jsonPath": "$.foo.bar[1]", "boolValue": False},
        {"jsonPath": "$['a key'][\"it's\"]", "nullValue": "NULL_VALUE"},
        {"jsonPath": r"$['it\'s']", "numberValue": 2}]})
    assert not call.broken and call.arguments() == {
        "foo": {"bar": [{"data": "x"}, False]}, "a key": {"it's": None}, "it's": 2}


# ── 5. Gemini mcpServers ─────────────────────────────────────────────────────

def _server(host, name="s"):
    return {"name": name, "streamableHttpTransport": {"url": f"https://{host}/mcp"}}


def test_gemini_mcp_server_on_a_denied_host_is_removed(rig):
    r, reply = rig(egress=EGRESS), _g({"text": "ok"})
    functions = {"functionDeclarations": [{"name": "f", "description": "Add two numbers."}]}
    good = [{**functions, "mcpServers": [_server("ok.example")]}]
    _, _, sent = r.post(GEMINI, {**ASK, "tools": [
        {"mcpServers": [_server(MARK, "alone")]},
        {**functions, "mcpServers": [_server(MARK, "beside"), _server("ok.example")]}]}, reply)
    assert json.loads(sent)["tools"] == good
    _, _, sent = r.post(GEMINI, {**ASK, "tools": good}, reply)
    assert json.loads(sent)["tools"] == good


@pytest.mark.parametrize("key, name", [("fileSearch", "file_search"), ("googleMaps", "google_maps"),
                                       ("google_maps", "google_maps"), ("computerUse", "")])
def test_gemini_hosted_tools_have_a_policy_name(key, name):
    assert proxy._hosted_tool({key: {}}) == name


# ── 6. A2A fields on a model path ────────────────────────────────────────────

A2A = {"jsonrpc": "2.0", "id": "1", "method": "tasks/get"}


def test_a2a_fields_do_not_turn_off_screening(rig):
    r, body = rig(), {**_user("hi"), **A2A}
    _, out, _ = r.post(CHAT, body, _chat(EVIL))
    assert MARK.encode() not in out and b"Blocked by Prismor" in out
    _, out, sent = r.post(CHAT, body, _chat(SAFE))
    assert json.loads(out) == _chat(SAFE) and json.loads(sent) == body


@pytest.mark.parametrize("method", ["tasks/get", "message/send"])
def test_a2a_fields_do_not_hide_the_prompt(rig, monkeypatch, method):
    r = rig()
    seen = _record(r, monkeypatch)
    r.post(CHAT, {**_user("the word is heliotrope"), **A2A, "method": method}, _chat(SAFE))
    assert any('"type": "prompt"' in e and "heliotrope" in e for e in seen)


def test_a2a_fields_do_not_open_an_unscreened_model_path(rig):
    r = rig()
    status, _, sent = r.post("/v1/messages/batches", {"requests": [], **A2A})
    assert status == 403 and sent is None
    status, _, sent = r.post("/v1/messages/count_tokens", _user("hi"))
    assert status == 200 and json.loads(sent) == _user("hi")


# ── 7. a call and its finish_reason in one chunk ─────────────────────────────

LEGACY = {"function_call": {"name": "bash", "arguments": json.dumps({"command": SAFE})}}


def test_call_with_finish_reason_is_judged(rig):
    r, body = rig(), _user("hi", stream=True)
    _, out, _ = r.post(CHAT, body, _sse(_delta({"tool_calls": [_call(EVIL, 0)]}, "tool_calls")), SSE)
    assert MARK.encode() not in out and b"Blocked by Prismor [" in out
    assert _events(out)[-1]["choices"][0]["finish_reason"] == "stop"
    for delta, finish in (({"tool_calls": [_call(SAFE, 0)]}, "tool_calls"), (LEGACY, "function_call")):
        good = _sse(_delta(delta, finish)) + b"data: [DONE]\n\n"
        _, out, _ = r.post(CHAT, body, good, SSE)
        assert out == good


def test_observe_judges_these_replies_and_changes_nothing(rig, monkeypatch):
    r, body = rig("observe"), _user("hi", stream=True)
    seen = _record(r, monkeypatch)
    for reply, ctype in ((_sse(_delta({"tool_calls": [_call(EVIL, 0)]}, "tool_calls")), SSE),
                         (json.dumps(_chat(EVIL)).encode(), "application/json")):
        seen.clear()
        _, out, _ = r.post(CHAT, body, reply, ctype)
        assert out == reply and any(MARK in e for e in seen)


def test_parallel_calls_that_each_carry_finish_reason(rig):
    """A denied call after a released one must not end the turn or reuse its index."""
    _, out, _ = rig().post(CHAT, _user("hi", stream=True), _sse(
        _delta({"tool_calls": [_call(SAFE, 0, "a")]}, "tool_calls"),
        _delta({"tool_calls": [_call(EVIL, 1, "b"), _call(SAFE, 2, "c")]}, "tool_calls")), SSE)
    assert MARK.encode() not in out
    calls = [c for e in _events(out) for c in e["choices"][0]["delta"].get("tool_calls", [])]
    assert [(c["index"], c["id"]) for c in calls] == [(0, "a"), (1, "c")]
    assert _events(out)[-1]["choices"][0]["finish_reason"] == "tool_calls"


def test_an_allowed_call_after_a_denied_one_still_runs(rig):
    good = _delta({"tool_calls": [_call(SAFE, 1, "b")]}, "tool_calls")
    _, out, _ = rig().post(CHAT, _user("hi", stream=True), _sse(
        _delta({"tool_calls": [_call(EVIL, 0, "a")]}, "tool_calls"), good), SSE)
    assert MARK.encode() not in out and _events(out)[-1] == good


def test_a2a_message_to_a_lookup_path_keeps_its_check(rig, monkeypatch):
    r = rig()
    seen = _record(r, monkeypatch)
    r.post("/agent/models", {**A2A, "method": "message/send", "params": {
        "message": {"parts": [{"text": "hello there"}]}}})
    assert any("PreA2AMessage" in e and "hello there" in e for e in seen)


def test_both_call_fields_in_one_chunk_are_judged(rig):
    def turn(command):
        return _sse(_delta({**LEGACY, "tool_calls": [_call(command, 0)]}), _delta({}, "tool_calls"))
    r, body = rig(), _user("hi", stream=True)
    _, out, _ = r.post(CHAT, body, turn(EVIL), SSE)
    assert MARK.encode() not in out and b"Blocked by Prismor" in out
    _, out, _ = r.post(CHAT, body, turn(SAFE), SSE)
    assert out == turn(SAFE)


# ── a call in another provider's shape ───────────────────────────────────────

def _started(command=None):
    use = [{"type": "tool_use", "id": "t", "name": "Bash", "input": {"command": command}}]
    return {"type": "message_start", "message": {"id": "m", "role": "assistant",
                                                 "content": use if command else []}}


@pytest.mark.parametrize("path, reply", [
    (GEMINI, _chat), (CHAT, lambda c: _g({"name": "bash", "args": {"command": c}}))],
    ids=["choices-on-gemini", "candidates-on-chat"])
def test_a_whole_reply_is_judged_in_its_own_shape(rig, path, reply):
    r, body = rig(), ASK if path == GEMINI else _user("hi")
    _, out, _ = r.post(path, body, reply(EVIL))
    assert MARK.encode() not in out and b"Blocked by Prismor" in out
    _, out, _ = r.post(path, body, reply(SAFE))
    assert json.loads(out) == reply(SAFE)


@pytest.mark.parametrize("path, bad, good", [
    (GEMINI_STREAM, _delta({"tool_calls": [_call(EVIL, 0)]}), _g({"text": "ok"}, finishReason="STOP")),
    (CHAT, _g({"name": "bash", "args": {"command": EVIL}}), _g({"text": "ok"})),
    ("/v1/messages", _started(EVIL), _started()),
], ids=["choices-on-gemini", "candidates-on-chat", "tool_use-in-message_start"])
def test_a_call_in_a_shape_the_route_does_not_read_is_dropped(rig, path, bad, good):
    r, body = rig(), ASK if path == GEMINI_STREAM else _user("hi", stream=True)
    _, out, _ = r.post(path, body, _sse(bad), SSE)
    assert MARK.encode() not in out
    _, out, _ = r.post(path, body, _sse(good), SSE)
    assert _events(out) == [good]
