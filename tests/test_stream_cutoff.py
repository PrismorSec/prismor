"""Mid-stream spend-budget cutoff in proxy.py's StreamScreen / _relay_stream."""
from __future__ import annotations

import base64
import io
import json
import secrets
import sqlite3
import struct
from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from prismor.runtime import budgets, pricing, proxy as proxy_mod, store
from prismor.runtime.proxy import Screen, StreamScreen
from prismor.runtime.runtime import evaluate_tool_call

NOW = datetime.now(timezone.utc)


@pytest.fixture(autouse=True)
def _isolate_home_and_writers(tmp_path, monkeypatch):
    home = tmp_path / ".prismor-home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    monkeypatch.setenv("PRISMOR_PRICING_OFFLINE", "1")
    monkeypatch.setattr(pricing, "price_for", lambda model, fetch=True: {
        "input": 0.0, "output": 100.0, "cache_read": 0.0, "cache_write": 0.0, "source": "test",
    })
    Screen._stop_writers()
    Screen._all.clear()
    yield
    Screen._stop_writers()
    Screen._all.clear()


def _write_policy(
    workspace: Path,
    *,
    spend_budgets=None,
    rule_id: str = "stream-spend-budget-exceeded",
    rule_mode: str = "enforce",
):
    policy_path = workspace / ".prismor" / "policy.yaml"
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"version": "1.0", "rules": [{"id": rule_id, "mode": rule_mode}]}
    if spend_budgets is not None:
        doc["settings"] = {"spend_budgets": spend_budgets}
    policy_path.write_text(yaml.safe_dump(doc), encoding="utf-8")


def _seed_spend(workspace: Path, session_id: str, usd: float, model: str = "gpt-5-mini", subject=None):
    store.record_token_usage(
        workspace=workspace, session_id=session_id, message_id=f"{session_id}-seed",
        ts=NOW.isoformat(), model=model, input_tokens=0, output_tokens=0,
        reported_cost_usd=usd, agent="prismor-proxy", subject=subject,
    )


def _openai_text_frame(text: str) -> bytes:
    payload = {
        "id": "chatcmpl-test", "object": "chat.completion.chunk", "created": 1, "model": "gpt-5-mini",
        "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": None}],
    }
    return f"data: {json.dumps(payload)}\n\n".encode()


def _openai_done_frame() -> bytes:
    return b"data: [DONE]\n\n"


def _anthropic_text_frame(text: str, index: int = 0) -> bytes:
    payload = {"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": text}}
    return f"event: content_block_delta\ndata: {json.dumps(payload)}\n\n".encode()


def _anthropic_stop_frame() -> bytes:
    return b'event: message_stop\ndata: {"type": "message_stop"}\n\n'


def _findings_for_session(workspace: Path, session_id: str):
    db = store.get_db_path(workspace)
    if not db.exists():
        return []
    conn = sqlite3.connect(db)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT finding_id, severity, category, title, evidence, enrichment_json "
            "FROM findings WHERE session_id = ?",
            (session_id,),
        ).fetchall()
        return [{**dict(r), "enrichment": json.loads(r["enrichment_json"] or "{}")} for r in rows]
    finally:
        conn.close()


class _FakeResponse:
    def __init__(self, body: bytes, content_type: str = "text/event-stream"):
        self._buf = io.BytesIO(body)
        self.status = 200
        self._headers = [("Content-Type", content_type)]
        self.closed = False

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def getheaders(self):
        return list(self._headers)

    def close(self):
        self.closed = True


def _run_relay(
    screen: Screen,
    provider: str,
    model: str,
    body: bytes | list[bytes],
    *,
    path: str | None = None,
    content_type: str = "text/event-stream",
    upstream_name: str | None = None,
):
    raw_body = body if isinstance(body, bytes) else b"".join(body)
    resp = _FakeResponse(raw_body, content_type=content_type)
    out = io.BytesIO()
    handler = object.__new__(proxy_mod.ProxyHandler)
    handler.path = path or ("/v1/chat/completions" if provider == "openai" else "/v1/messages")
    handler.screen = screen
    handler._session_id = screen.session_id
    handler._thread = ""
    handler._spoken = False
    handler._usage_injected = False
    handler._cc_class = ""
    handler._t0 = None
    handler._key = ""
    handler._key_meta = None
    handler._pending_verdict = None
    handler._discard_upstream = False
    handler.wfile = out
    handler.send_response = lambda code: None
    handler.send_header = lambda k, v: None
    handler.end_headers = lambda: None
    handler._relay_stream(resp, provider, model, None, upstream_name or provider)
    return out.getvalue(), resp, handler._discard_upstream


def _decode_chunked(raw: bytes) -> bytes:
    buf = io.BytesIO(raw)
    parts = []
    while line := buf.readline():
        size = int(line.split(b";", 1)[0].strip(), 16)
        if size == 0:
            break
        parts.append(buf.read(size))
        buf.read(2)
    return b"".join(parts)


def _es_decode_all(raw: bytes):
    messages, pos = [], 0
    while pos < len(raw):
        total, hlen = struct.unpack(">II", raw[pos:pos + 8])
        headers = proxy_mod._es_headers(raw[pos + 12:pos + 12 + hlen])
        messages.append((headers, raw[pos + 12 + hlen:pos + total - 4]))
        pos += total
    return messages


def _es_event(event_type: str, body: dict) -> bytes:
    headers = (
        proxy_mod._es_header(":event-type", event_type)
        + proxy_mod._es_header(":content-type", "application/json")
        + proxy_mod._es_header(":message-type", "event")
    )
    return proxy_mod._es_encode(headers, json.dumps(body).encode("utf-8"))


def _make_ws(tmp_path: Path, name: str = "ws") -> Path:
    ws = tmp_path / name
    ws.mkdir()
    return ws


def test_no_budget_leaves_stream_bytes_unchanged(tmp_path):
    ws = _make_ws(tmp_path)
    screen = Screen(ws, "enforce", "sess-no-budget")
    frames = [_openai_text_frame("hello "), _openai_text_frame("world"), _openai_done_frame()]
    raw, resp, discard = _run_relay(screen, "openai", "gpt-5-mini", frames)
    payload = _decode_chunked(raw)
    assert b"hello " in payload and b"world" in payload
    assert b"data: [DONE]\n\n" in payload and b"prismor_policy_block" not in payload
    assert not discard and _findings_for_session(ws, "sess-no-budget") == []


def test_below_budget_passes_through(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 1.0}], rule_mode="enforce")
    screen = Screen(ws, "enforce", "sess-below")
    frames = [_openai_text_frame("a" * 40), _openai_text_frame("b" * 40), _openai_done_frame()]
    raw, resp, discard = _run_relay(screen, "openai", "gpt-5-mini", frames)
    payload = _decode_chunked(raw)
    assert b"a" * 40 in payload and b"b" * 40 in payload
    assert b"prismor_policy_block" not in payload
    assert not discard and _findings_for_session(ws, "sess-below") == []


@pytest.mark.parametrize("provider,model,make_frame,stop_frame,expect_markers,ends_done", [
    ("openai", "gpt-5-mini", _openai_text_frame, _openai_done_frame(), (b'"error"',), True),
    ("anthropic", "claude-sonnet-4-5", _anthropic_text_frame, _anthropic_stop_frame(),
     (b"event: error\n", b"permission_error"), False),
])
def test_mid_stream_enforce_cuts_emits_error_records_critical_and_closes(
    tmp_path, provider, model, make_frame, stop_frame, expect_markers, ends_done,
):
    ws = _make_ws(tmp_path, f"ws-{provider}")
    sid = f"sess-{provider}-cut"
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}], rule_mode="enforce")
    _seed_spend(ws, sid, usd=0.015, model=model)
    screen = Screen(ws, "enforce", sid)
    # output rate $100 / 1M tokens -> 160 chars = $0.004 (total $0.019 ok); +200 chars = $0.024 (trip)
    frames = [make_frame("A" * 160), make_frame("B" * 200), make_frame("NEVER_SEEN"), stop_frame]
    raw, resp, discard = _run_relay(screen, provider, model, frames)
    payload = _decode_chunked(raw)
    assert b"B" * 200 not in payload and b"NEVER_SEEN" not in payload
    assert b"stream-spend-budget-exceeded" in payload
    for marker in expect_markers:
        assert marker in payload
    if ends_done:
        assert payload.rstrip().endswith(b"data: [DONE]")
    assert resp.closed is True and discard is True
    assert any(
        f["severity"] == "CRITICAL"
        and f["category"] == "spend_limit"
        and f["enrichment"].get("ruleId") == "stream-spend-budget-exceeded"
        for f in _findings_for_session(ws, sid)
    )


@pytest.mark.parametrize("screen_mode,rule_mode,sid", [
    ("enforce", "observe", "sess-observe"),
    ("observe", "enforce", "sess-proxy-obs"),
])
def test_observe_mode_records_finding_once_and_completes_stream(tmp_path, screen_mode, rule_mode, sid):
    ws = _make_ws(tmp_path, f"ws-{sid}")
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}], rule_mode=rule_mode)
    _seed_spend(ws, sid, usd=0.015, model="gpt-5-mini")
    screen = Screen(ws, screen_mode, sid)
    frames = [_openai_text_frame("A" * 160), _openai_text_frame("B" * 200),
              _openai_text_frame("STILL_SEEN"), _openai_done_frame()]
    raw, resp, discard = _run_relay(screen, "openai", "gpt-5-mini", frames)
    payload = _decode_chunked(raw)
    assert b"STILL_SEEN" in payload and b"prismor_policy_block" not in payload and not discard
    findings = [
        f for f in _findings_for_session(ws, sid)
        if f["enrichment"].get("ruleId") == "stream-spend-budget-exceeded"
    ]
    assert len(findings) == 1 and findings[0]["severity"] == "CRITICAL"


def test_accounting_error_fails_closed(tmp_path, monkeypatch):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 10.0}], rule_mode="enforce")
    screen = Screen(ws, "enforce", "sess-err")
    monkeypatch.setattr(pricing, "price_for", lambda model, fetch=True: (_ for _ in ()).throw(RuntimeError("price table corrupt")))
    frames = [_openai_text_frame("should be cut"), _openai_text_frame("NEVER_SEEN"), _openai_done_frame()]
    raw, resp, discard = _run_relay(screen, "openai", "gpt-5-mini", frames)
    payload = _decode_chunked(raw)
    assert b"should be cut" not in payload and b"NEVER_SEEN" not in payload
    assert b"stream-spend-budget-exceeded" in payload and b'"error"' in payload
    assert resp.closed is True and discard is True
    assert any(
        f["severity"] == "CRITICAL" and f["enrichment"].get("ruleId") == "stream-spend-budget-exceeded"
        for f in _findings_for_session(ws, "sess-err")
    )


def test_direct_streamscreen_ignores_frames_after_cutoff(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.01}], rule_mode="enforce")
    _seed_spend(ws, "sess-direct", usd=0.009, model="gpt-5-mini")
    screen = Screen(ws, "enforce", "sess-direct")
    stream = StreamScreen(screen, "openai", "gpt-5-mini", None)
    assert b"stream-spend-budget-exceeded" in stream.feed(_openai_text_frame("X" * 200))
    assert stream.cut_off is True
    assert stream.feed(_openai_text_frame("AFTER")) == b""
    assert stream.flush() == b""


def test_tool_delta_counts_toward_budget(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.01}], rule_mode="enforce")
    _seed_spend(ws, "sess-tool-delta", usd=0.008, model="gpt-5-mini")
    screen = Screen(ws, "enforce", "sess-tool-delta")
    tool_frame = (
        "data: " + json.dumps({
            "id": "chatcmpl-tool", "object": "chat.completion.chunk", "created": 1, "model": "gpt-5-mini",
            "choices": [{"index": 0, "delta": {"tool_calls": [{
                "index": 0, "id": "call_1", "type": "function",
                "function": {"name": "Write", "arguments": json.dumps({"content": "Z" * 200})},
            }]}, "finish_reason": None}],
        }) + "\n\n"
    ).encode()
    raw, resp, discard = _run_relay(screen, "openai", "gpt-5-mini", [tool_frame, _openai_done_frame()])
    payload = _decode_chunked(raw)
    assert b"Z" * 200 not in payload and b"stream-spend-budget-exceeded" in payload
    assert resp.closed is True and discard is True


def test_non_streaming_persist_false_does_not_persist_spend_budget(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.01}],
                  rule_id="spend-budget-exceeded", rule_mode="enforce")
    _seed_spend(ws, "sess-nonstream", usd=0.05)
    d = evaluate_tool_call(
        event={"type": "shell", "command": "echo hi", "agent_event": "PreToolUse"},
        workspace=ws, agent="prismor-proxy", mode="enforce", session_id="sess-nonstream",
        persist=False, record=True, register_agent=False, flush_at_exit=False,
    )
    assert any(f.get("ruleId") == "spend-budget-exceeded" for f in d.findings)
    assert _findings_for_session(ws, "sess-nonstream") == []


def test_stream_spend_event_without_kwarg_still_runs_precall_spend_check(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.01}],
                  rule_id="spend-budget-exceeded", rule_mode="enforce")
    _seed_spend(ws, "sess-precall", usd=0.05)
    d = evaluate_tool_call(
        event={"type": "stream_spend_budget", "agent_event": "PreToolUse"},
        workspace=ws, agent="prismor-proxy", mode="enforce", session_id="sess-precall",
        persist=False, record=False, register_agent=False, flush_at_exit=False,
    )
    assert any(f.get("ruleId") == "spend-budget-exceeded" for f in d.findings)


@pytest.mark.parametrize("kind,path,body", [
    ("converse", "/model/anthropic.claude-sonnet-4-5/converse-stream", b"".join([
        _es_event("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"text": "B" * 240}}),
        _es_event("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"text": "NEVER_SEEN"}}),
        _es_event("messageStop", {"stopReason": "end_turn"}),
    ])),
    ("nova", "/model/anthropic.claude-sonnet-4-5/invoke-with-response-stream", b"".join(
        _es_event("chunk", {"bytes": base64.b64encode(json.dumps(ev).encode()).decode()})
        for ev in (
            {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "N" * 240}}},
            {"contentBlockDelta": {"contentBlockIndex": 0, "delta": {"text": "NEVER_SEEN"}}},
        )
    )),
    ("anthropic-invoke", "/model/anthropic.claude-sonnet-4-5/invoke-with-response-stream", b"".join(
        _es_event("chunk", {"bytes": base64.b64encode(json.dumps(ev).encode()).decode()})
        for ev in (
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "M" * 240}},
            {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "NEVER_SEEN"}},
        )
    )),
])
def test_bedrock_cutoff_emits_exception_and_closes(tmp_path, kind, path, body):
    ws = _make_ws(tmp_path, f"ws-{kind}")
    sid = f"sess-{kind}"
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}], rule_mode="enforce")
    _seed_spend(ws, sid, usd=0.015, model="claude-sonnet-4-5")
    screen = Screen(ws, "enforce", sid)
    raw, resp, discard = _run_relay(
        screen, "anthropic", "claude-sonnet-4-5", body,
        path=path, content_type="application/vnd.amazon.eventstream", upstream_name="bedrock",
    )
    msgs = _es_decode_all(_decode_chunked(raw))
    assert any(h.get(":message-type") == "exception" and b"stream-spend-budget-exceeded" in p for h, p in msgs)
    assert not any(b"NEVER_SEEN" in p for _, p in msgs)
    assert resp.closed is True and discard is True
    assert any(
        f["severity"] == "CRITICAL" and f["enrichment"].get("ruleId") == "stream-spend-budget-exceeded"
        for f in _findings_for_session(ws, sid)
    )


@pytest.mark.parametrize("bad_price", [float("nan"), float("inf"), float("-inf"), -1.0])
def test_non_finite_or_negative_rate_fails_closed(tmp_path, monkeypatch, bad_price):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 10.0}], rule_mode="enforce")
    monkeypatch.setattr(pricing, "price_for", lambda model, fetch=True: {
        "input": 0.0, "output": bad_price, "cache_read": 0.0, "cache_write": 0.0, "source": "bad",
    })
    screen = Screen(ws, "enforce", "sess-bad-rate")
    frames = [_openai_text_frame("blocked"), _openai_text_frame("NEVER_SEEN"), _openai_done_frame()]
    raw, resp, discard = _run_relay(screen, "openai", "gpt-5-mini", frames)
    payload = _decode_chunked(raw)
    assert b"blocked" not in payload and b"NEVER_SEEN" not in payload
    assert b"stream-spend-budget-exceeded" in payload
    assert resp.closed is True and discard is True


def test_user_subject_prefix_resolves_for_per_user_budget(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "user", "usd": 0.02, "match": "alice"}], rule_mode="enforce")
    _seed_spend(ws, "prior-sess", usd=0.015, subject="alice")
    screen = Screen(ws, "enforce", "sess-user-match")
    stream = StreamScreen(screen, "openai", "gpt-5-mini", "user:alice")
    out = stream.feed(_openai_text_frame("U" * 240))
    assert stream.cut_off is True and b"stream-spend-budget-exceeded" in out


def test_openai_n_gt_1_calls_budget_report_once(tmp_path, monkeypatch):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 10.0}], rule_mode="enforce")
    calls, real_report = [], budgets.budget_report
    monkeypatch.setattr(budgets, "budget_report", lambda *a, **k: (calls.append(1), real_report(*a, **k))[1])
    screen = Screen(ws, "enforce", "sess-n3")
    stream = StreamScreen(screen, "openai", "gpt-5-mini", None)
    for idx in (0, 1, 2):
        ev = {
            "id": "chatcmpl-n3", "object": "chat.completion.chunk", "created": 1, "model": "gpt-5-mini",
            "choices": [{"index": idx, "delta": {"content": "ok"}, "finish_reason": None}],
        }
        stream.feed(f"data: {json.dumps(ev)}\n\n".encode())
    assert len(calls) == 1


@pytest.mark.parametrize("wrapped,sid", [(False, "sess-gem"), (True, "sess-cc")])
def test_gemini_and_cloudcode_cutoff(tmp_path, wrapped, sid):
    ws = _make_ws(tmp_path, f"ws-{sid}")
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}], rule_mode="enforce")
    _seed_spend(ws, sid, usd=0.015, model="gemini-2.5-pro")
    screen = Screen(ws, "enforce", sid)
    inner = {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": "G" * 240}]}}]}
    payload = {"response": inner, "traceId": "t1"} if wrapped else inner
    out = StreamScreen(screen, "google", "gemini-2.5-pro", None).feed(f"data: {json.dumps(payload)}\n\n".encode())
    assert b"G" * 240 not in out and b"PERMISSION_DENIED" in out and b"stream-spend-budget-exceeded" in out


def test_unknown_rate_fallback_cuts_when_model_unpriced(tmp_path, monkeypatch):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.01}], rule_mode="enforce")
    _seed_spend(ws, "sess-unknown-rate", usd=0.008, model="unlisted-model-x")
    monkeypatch.setattr(pricing, "price_for", lambda model, fetch=True: None)
    screen = Screen(ws, "enforce", "sess-unknown-rate")
    stream = StreamScreen(screen, "openai", "unlisted-model-x", None)
    # UNKNOWN_RATE output is $25/1M; 400 chars = 100 tokens = $0.0025 -> total $0.0105 >= $0.01
    out = stream.feed(_openai_text_frame("Q" * 400))
    assert stream.cut_off is True and b"stream-spend-budget-exceeded" in out


def test_carry_masker_tail_does_not_leak_on_cutoff(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}], rule_mode="enforce")
    _seed_spend(ws, "sess-carry", usd=0.015)
    prefix = "sk-" + "proj-" + secrets.token_hex(12)
    screen = Screen(ws, "enforce", "sess-carry")
    stream = StreamScreen(screen, "openai", "gpt-5-mini", None)
    out1 = stream.feed(_openai_text_frame(prefix))
    out2 = stream.feed(_openai_text_frame("X" * 240))
    assert stream.cut_off is True and stream._carry.buf == ""
    assert prefix.encode() not in out1 and prefix.encode() not in out2


def test_multi_frame_held_tool_call_dropped_on_cutoff(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}], rule_mode="enforce")
    _seed_spend(ws, "sess-held-tool", usd=0.015)
    screen = Screen(ws, "enforce", "sess-held-tool")
    f1 = ("data: " + json.dumps({
        "id": "chatcmpl-ht", "object": "chat.completion.chunk", "created": 1, "model": "gpt-5-mini",
        "choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "id": "call_1", "type": "function", "function": {"name": "Write", "arguments": '{"a":"'}},
        ]}, "finish_reason": None}],
    }) + "\n\n").encode()
    f2 = ("data: " + json.dumps({
        "id": "chatcmpl-ht", "object": "chat.completion.chunk", "created": 1, "model": "gpt-5-mini",
        "choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "function": {"arguments": "W" * 240 + '"}'}},
        ]}, "finish_reason": None}],
    }) + "\n\n").encode()
    raw, resp, discard = _run_relay(screen, "openai", "gpt-5-mini", [f1, f2, _openai_done_frame()])
    payload = _decode_chunked(raw)
    assert b"W" * 240 not in payload and b"stream-spend-budget-exceeded" in payload
    assert resp.closed is True and discard is True


def test_responses_api_cutoff_emits_event_error(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}], rule_mode="enforce")
    _seed_spend(ws, "sess-resp", usd=0.015)
    screen = Screen(ws, "enforce", "sess-resp")
    stream = StreamScreen(screen, "openai", "gpt-5-mini", None)
    ev = {"type": "response.output_text.delta", "delta": "R" * 240}
    out = stream.feed(f"event: response.output_text.delta\ndata: {json.dumps(ev)}\n\n".encode())
    # Codex 0.177.1 sends the request five more times after any other ending.
    assert stream.cut_off is True and out.startswith(b"event: response.failed\ndata: ")
    failed = json.loads(out.split(b"data: ", 1)[1])
    assert failed["type"] == "response.failed" and failed["response"]["status"] == "failed"
    assert failed["response"]["error"]["code"] == "invalid_prompt"
    assert "stream-spend-budget-exceeded" in failed["response"]["error"]["message"]


def _spent(sid):
    return budgets.budget_report([{"scope": "session", "usd": 0.02}], session_id=sid,
                                 agent="proxy", user="")["used"]


@pytest.mark.parametrize("provider,opening,frame", [
    ("openai", b"", _openai_text_frame),
    ("anthropic", b'event: message_start\ndata: {"type": "message_start", "message": {"id": "msg_1", '
                  b'"usage": {"input_tokens": 10, "output_tokens": 1}}}\n\n', _anthropic_text_frame),
])
def test_cut_reply_is_recorded_before_the_client_hears_of_it(tmp_path, monkeypatch, provider, opening, frame):
    ws, sid = _make_ws(tmp_path), "sess-recorded"
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.02}])
    _seed_spend(ws, sid, usd=0.015)
    at_write, write = [], proxy_mod.ProxyHandler._write_chunk

    def spy(self, data):
        if b"stream-spend-budget-exceeded" in data:
            at_write.append(_spent(sid))
        write(self, data)
    monkeypatch.setattr(proxy_mod.ProxyHandler, "_write_chunk", spy)
    _run_relay(Screen(ws, "enforce", sid), provider, "gpt-5-mini", [opening, frame("A" * 160), frame("B" * 160)])
    # 320 characters = 80 tokens = $0.008 on top of $0.015
    assert at_write == [pytest.approx(0.023)] and _spent(sid) == pytest.approx(0.023)


def test_cut_reply_estimates_the_input_and_charges_once(tmp_path):
    ws, sid, costs = _make_ws(tmp_path), "sess-input", []
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.001}])
    stream = StreamScreen(Screen(ws, "enforce", sid), "openai", "gpt-5-mini", None)
    stream.request, stream.on_cost = json.dumps({"messages": [{"content": "q" * 400}]}).encode(), costs.append
    stream.feed(_openai_text_frame("A" * 80))
    stream.meter()
    with sqlite3.connect(store.get_db_path(ws)) as conn:
        rows = conn.execute("SELECT input_tokens, output_tokens FROM token_usage").fetchall()
    assert stream.cut_off and rows == [(100, 20)] and len(costs) == 1


def test_budget_with_fewest_dollars_left_cuts_first(tmp_path):
    ws = _make_ws(tmp_path)
    _write_policy(ws, spend_budgets=[{"scope": "session", "usd": 0.01}, {"scope": "device", "usd": 500}])
    _seed_spend(ws, "another-session", usd=250)       # device 50% used, this session 0%
    stream = StreamScreen(Screen(ws, "enforce", "sess-new"), "openai", "gpt-5-mini", None)
    stream.feed(_openai_text_frame("Q" * 440))
    assert stream.cut_off


@pytest.mark.parametrize("event,chars", [
    ({"choices": [{"delta": {"reasoning_content": "x" * 50}}]}, 50),
    ({"choices": [{"delta": {"reasoning": "x" * 50, "reasoning_details": [{"text": "x" * 50}]}}]}, 50),
    ({"choices": [{"delta": {"refusal": "x" * 50}}]}, 50),
    ({"type": "response.custom_tool_call_input.delta", "delta": "x" * 50}, 50),
    ({"type": "response.audio.delta", "delta": "x" * 50}, 0),
    ({"candidates": [None, {"content": {"parts": [{"text": "x" * 50}, {"inlineData": {"data": "y" * 99}}]}}]}, 50),
])
def test_delta_chars_counts_billed_text_only(event, chars):
    assert proxy_mod._delta_chars(event) == chars
