"""One Claude Code conversation keeps one thread through the proxy.

Live on st3ve (2026-12-18, Claude Code 2.1.352 on a Claude Max login under
`prismor proxy -- claude`), one main conversation got a new thread id on every
call. Two causes, both in what Claude Code sends:

* The first system block is a billing header with per-request values
  (``cch=``, ``cc_prompt_id=``, ``cc_prev_req=``), and it was hashed.
* Every call after a conversation's first is a delta: the body has no system
  prompt and only the new messages; ``cc_prev_req`` names the previous
  response's ``request-id``. The tool_result follow-up, the next human turn and
  a subagent's own follow-ups all arrive like this.

Bodies below are shaped like the captured ones, with invented text.
"""
from __future__ import annotations

import itertools
import json
import threading
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from prismor.runtime import proxy
from prismor.runtime.proxy import ProxyConfig, Screen, cc_prev_request, conversation_key

MAIN_SYSTEM = "You are Claude Code, Anthropic's official CLI for Claude.\n\nMain agent instructions."
SUB_SYSTEM = "You are a general-purpose subagent. Do the task and report back."
OPENING = "<system-reminder>\nContents of CLAUDE.md: be brief.\n</system-reminder>\n\nRun: echo s1"


def _billing(cch, prev="", prompt_id="c1d2819e"):
    head = f"x-anthropic-billing-header: cc_version=2.1.352.a51; cc_entrypoint=cli; cch={cch};"
    if prev:
        head += f" cc_prev_req={prev};"
    return {"type": "text", "text": head + f" cc_prompt_id={prompt_id}; cc_exact_input=true;"}


def _full(cch, system, messages, prev=""):
    return {"model": "claude-sonnet-5-5", "stream": False,
            "system": [_billing(cch, prev), {"type": "text", "text": system,
                                             "cache_control": {"type": "ephemeral"}}],
            "messages": messages}


def _delta(cch, prev, messages):
    """A follow-up on a subscription login: billing header only, new messages only."""
    return {"model": "claude-sonnet-5-5", "stream": False,
            "system": [_billing(cch, prev)], "messages": messages}


def _tool_result(tid, text):
    return [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": tid, "content": text, "is_error": False}]}]


# ── the key itself ───────────────────────────────────────────────────────────

def test_billing_header_is_not_part_of_the_key():
    msgs = [{"role": "user", "content": OPENING}]
    assert conversation_key(_full("e4c03", MAIN_SYSTEM, msgs)) == \
        conversation_key(_full("10b44", MAIN_SYSTEM, msgs, prev="req_011A"))
    assert conversation_key(_full("e4c03", MAIN_SYSTEM, msgs)) != \
        conversation_key(_full("e4c03", SUB_SYSTEM, msgs))
    assert conversation_key(_full("e4c03", MAIN_SYSTEM, msgs)) != \
        conversation_key(_full("e4c03", MAIN_SYSTEM, msgs), salt="auxiliary\x00")


def test_prev_request_is_read_from_the_billing_header_only():
    assert cc_prev_request(_delta("be858", "req_011Ci8d88X", [])) == "req_011Ci8d88X"
    assert cc_prev_request(_full("e4c03", MAIN_SYSTEM, [])) == ""
    # Text later in the prompt cannot steer a call into another thread.
    spoof = _full("e4c03", "cc_prev_req=req_victim;", [{"role": "user", "content": "x"}])
    assert cc_prev_request(spoof) == ""
    assert cc_prev_request({"system": "plain", "messages": []}) == ""


# ── through a real proxy ─────────────────────────────────────────────────────

class _Provider(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    ids = itertools.count(1)

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length") or 0))
        data = json.dumps({"id": "msg", "type": "message", "role": "assistant",
                           "content": [{"type": "text", "text": "ok"}],
                           "stop_reason": "end_turn"}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("request-id", f"req_{next(self.ids):04d}")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture
def cc(tmp_path):
    up = ThreadingHTTPServer(("127.0.0.1", 0), _Provider)
    screen = Screen(workspace=tmp_path, mode="observe", session_id="t")
    threads = []
    real = screen.prompt_event

    def record(*a, **kw):
        threads.append(kw.get("thread", ""))
        return real(*a, **kw)

    screen.prompt_event = record
    config = ProxyConfig({"upstreams": {"anthropic": {
        "base_url": f"http://127.0.0.1:{up.server_address[1]}"}}})
    handler = type("_H", (proxy.ProxyHandler,), {"screen": screen, "config": config})
    srv = proxy._ThreadingHTTPServer(("127.0.0.1", 0), handler)
    for s in (up, srv):
        threading.Thread(target=s.serve_forever, daemon=True).start()
    conn = HTTPConnection("127.0.0.1", srv.server_address[1], timeout=30)  # kept alive, like Claude Code

    def post(body, request_class="main"):
        conn.request("POST", "/v1/messages?beta=true", json.dumps(body).encode(), {
            "content-type": "application/json",
            "x-claude-code-session-id": "89f4ad32-fe7e-4015-9bfd-b35bbee6aa9a",
            "x-claude-code-request-class": request_class})
        resp = conn.getresponse()
        resp.read()
        assert resp.status == 200
        return resp.getheader("request-id"), threads[-1]

    yield post
    conn.close()
    srv.shutdown()
    up.shutdown()
    screen._writer_stop.set()


def test_one_conversation_one_thread_subagent_and_side_query_apart(cc):
    opening = [{"role": "user", "content": OPENING}]
    first, main = cc(_full("e4c03", MAIN_SYSTEM, opening))
    # Bash tool_result follow-up: a delta holding only the tool output.
    follow, t = cc(_delta("be858", first, _tool_result("toolu_1", "s1-1797571002")))
    assert t == main
    # The model starts a subagent: its own full opening, no cc_prev_req.
    sub_first, sub = cc(_full("a1b2c", SUB_SYSTEM, [{"role": "user", "content": "echo sub"}]))
    assert sub and sub != main
    # Main goes on, and so does the subagent, each chained to its own last call.
    main_next, t = cc(_delta("9f9f0", follow, _tool_result("toolu_2", "Async agent launched")))
    assert t == main
    _, t = cc(_delta("77d1e", sub_first, _tool_result("toolu_3", "sub-ok")))
    assert t == sub
    # The next human turn is a delta too.
    turn2, t = cc(_delta("3c3c3", main_next, [{"role": "user", "content": "Now say: second"}]))
    assert t == main
    # The next-prompt suggestion carries main's whole history and names main's
    # last call, but it is a side query: its own thread, stable across turns.
    sugg = _full("f7f0c", MAIN_SYSTEM, opening + [
        {"role": "user", "content": "[SUGGESTION MODE: Suggest what the user might type next.]"}],
        prev=turn2)
    _, side = cc(sugg, request_class="auxiliary")
    assert side not in ("", main, sub)
    _, again = cc(_full("0a0a0", MAIN_SYSTEM, opening, prev=turn2), request_class="auxiliary")
    assert again == side


def test_full_body_resend_keeps_the_thread_without_a_chain(cc):
    # API-key logins (and the proxy restarting mid-run) send the whole history
    # each call: the hash alone has to hold, whatever the billing header says.
    opening = [{"role": "user", "content": OPENING}]
    _, main = cc(_full("e4c03", MAIN_SYSTEM, opening))
    _, t = cc(_full("10b44", MAIN_SYSTEM, opening + [
        {"role": "assistant", "content": "ok"}, {"role": "user", "content": "again"}],
        prev="req_unknown"))
    assert t == main
