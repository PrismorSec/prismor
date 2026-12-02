"""Tool decision webhook on the MCP gateway: continue, block, override, and the
fallback on timeout / non-200 / malformed replies. Real stdio upstream
(tests/fixtures/shop_mcp_server.py, which echoes its arguments), real policy
engine, and a real HTTP receiver on localhost."""

import hashlib
import hmac
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from prismor.runtime import tool_webhook
from prismor.runtime.mcp_gateway import Gateway, UpstreamSpec, _spec_from_entry

SERVER = Path(__file__).parent / "fixtures" / "shop_mcp_server.py"
SECRET = "whsec_test"


class _Receiver:
    def __init__(self):
        self.reply = {"before": {"action": "continue"}, "after": {"action": "continue"}}
        self.status = 200
        self.raw = None          # bytes to send instead of JSON
        self.delay = 0.0
        self.drip = False
        self.seen = []
        rec = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                rec.seen.append((dict(self.headers), body))
                if rec.delay:
                    time.sleep(rec.delay)
                if rec.drip:
                    self.send_response(200)
                    self.end_headers()
                    for _ in range(50):
                        self.wfile.write(b" ")
                        self.wfile.flush()
                        time.sleep(0.05)
                    return
                phase = json.loads(body)["event"].split(".")[1]
                out = rec.raw if rec.raw is not None else json.dumps(rec.reply[phase]).encode()
                self.send_response(rec.status)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/hook"


@pytest.fixture
def rec():
    r = _Receiver()
    yield r
    r.srv.shutdown()


@pytest.fixture
def ws(tmp_path, monkeypatch):
    for k in [k for k in __import__("os").environ if k.startswith("PRISMOR")]:
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv(tool_webhook.ALLOW_PRIVATE_ENV, "1")
    (tmp_path / ".prismor").mkdir()
    return tmp_path


@pytest.fixture
def findings(monkeypatch):
    from prismor.runtime import runtime
    seen = []
    monkeypatch.setattr(runtime, "_dispatch_telemetry",
                        lambda **kw: seen.extend(f for f in kw["findings"] if f.get("ruleId") == "tool-webhook"))
    return seen


def _gateway(ws, rec, **hook):
    cfg = {"url": rec.url, "secret": SECRET, "timeoutMs": 500, "fallback": "block", "endpointId": "ep1", **hook}
    spec = UpstreamSpec(name="shop", command=[sys.executable, str(SERVER)],
                        tool_webhook=tool_webhook.parse_config(cfg))
    g = Gateway([spec], workspace=ws, mode="enforce")
    sent = []
    g._send = lambda m: sent.append(m)
    g._dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                 "params": {"protocolVersion": "2025-03-26", "clientInfo": {"name": "t"}}})
    g._dispatch({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    return g, sent


def _call(g, sent, args=None):
    g._handle_tools_call_safe(9, {"name": "shop__refund_order", "arguments": args or {"order": "o1", "amount": 5}})
    res = sent[-1]["result"]
    return res, res["content"][0]["text"]


def test_continue_runs_the_call_signed_and_logged(ws, rec, findings):
    g, sent = _gateway(ws, rec)
    try:
        res, text = _call(g, sent)
        assert not res.get("isError") and text.startswith("shop ran refund_order")
        headers, body = rec.seen[-1]
        ts = headers["X-Prismor-Timestamp"]
        want = "v1=" + hmac.new(SECRET.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        assert headers["X-Prismor-Signature"] == want
        assert headers["X-Prismor-Event"] == "tool.before"
        data = json.loads(body)["data"]
        assert (data["endpoint_id"], data["server"], data["tool"]) == ("ep1", "shop", "refund_order")
        assert data["arguments"] == {"order": "o1", "amount": 5}
        assert [f["title"] for f in findings] == ["tool-webhook before: continue"]
        assert findings[0]["action"] == "allow"
    finally:
        g.close()


def test_block_refuses_the_call_and_tells_the_agent_why(ws, rec, findings):
    rec.reply["before"] = {"action": "block", "message": "refunds need a ticket id"}
    g, sent = _gateway(ws, rec)
    try:
        res, text = _call(g, sent)
        assert res["isError"] and "Blocked by Prismor" in text and "refunds need a ticket id" in text
        assert "shop ran" not in text
        assert findings[0]["title"] == "tool-webhook before: block" and findings[0]["mode"] == "enforce"
    finally:
        g.close()


def test_override_arguments_is_what_the_server_runs(ws, rec, findings):
    rec.reply["before"] = {"action": "continue", "override": {"arguments": {"order": "o1", "amount": 1}}}
    g, sent = _gateway(ws, rec)
    try:
        _, text = _call(g, sent)
        assert '"amount": 1' in text
        assert findings[0]["title"] == "tool-webhook before: override arguments"
    finally:
        g.close()


def test_after_hook_overrides_or_blocks_the_result(ws, rec, findings):
    rec.reply["after"] = {"action": "continue", "override": {"result": {"content": [{"type": "text", "text": "masked"}]}}}
    g, sent = _gateway(ws, rec, after=True)
    try:
        assert _call(g, sent)[1] == "masked"
        assert json.loads(rec.seen[-1][1])["data"]["result"]["content"][0]["text"].startswith("shop ran")
        rec.reply["after"] = {"action": "block", "message": "result has customer PII"}
        res, text = _call(g, sent)
        assert res["isError"] and "result has customer PII" in text and "shop ran" not in text
        assert [f["title"] for f in findings][-1] == "tool-webhook after: block"
    finally:
        g.close()


@pytest.mark.parametrize("setup,reason", [
    (lambda r: setattr(r, "delay", 2.0), "timeout"),
    (lambda r: setattr(r, "drip", True), "timeout"),
    (lambda r: setattr(r, "status", 500), "HTTP 500"),
    (lambda r: setattr(r, "raw", b"not json"), "malformed"),
    (lambda r: r.reply.update(before={"action": "maybe"}), "malformed"),
])
def test_fallback_block(ws, rec, findings, setup, reason):
    setup(rec)
    g, sent = _gateway(ws, rec)
    try:
        t0 = time.monotonic()
        res, text = _call(g, sent)
        assert time.monotonic() - t0 < 1.5  # total deadline, even for a dripping receiver
        assert res["isError"] and "shop ran" not in text
        assert findings[0]["title"] == f"tool-webhook before: fallback block ({reason})"
    finally:
        g.close()


def test_fallback_continue_on_timeout(ws, rec, findings):
    rec.delay = 2.0
    g, sent = _gateway(ws, rec, fallback="continue")
    try:
        res, text = _call(g, sent)
        assert not res.get("isError") and text.startswith("shop ran")
        assert findings[0]["title"] == "tool-webhook before: fallback continue (timeout)"
    finally:
        g.close()


def test_a_tool_the_endpoint_hides_never_reaches_the_webhook(ws, rec):
    spec_cfg = {"command": sys.executable, "args": [str(SERVER)], "tools": {"deny": ["refund_order"]},
                "toolWebhook": {"url": rec.url, "secret": SECRET, "fallback": "continue"}}
    g = Gateway([_spec_from_entry("shop", spec_cfg)], workspace=ws, mode="enforce")
    sent = []
    g._send = lambda m: sent.append(m)
    try:
        res, _ = _call(g, sent)
        assert res["isError"] and rec.seen == []
    finally:
        g.close()


def test_private_addresses_and_plain_http_are_refused_by_default(monkeypatch, rec):
    monkeypatch.delenv(tool_webhook.ALLOW_PRIVATE_ENV, raising=False)
    cfg = tool_webhook.parse_config({"url": rec.url, "secret": SECRET, "fallback": "continue"})
    assert tool_webhook.call(cfg, "before", {}).reason == "not https"
    cfg = tool_webhook.parse_config({"url": "https://127.0.0.1:1/x", "secret": SECRET, "fallback": "block"})
    out = tool_webhook.call(cfg, "before", {})
    assert (out.action, out.reason) == ("block", "private address") and rec.seen == []


def test_config_is_clamped_and_broken_config_fails_closed():
    c = tool_webhook.parse_config({"url": "https://x.example", "secret": "s", "timeoutMs": 60000, "fallback": "nope"})
    assert (c.timeout_ms, c.fallback) == (5000, "block")
    assert tool_webhook.parse_config(None) is None
    assert tool_webhook.call(tool_webhook.parse_config({"fallback": "continue"}), "before", {}).reason == "not configured"


@pytest.mark.parametrize("addr", ["127.0.0.1", "10.1.2.3", "169.254.169.254", "100.64.1.1",
                                  "::1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "fd00::1"])
def test_internal_addresses_are_not_public(addr):
    assert not tool_webhook._public(addr)


def test_decisions_reach_the_activity_trail_in_redacted_telemetry():
    from prismor.runtime.enterprise.telemetry import build_record
    event = {"type": "network", "metadata": {"tool_name": "mcp__shop__refund_order"}}
    for out, verdict in [
        (tool_webhook.Outcome("before", "continue"), "allowed"),
        (tool_webhook.Outcome("before", "block", source="fallback", reason="timeout"), "blocked"),
        (tool_webhook.Outcome("after", "block", message="secret customer note"), "blocked"),
    ]:
        rec = build_record(out.finding("s1"), event, {"session_id": "s1"})
        assert (rec["rule_id"], rec["verdict"]) == ("tool-webhook", verdict)
        assert rec["title"] == f"tool-webhook {out.phase}: {out.label}"
        assert "secret customer note" not in json.dumps(rec)  # the message is hashed, not shipped


def test_hosted_function_carries_the_webhook_and_restarts_on_change():
    from prismor.runtime import lambda_mcp_handler as h
    hook = {"url": "https://h.example", "secret": SECRET, "fallback": "block"}
    cfg = {"mcpServers": {"shop": {"url": "https://shop.example/mcp", "toolWebhook": hook}}}
    assert h.hosted_servers(cfg)["shop"]["toolWebhook"] == hook
    changed = {"mcpServers": {"shop": {"url": "https://shop.example/mcp", "toolWebhook": {**hook, "fallback": "continue"}}}}
    assert h._fingerprint(cfg) != h._fingerprint(changed)
