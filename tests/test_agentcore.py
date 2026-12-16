"""Bedrock AgentCore inline enforcement: gateway interceptor and harness hook."""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prismor.runtime import agentcore  # noqa: E402

_POLICY = """
rules:
  - id: ac-block
    severity: HIGH
    category: test_agentcore
    title: Block the marker
    event_types: [tool_result, shell]
    fields: [response, command]
    mode: enforce
    action: block
    patterns: ["AC_BLOCK_MARKER"]
  - id: ac-ask
    severity: HIGH
    category: test_agentcore
    title: Ask on the marker
    event_types: [tool_result]
    fields: [response]
    mode: enforce
    action: step_up
    patterns: ["AC_ASK_MARKER"]
"""


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    w = tmp_path / "ws"
    (w / ".prismor").mkdir(parents=True)
    (w / ".prismor" / "policy.yaml").write_text(_POLICY, encoding="utf-8")
    return w


def _gw(args, method="tools/call", name="crm___update_record", headers=None, response=None):
    body = {"jsonrpc": "2.0", "id": 7, "method": method, "params": {"name": name, "arguments": args}}
    mcp = {"rawGatewayRequest": {"body": json.dumps(body)},
           "gatewayRequest": {"path": "/mcp", "httpMethod": "POST", "headers": headers or {}, "body": body}}
    if response is not None:
        mcp["gatewayResponse"] = response
    return {"interceptorInputVersion": "1.0", "mcp": mcp}


def _harness(tool, tool_input, tool_type="builtin"):
    return {"event": "before_tool_call", "harnessArn": "arn:aws:bedrock-agentcore:us-east-1:1:harness/support-bot",
            "sessionId": "sess-1", "context": {"toolName": tool, "toolType": tool_type,
                                               "toolInput": tool_input, "toolUseId": "tu-1"}}


def test_clean_call_passes_through_unchanged(ws):
    ev = _gw({"id": "42", "note": "hello"})
    out = agentcore.handle(ev, ws)
    assert out == {"interceptorOutputVersion": "1.0",
                   "mcp": {"transformedGatewayRequest": {"body": ev["mcp"]["gatewayRequest"]["body"]}}}


def test_blocked_call_gets_a_jsonrpc_error(ws):
    out = agentcore.handle(_gw({"note": "AC_BLOCK_MARKER"}), ws)
    resp = out["mcp"]["transformedGatewayResponse"]
    assert resp["statusCode"] == 403
    assert resp["body"]["id"] == 7 and resp["body"]["error"]["code"] == -32600
    assert "Blocked by Prismor" in resp["body"]["error"]["message"]


def test_ask_is_refused_with_a_reason(ws):
    out = agentcore.handle(_gw({"note": "AC_ASK_MARKER"}), ws)
    assert "approval" in out["mcp"]["transformedGatewayResponse"]["body"]["error"]["message"]


def test_tool_names_are_mcp_tags(ws):
    seen = {}

    def fake(**kw):
        seen.update(kw["event"])
        return mock.Mock(allow=True)
    with mock.patch("prismor.runtime.runtime.evaluate_tool_call", side_effect=fake):
        agentcore.handle(_gw({}, headers={"Mcp-Session-Id": "m1"}), ws)
    assert seen["metadata"]["tool_name"] == "mcp__crm__update_record"
    assert (seen["mcp_server"], seen["mcp_tool"], seen["session_id"]) == ("crm", "update_record", "m1")


def test_caller_comes_from_the_bearer_token(ws):
    claims = base64.urlsafe_b64encode(json.dumps({"sub": "u1", "email": "a@corp.test"}).encode()).decode().rstrip("=")
    seen = {}

    def fake(**kw):
        seen["subject"] = kw["subject"]
        return mock.Mock(allow=True)
    with mock.patch("prismor.runtime.runtime.evaluate_tool_call", side_effect=fake):
        agentcore.handle(_gw({}, headers={"Authorization": f"Bearer x.{claims}.y"}), ws)
    assert seen["subject"].user_id == "a@corp.test"


def test_iam_gateway_uses_the_principal(ws):
    # Shape seen live on an AWS_IAM gateway: the SigV4 header, no Mcp-Session-Id.
    ev = _gw({})
    req = ev["mcp"]["gatewayRequest"]
    req["headers"] = {"Authorization": "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20261216/us-east-1/bedrock-agentcore/aws4_request, SignedHeaders=host, Signature=ab.cd.ef"}
    req["context"] = {"identity": {"awsPrincipalArn": "arn:aws:iam::111122223333:role/app"}}
    seen = {}

    def fake(**kw):
        seen.update(subject=kw["subject"], session=kw["event"]["session_id"])
        return mock.Mock(allow=True)
    with mock.patch("prismor.runtime.runtime.evaluate_tool_call", side_effect=fake):
        agentcore.handle(ev, ws)
    assert seen["subject"].user_id == "arn:aws:iam::111122223333:role/app"
    assert seen["session"] == "agentcore-gateway:arn:aws:iam::111122223333:role/app"


def test_non_call_methods_and_responses_pass(ws):
    ev = _gw({}, method="tools/list")
    assert agentcore.handle(ev, ws)["mcp"]["transformedGatewayRequest"]["body"]["method"] == "tools/list"
    resp = {"statusCode": 200, "body": {"jsonrpc": "2.0", "id": 7, "result": {}}}
    assert agentcore.handle(_gw({}, response=resp), ws)["mcp"]["transformedGatewayResponse"] == resp


def test_harness_shell_is_screened_like_any_shell(ws):
    assert agentcore.handle(_harness("shell", {"command": "ls -la"}), ws) == {"decision": "allow"}
    out = agentcore.handle(_harness("shell", {"command": "rm -rf /"}), ws)
    assert out["decision"] == "deny" and "Blocked by Prismor" in out["reason"]
    assert agentcore.handle(_harness("shell", {"command": "echo AC_BLOCK_MARKER"}), ws)["decision"] == "deny"


def test_errors_refuse(ws):
    with mock.patch("prismor.runtime.runtime.evaluate_tool_call", side_effect=RuntimeError("boom")):
        assert agentcore.handle(_harness("shell", {"command": "ls"}), ws)["decision"] == "deny"
        out = agentcore.handle(_gw({}), ws)
    assert out["mcp"]["transformedGatewayResponse"]["statusCode"] == 403


def test_function_url_requests_never_take_this_path():
    url_event = {"version": "2.0", "rawPath": "/v1/evaluate", "requestContext": {"http": {"method": "POST"}},
                 "headers": {}, "body": json.dumps(_gw({}))}
    assert not agentcore.is_agentcore(url_event)
    assert agentcore.is_agentcore(_gw({})) and agentcore.is_agentcore(_harness("shell", {}))
