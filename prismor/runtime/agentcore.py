"""Inline enforcement for agents on Amazon Bedrock AgentCore.

AgentCore invokes a Lambda directly (not over HTTP) at two points:

* Gateway REQUEST interceptor: every MCP ``tools/call`` through the gateway,
  before the target runs. Covers any agent or client using that gateway.
  https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-interceptors-types.html
* Harness ``beforeToolCall`` hook: every tool a managed harness runs, built-ins
  (shell, file edits) included, which the gateway never sees.
  https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/harness-lifecycle-hooks.html

Both are screened by the same ``evaluate_tool_call`` as every other surface.
Anything other than a clean allow is refused (AgentCore has no "ask"), and an
error refuses too: the gateway retries a failed interceptor, so the handler
never lets a call through because it broke.
"""
from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

AGENT_ID = "agentcore"


def is_agentcore(event: Any) -> bool:
    """True for an interceptor or harness-hook invocation. Function URL and API
    Gateway events carry the caller's data only in ``body``, so a remote caller
    cannot make its request look like one of these."""
    if not isinstance(event, dict):
        return False
    if "interceptorInputVersion" in event:
        return True
    ctx = event.get("context")
    return bool(event.get("harnessArn")) and isinstance(ctx, dict) and "toolName" in ctx


def _jwt_subject(headers: Dict[str, Any]) -> str:
    """The caller from the gateway's bearer token. The gateway has already
    verified it (inbound JWT auth); only its claims are read here."""
    auth = next((str(v) for k, v in (headers or {}).items() if str(k).lower() == "authorization"), "")
    if not auth.lower().startswith("bearer "):   # an AWS_IAM gateway passes its SigV4 header here
        return ""
    parts = auth[7:].strip().split(".")
    if len(parts) != 3:
        return ""
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except ValueError:
        return ""
    return str(claims.get("email") or claims.get("sub") or "") if isinstance(claims, dict) else ""


def _base(session_id: str, tool_name: str, surface: str) -> Dict[str, Any]:
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "agent": AGENT_ID,
        "agent_event": "PreToolUse",
        "metadata": {"tool_name": tool_name, "surface": surface},
    }


def _evaluate(event: Dict[str, Any], workspace: Path, agent_name: str, subject: str) -> Optional[str]:
    """Refusal reason, or None to allow."""
    from prismor.runtime.principal import resolve_subject
    from prismor.runtime.runtime import evaluate_tool_call
    decision = evaluate_tool_call(
        event=event, workspace=workspace, agent=AGENT_ID, agent_name=agent_name, mode="enforce",
        session_id=event["session_id"], subject=resolve_subject(subject) if subject else None,
        persist=False,
    )
    if decision.allow:
        return None
    if decision.verdict == "step_up":
        return f"Needs a person's approval, which AgentCore cannot ask for: {decision.reason or 'policy'}"
    return decision.reason or "Blocked by Prismor policy"


def _gateway(event: Dict[str, Any], workspace: Path) -> Dict[str, Any]:
    mcp = event.get("mcp")
    if not isinstance(mcp, dict):
        # ponytail: HTTP, Runtime and inference targets (base64 bodies under
        # "http") pass unscreened; MCP targets are the documented surface.
        return {"interceptorOutputVersion": "1.0", "http": {}}
    if mcp.get("gatewayResponse") is not None:   # RESPONSE point: pass it on unchanged
        return {"interceptorOutputVersion": "1.0",
                "mcp": {"transformedGatewayResponse": mcp["gatewayResponse"]}}
    req = mcp.get("gatewayRequest") or {}
    body = req.get("body") if isinstance(req.get("body"), dict) else {}
    passthrough = {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayRequest": {"body": body}}}
    if body.get("method") != "tools/call":
        return passthrough
    params = body.get("params") or {}
    name = str(params.get("name") or "")
    target, _, tool = name.partition("___")
    if not tool:
        target, tool = "gateway", name
    headers = req.get("headers") or {}
    session = next((str(v) for k, v in headers.items() if str(k).lower() == "mcp-session-id"), "")
    identity = ((req.get("context") or {}).get("identity") or {}).get("awsPrincipalArn") or ""
    subject = _jwt_subject(headers) or str(identity)
    # Gateways without MCP sessions send no Mcp-Session-Id: keep each caller's
    # calls together rather than every caller in one session.
    ev = {**_base(session or f"agentcore-gateway:{subject or 'anonymous'}", f"mcp__{target}__{tool}",
                  "agentcore-gateway"),
          "type": "tool_result", "mcp_server": target, "mcp_tool": tool,
          "response": json.dumps(params.get("arguments") or {}, default=str)}
    reason = _evaluate(ev, workspace, os.environ.get("PRISMOR_AGENTCORE_NAME", "AgentCore gateway"), subject)
    if reason is None:
        return passthrough
    return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": {
        "statusCode": 403,
        "body": {"jsonrpc": "2.0", "id": body.get("id"),
                 "error": {"code": -32600, "message": f"Blocked by Prismor: {reason}"}},
    }}}


def _harness(event: Dict[str, Any], workspace: Path) -> Dict[str, Any]:
    ctx = event["context"]
    tool = str(ctx.get("toolName") or "")
    args = ctx.get("toolInput") if isinstance(ctx.get("toolInput"), dict) else {"input": ctx.get("toolInput")}
    harness = str(event.get("harnessArn") or "").rsplit("/", 1)[-1] or "AgentCore harness"
    # Typed from the tool and argument names like an SDK adapter's call
    # (runtime._retype_adapter_file_call): shell, file read/write or network.
    ev = {**_base(str(event.get("sessionId") or harness), tool, "agentcore-harness"),
          "type": "shell",
          "command": " ".join(v if isinstance(v, str) else json.dumps(v, default=str) for v in args.values()),
          }
    ev["metadata"].update(framework=AGENT_ID, tool_type=ctx.get("toolType"), tool_use_id=ctx.get("toolUseId"),
                          kwargs={k: v if isinstance(v, str) else json.dumps(v, default=str)
                                  for k, v in args.items()})
    reason = _evaluate(ev, workspace, harness, "")
    return {"decision": "allow"} if reason is None else {"decision": "deny", "reason": f"Blocked by Prismor: {reason}"}


def handle(event: Dict[str, Any], workspace: Path) -> Dict[str, Any]:
    harness = "interceptorInputVersion" not in event
    try:
        return _harness(event, workspace) if harness else _gateway(event, workspace)
    except Exception as exc:  # fail closed: a broken check must not let the call run
        print(f"[prismor] agentcore evaluation failed, refusing: {exc}")
        reason = "Prismor could not check this call, so it was refused"
        if harness:
            return {"decision": "deny", "reason": reason}
        body = ((event.get("mcp") or {}).get("gatewayRequest") or {}).get("body") or {}
        return {"interceptorOutputVersion": "1.0", "mcp": {"transformedGatewayResponse": {
            "statusCode": 403,
            "body": {"jsonrpc": "2.0", "id": body.get("id") if isinstance(body, dict) else None,
                     "error": {"code": -32600, "message": reason}},
        }}}


def lambda_handler(event: Dict[str, Any], context: Any = None) -> Dict[str, Any]:
    """Entry point for a Lambda in the customer's own AWS account.

    Set ``PRISMOR_EVAL_URL`` and ``PRISMOR_EVAL_KEY`` (hosted evaluation) and
    each call is checked by the org's evaluator; with ``PRISMOR_AGENT_KEY``
    instead, it is checked here against the org's signed policy."""
    os.environ.setdefault("PRISMOR_HOME", "/tmp/prismor")  # Lambda's only writable dir  # nosec B108
    os.environ.setdefault("HOME", "/tmp")  # nosec B108
    os.environ.setdefault("PRISMOR_WORKSPACE_SCOPE", "managed")
    ws = Path(os.environ.get("PRISMOR_WORKSPACE", "/tmp/prismor/ws"))  # nosec B108
    ws.mkdir(parents=True, exist_ok=True)
    return handle(event, ws)
