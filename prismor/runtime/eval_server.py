"""prismor/runtime/eval_server.py — HTTP evaluation endpoint for non-Python adapters.

Exposes the Prismor policy pipeline as a local HTTP service so TypeScript,
Go, or any other language can call evaluate_tool_call without embedding the
Python runtime.

Usage:
    immunity eval-server [--port 7071] [--host 127.0.0.1] [--workspace .]

Endpoints:
    POST /v1/evaluate   → evaluate a tool call, return allow/block decision
    POST /v1/redact     → {"result": <any JSON>} → the same value with cloaked
                          secrets / data-boundary values masked, + "redacted"
    GET  /health        → {"status": "ok", "ts": "<iso>"}
    POST /copilot-studio/validate, /copilot-studio/analyze-tool-execution
                        → Copilot Studio threat detection (copilot_studio.py);
                          on when PRISMOR_COPILOT_STUDIO_AUDIENCE is set

Request body (POST /v1/evaluate):
    {
      "tool_name":  "run_shell",        # required
      "arguments":  {"command": "..."},  # required — tool arguments as object
      "event_type": "shell",             # optional, default "shell"
      "agent":      "vercel-ai",         # optional, default "sdk"
      "mode":       "enforce",           # optional, default "enforce"
      "session_id": "req-abc123",        # optional
      "subject":    "user:alice",        # optional — user:<id> or user=x;team=y
      "resource":   {"kind": "order", "id": "o-1", "attr": {"owner": "alice"}},
      "explain":    true,                # optional — add a decision trace to the response
                                         # optional — target of the call, read by `when:` rules
      "agent_name": "support-bot",       # optional — per-instance name (enables kill-switch + control)
      "workspace":  "/path/to/project"   # ignored unless the server allows it
                                         # (PRISMOR_EVAL_ALLOW_REQUEST_WORKSPACE=1)
    }

    X-Prismor-Agent-Name header also accepted (takes precedence over body field).

Response:
    {
      "allow":    false,
      "reason":   "[HIGH] destructive-command matched ...",
      "findings": [...],
      "subject":  {"user_id": "alice", "team_id": null, ...}
    }

400 for a malformed request, including an event_type or mode Prismor does not
know: rules match by type, so an unknown one would meet none of them.
Policy denials are always 200 with allow=false.
"""
from __future__ import annotations

import hmac
import json
import os
import signal
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from typing import Any, Dict, Optional

from prismor.runtime.http_gate import browser_gate
from prismor.runtime.principal import resolve_subject
from prismor.runtime.runtime import evaluate_tool_call
from prismor.runtime.ratelimit import Scope as RateScope
from prismor.runtime import remote_eval

#: Canonical value field per event type — imported rather than restated, so an
#: SDK adapter posting here produces the same event a hook would.
#:
#: This previously mapped prompt/tool_result to "content" while every other
#: surface wrote "prompt"/"response". Category rules were unaffected (the
#: engine folds all five text fields into one blob) but a rule scoped to
#: `fields: [response]` silently never matched an event that arrived this way.
from prismor.runtime.contract import TYPE_FIELD as _TYPE_FIELD, unknown_type


def _fresh_session(prefix: str) -> str:
    """A session of its own for a caller that named none.

    The default used to be ``<prefix>-<pid>``: every such caller shared one
    session, so one injected tool result marked it tainted and every later
    anonymous caller's network call was refused (taint-escalation) until the
    server restarted. No session_id means no history to carry, not someone
    else's.
    """
    return f"{prefix}-{uuid.uuid4().hex[:16]}"


def _build_event(
    *,
    tool_name: str,
    arguments: dict,
    event_type: str,
    agent: str,
    session_id: str,
    subject_str: Optional[str] = None,
    available_tools: Optional[list[str]] = None,
    resource: Optional[dict] = None,
    subagent: Optional[dict] = None,
    handoff_to: Optional[str] = None,
) -> dict:
    field = _TYPE_FIELD.get(event_type, "command")
    sub = subagent if isinstance(subagent, dict) else {}
    # Serialize arguments to a single value string (values only — for regex matching)
    value = " ".join(str(v) for v in arguments.values() if v is not None).strip()
    return {
        "ts": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "agent": agent,
        "agent_event": "PreToolUse",
        "type": event_type,
        field: value,
        "metadata": {
            "tool_name": tool_name,
            "framework": agent,
            "args": list(arguments.values()),
            "kwargs": arguments,
            # The resolved subject (not the raw header string) is stamped by
            # evaluate_tool_call, so `when:` and telemetry see the same dict.
            "resource": resource or {},
            "available_tools": available_tools or [],
            "surface": "eval-server",
            # The subagent that made the call, as the caller's SDK reports it
            # (caller-asserted, like `arguments`). Feeds `when: subagent.*`.
            "subagent_id": str(sub["id"])[:200] if sub.get("id") else None,
            "subagent_type": str(sub["type"])[:200] if sub.get("type") else None,
            # The agent it runs under; its per-agent controls apply on top.
            "parent_agent_name": str(sub["parent"])[:200] if sub.get("parent") else None,
            # The agent tree the call runs in: delegation records count under it.
            **({"delegation_scope": str(sub["root"])[:200]} if sub.get("root") else {}),
            # The subagent this call hands work to, screened by data_boundary.handoffs.
            **({"handoff_to": str(handoff_to)[:200]} if handoff_to else {}),
            **({"subagent_depth": sub["depth"]} if isinstance(sub.get("depth"), int) and not isinstance(sub.get("depth"), bool) else {}),
            **({"subagent_chain": [str(c)[:200] for c in sub["chain"][:32]]} if isinstance(sub.get("chain"), list) else {}),
        },
    }


class _ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


# A tool call plus its arguments; far above any real one, far below a DoS.
MAX_BODY_BYTES = 12 * 1024 * 1024


class EvalHandler(BaseHTTPRequestHandler):
    workspace: Path = Path.cwd()
    # When set, /v1/evaluate requires `Authorization: Bearer <api_key>` — the
    # hosted/exposed mode. /health stays open (liveness probes). Compared
    # constant-time. None (default) preserves the open localhost behavior.
    api_key: Optional[str] = None
    # The body's "workspace" picks the policy that judges the call, so a caller
    # must not choose it unless the operator said so. Off by default.
    allow_request_workspace: bool = False

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass  # silence per-request logs; server startup message is printed separately

    def _send_json(self, data: Any, status: int = 200) -> None:
        body = json.dumps(data, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        # AuthZEN: echo the caller's request id for correlation.
        if self.headers.get("X-Request-ID"):
            self.send_header("X-Request-ID", self.headers["X-Request-ID"])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def parse_request(self) -> bool:
        # The dashboard's gate, for every method: no CORS, so a web page the
        # user has open can neither read verdicts nor post forged calls.
        if not super().parse_request():
            return False
        # A caller holding the API key (or Copilot Studio's Entra token) has
        # proven itself, and may come through a tunnel under another Host.
        from prismor.runtime import copilot_studio as _cs
        authed = bool(self.api_key) or (
            self.path.startswith(_cs.PREFIX) and not _cs.insecure(self.server.server_address[0]))
        refused = browser_gate(self, check_host=not authed)
        if refused is None:
            return True
        self.close_connection = True  # the unread body would parse as the next request
        self._send_json({"error": refused[1]}, status=refused[0])
        return False

    def _read_body(self) -> Optional[bytes]:
        """The request body, or None after answering 413."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            self._send_json({"error": "payload too large"}, 413)
            return None
        return self.rfile.read(length) if length > 0 else b""

    def _workspace_for(self, body: dict) -> Path:
        ws_str = body.get("workspace") if self.allow_request_workspace else None
        return Path(ws_str) if ws_str else self.workspace

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            # Still 200 with no org policy: this is a liveness probe, and a
            # restart would not bring the policy back. Never calls the console.
            from prismor.runtime.policy_engine import PolicyEngine
            from prismor.runtime.runtime import org_policy_missing
            missing = org_policy_missing(PolicyEngine(workspace=self.workspace), self.workspace)
            self._send_json({"status": "ok", "ts": datetime.now(timezone.utc).isoformat(),
                             **({"refusing": missing} if missing else {})})
        elif self.path == "/.well-known/authzen-configuration":
            from prismor.runtime.authzen import metadata
            host = self.headers.get("Host") or f"{self.server.server_address[0]}:{self.server.server_address[1]}"
            self._send_json(metadata(f"http://{host}"))
        elif self.path == "/v1/contract":
            # Self-describing, so a non-Python caller can discover the event
            # shape and verdict vocabulary from the server it is already
            # talking to rather than tracking a doc that may drift from it.
            from prismor.runtime import contract as _contract
            self._send_json({
                "contract_version": _contract.CONTRACT_VERSION,
                "event_types": {t: _contract.TYPE_FIELD[t] for t in _contract.EVENT_TYPES},
                "verdicts": list(_contract.VERDICTS),
                "verdict_rank": _contract.VERDICT_RANK,
                "pre_action_events": list(_contract.PRE_ACTION_EVENTS),
                "surfaces": [
                    {"id": s.id, "title": s.title, "kind": s.kind,
                     "can_refuse": s.can_refuse, "can_rewrite": s.can_rewrite,
                     "can_redact": s.can_redact}
                    for s in _contract.SURFACES
                ],
            })
        else:
            self._send_json({"error": "not found"}, 404)

    @remote_eval.serving_this_thread()
    def do_POST(self) -> None:  # noqa: N802
        from prismor.runtime import authzen as _az
        from prismor.runtime import copilot_studio as _cs
        route = self.path.split("?", 1)[0]  # Copilot Studio appends ?api-version=
        if route in (_cs.VALIDATE_PATH, _cs.ANALYZE_PATH) and _cs.enabled(self.server.server_address[0], self.workspace):
            self._copilot_studio(route)
            return
        if self.path not in ("/v1/evaluate", "/v1/redact", _az.EVALUATION_PATH, _az.EVALUATIONS_PATH):
            self._send_json({"error": "not found"}, 404)
            return

        if self.api_key:
            auth = self.headers.get("Authorization", "")
            presented = auth[7:] if auth.startswith("Bearer ") else ""
            if not presented or not hmac.compare_digest(presented, self.api_key):
                self._send_json({"error": "unauthorized: missing or invalid API key"}, 401)
                return

        raw = self._read_body()
        if raw is None:
            return
        try:
            body = json.loads(raw)
        except Exception as exc:
            self._send_json({"error": f"invalid JSON: {exc}"}, 400)
            return

        if self.path in (_az.EVALUATION_PATH, _az.EVALUATIONS_PATH):
            self._authzen(body)
            return

        if self.path == "/v1/redact":
            # Result-side masking for adapters that cannot import Python (the
            # TypeScript one): the same redact_tool_result the in-process
            # adapters run on a tool's return value before the model sees it.
            # One engine for the request so the optional PII pass sees policy
            # and the data-boundary pass does not rebuild it per string.
            from prismor.runtime.redaction import redact_payload_values
            ws = self._workspace_for(body)
            engine = None
            try:
                from prismor.runtime.policy_engine import PolicyEngine
                engine = PolicyEngine(workspace=ws)
            except Exception:
                engine = None
            try:
                result, changed = redact_payload_values(
                    body.get("result"), workspace=ws, engine=engine)
            except Exception as exc:
                self._send_json({"error": f"redaction error: {exc}"}, 500)
                return
            self._send_json({"result": result, "redacted": changed})
            return

        mode = body.get("mode") or "enforce"
        if mode not in ("enforce", "observe"):
            self._send_json({"error": "invalid mode",
                             "problems": [f"unknown mode {mode!r} (known: enforce, observe)"]}, 400)
            return

        # A caller that has already normalized (an external proxy shaping MCP
        # JSON-RPC, a test asserting one event across surfaces) may post the
        # canonical event directly. The tool_name+arguments form below is
        # lossy by design — it joins every argument value into one string —
        # which is fine for regex matching but wrong when a field must stay
        # addressable (a file_write's path vs its content).
        raw_event = body.get("event")
        if isinstance(raw_event, dict):
            self._evaluate_raw_event(body, raw_event)
            return

        tool_name = body.get("tool_name")
        if not tool_name:
            self._send_json(
                {"error": "tool_name is required (or post a canonical 'event')"}, 400)
            return

        arguments: dict = body.get("arguments", {})
        event_type = body.get("event_type") or "shell"
        problem = unknown_type(event_type)
        if problem:
            self._send_json({"error": "invalid event_type", "problems": [problem]}, 400)
            return
        agent: str = body.get("agent", "sdk")
        session_id: str = body.get("session_id") or _fresh_session("eval")
        # Agent name: prefer X-Prismor-Agent-Name header, then body field.
        # X-Warden-Agent-Name is accepted for backward compatibility with
        # clients built before the Prismor rename.
        agent_name: str = (
            self.headers.get("X-Prismor-Agent-Name")
            or self.headers.get("X-Warden-Agent-Name")
            or body.get("agent_name", "")
        )

        # Subject: prefer X-Prismor-Subject header, then body field
        # (X-Warden-Subject accepted for backward compatibility).
        subject_str: Optional[str] = (
            self.headers.get("X-Prismor-Subject")
            or self.headers.get("X-Warden-Subject")
            or body.get("subject")
        )
        subject = resolve_subject(subject_str)

        workspace = self._workspace_for(body)

        event = _build_event(
            tool_name=tool_name,
            arguments=arguments,
            event_type=event_type,
            agent=agent,
            session_id=session_id,
            subject_str=subject_str,
            available_tools=[str(t) for t in body.get("available_tools", []) if t][:200]
            if isinstance(body.get("available_tools"), list) else [],
            resource=body.get("resource") if isinstance(body.get("resource"), dict) else None,
            subagent=body.get("subagent"),
            handoff_to=body.get("handoff_to") if isinstance(body.get("handoff_to"), str) else None,
        )

        try:
            decision = evaluate_tool_call(
                event=event,
                workspace=workspace,
                agent=agent,
                agent_name=agent_name,
                mode=mode,
                session_id=session_id,
                subject=subject,
                identity_token=self._identity_token(),
                explain=bool(body.get("explain")),
                # A shared server keeps no per-caller transcript on disk (as
                # Copilot Studio). Persisting appended every request to a session
                # file and re-ran the whole engine over it, judge included, so
                # each call paid for its verdict twice. Taint is its own store
                # and still carries across a caller's session_id.
                persist=False,
                rate_scope=RateScope(self.workspace, "eval-server", authoritative=True),
            )
        except Exception as exc:
            self._send_json({"error": f"evaluation error: {exc}"}, 500)
            return

        self._send_json(decision.as_dict())

    def _authzen(self, body: Any) -> None:
        """AuthZEN evaluation(s). The workspace is always the server's own:
        an AuthZEN caller does not get to pick which policy judges it."""
        from prismor.runtime import authzen as _az

        def decide(call: Dict[str, Any]) -> Dict[str, Any]:
            sid = call["session_id"] or _fresh_session("authzen")
            event = _build_event(
                tool_name=call["tool_name"], arguments=call["arguments"],
                event_type=call["event_type"], agent="authzen",
                session_id=sid,
                resource=call["resource"])
            return evaluate_tool_call(
                event=event, workspace=self.workspace, agent="authzen",
                agent_name=call["agent_name"], mode="enforce",
                session_id=sid,
                subject=resolve_subject(call["subject"]),
                identity_token=self._identity_token(), explain=call["explain"],
                persist=False,
                rate_scope=RateScope(self.workspace, "eval-server", authoritative=True),
            ).as_dict()

        if not isinstance(body, dict):
            self._send_json({"error": "request body must be a JSON object"}, 400)
            return
        try:
            if self.path == _az.EVALUATION_PATH:
                self._send_json(_az.evaluate_one(body, decide))
            else:
                self._send_json(_az.evaluate_batch(body, decide))
        except _az.AuthZenError as exc:
            self._send_json({"error": str(exc)}, 400)
        except Exception as exc:
            self._send_json({"error": f"evaluation error: {exc}"}, 500)

    def _copilot_studio(self, route: str) -> None:
        """Copilot Studio threat detection. Its own Entra auth, not --api-key;
        the workspace is always the server's own, as for AuthZEN."""
        from prismor.runtime import copilot_studio as _cs

        raw = self._read_body()
        if raw is None:
            return
        try:
            body = json.loads(raw) if raw.strip() else {}
        except Exception as exc:
            status, out = 400, _cs.CopilotStudioError(400, f"invalid JSON: {exc}").body()
        else:
            status, out = _cs.handle(route, self.headers, body, workspace=self.workspace,
                                     bound_host=self.server.server_address[0])
        self._send_json(out, status)

    def _identity_token(self) -> Optional[str]:
        """The end user's IdP token. Its own header, because Authorization
        already carries the server's API key."""
        raw = (self.headers.get("X-Prismor-Identity") or "").strip()
        return raw[7:].strip() if raw.lower().startswith("bearer ") else (raw or None)

    def _evaluate_raw_event(self, body: dict, event: dict) -> None:
        """Evaluate a pre-normalized canonical event (contract.py shape)."""
        from prismor.runtime.contract import validate_event

        problems = validate_event(event)
        if problems:
            self._send_json({"error": "invalid event", "problems": problems}, 400)
            return

        agent = str(body.get("agent") or event.get("agent") or "sdk")
        session_id = str(
            body.get("session_id") or event.get("session_id") or _fresh_session("eval"))
        subject_str = (
            self.headers.get("X-Prismor-Subject")
            or self.headers.get("X-Warden-Subject")
            or body.get("subject")
        )
        # Underscore keys are the engine's own (`_script_line` skips the egress,
        # supply-chain and taint checks; `_script_root` picks where scripts are
        # read from). A caller never sets them.
        for key in [k for k in event if str(k).startswith("_")]:
            del event[key]
        event.setdefault("session_id", session_id)
        event.setdefault("agent", agent)
        event.setdefault("agent_event", "PreToolUse")
        # HTTP callers cannot claim a trusted hook/mirror identity exemption.
        event["metadata"] = {**(event.get("metadata") or {}), "surface": "eval-server"}
        event["metadata"].pop("script_root", None)
        # Same as _build_event: the caller is an SDK, not a coding agent that
        # loads this server's CLAUDE.md, so skip the project-memory scan (#697).
        event["metadata"].setdefault("framework", agent)
        try:
            decision = evaluate_tool_call(
                event=event,
                workspace=self._workspace_for(body),
                agent=agent,
                agent_name=str(body.get("agent_name") or ""),
                mode=str(body.get("mode") or "enforce"),
                session_id=session_id,
                subject=resolve_subject(subject_str),
                identity_token=self._identity_token(),
                explain=bool(body.get("explain")),
                # A shared server keeps no per-caller transcript on disk (as
                # Copilot Studio). Persisting appended every request to a session
                # file and re-ran the whole engine over it, judge included, so
                # each call paid for its verdict twice. Taint is its own store
                # and still carries across a caller's session_id.
                persist=False,
                rate_scope=RateScope(self.workspace, "eval-server", authoritative=True),
            )
        except Exception as exc:
            self._send_json({"error": f"evaluation error: {exc}"}, 500)
            return
        self._send_json(decision.as_dict())


def run_eval_server(
    host: str = "127.0.0.1",
    port: int = 7071,
    workspace: Optional[Path] = None,
    api_key: Optional[str] = None,
    identity: Optional[dict] = None,
    allow_request_workspace: Optional[bool] = None,
) -> None:
    """Start the evaluation HTTP server (blocking).

    ``api_key`` (or the PRISMOR_EVAL_KEY env var) turns on bearer-token auth
    for /v1/evaluate so the server can be exposed beyond localhost.
    """
    ws = workspace or Path.cwd()
    from prismor.runtime import remote_eval
    remote_eval.SERVING = True  # this server IS the evaluator; never forward
    EvalHandler.workspace = ws
    EvalHandler.api_key = api_key or os.environ.get("PRISMOR_EVAL_KEY") or None
    EvalHandler.allow_request_workspace = (
        allow_request_workspace if allow_request_workspace is not None
        else os.environ.get("PRISMOR_EVAL_ALLOW_REQUEST_WORKSPACE") == "1")
    # Adapters give up after PRISMOR_EVAL_TIMEOUT (default 5s) and fail closed,
    # so a judge that answers later refuses the call whatever its verdict. A
    # policy's own budget_ms still wins.
    os.environ.setdefault("PRISMOR_SEMANTIC_BUDGET_MS", "4000")

    if identity:
        from prismor.runtime.identity_token import (
            IdentityError, config_errors, discover_jwks_uri, set_server_config)
        if not identity.get("jwks_uri") and identity.get("issuer"):
            try:
                identity["jwks_uri"] = discover_jwks_uri(identity["issuer"])
            except IdentityError as exc:
                raise SystemExit(f"[prismor] eval-server identity: {exc.reason} (pass --identity-jwks)")
        problems = config_errors(identity)
        if problems:
            raise SystemExit("[prismor] eval-server identity: " + "; ".join(problems))
        set_server_config(identity)

    # An agent key means a deployed server, as on Lambda. Its folder has no git
    # remote, so an org that claims repos would make it a personal workspace and
    # the policy would load without applying. An enrolled laptop keeps its scope.
    if (os.environ.get("PRISMOR_AGENT_KEY") or "").strip():
        os.environ.setdefault("PRISMOR_WORKSPACE_SCOPE", "managed")

    # Before the port opens, so the first call already has the org policy.
    from prismor.runtime.policy_engine import PolicyEngine
    from prismor.runtime.runtime import require_org_policy
    _, missing = require_org_policy(PolicyEngine(workspace=ws), ws)

    server = _ThreadingHTTPServer((host, port), EvalHandler)
    if host not in ("127.0.0.1", "localhost", "::1") and not EvalHandler.api_key:
        print("[prismor] WARNING: binding beyond localhost with NO API key — "
              "anyone who can reach this port can evaluate against your policy. "
              "Pass --api-key or set PRISMOR_EVAL_KEY.")
    print(f"[prismor] eval-server listening on http://{host}:{port}"
          + (" (bearer auth ON)" if EvalHandler.api_key else ""))
    print(f"[prismor] workspace: {ws}")
    if missing:
        print(f"[prismor] WARNING: refusing every call: {missing}. Retrying until it loads.")
    if identity:
        print(f"[prismor] identity: {identity['mode']} — tokens from {identity['issuer']} "
              f"via X-Prismor-Identity (keys: {identity['jwks_uri']})")
    from prismor.runtime import copilot_studio as _cs
    if _cs.enabled(host, ws):
        _cs.warm(ws)
        print(f"[prismor] POST {_cs.PREFIX}/validate, {_cs.ANALYZE_PATH}  →  Copilot Studio threat detection"
              + (" (NO AUTH, localhost only)" if _cs.insecure(host) else " (Entra auth)"))
    print(f"[prismor] POST /v1/evaluate  →  tool call → Decision")
    print(f"[prismor] GET  /health       →  liveness check")

    def _stop(signum, _frame):  # noqa: ARG001
        # SIGTERM is how systemd, containers and k8s stop a server. Unhandled it
        # kills the process without running the atexit heartbeat flush, so the
        # console lost every clean call since the last upload (#543).
        raise KeyboardInterrupt

    try:
        signal.signal(signal.SIGTERM, _stop)
    except (ValueError, OSError):
        pass  # not the main thread, or the platform lacks the signal
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[prismor] eval-server stopped.")


if __name__ == "__main__":
    import argparse as _ap
    _p = _ap.ArgumentParser(description="Prismor HTTP evaluation server")
    _p.add_argument("--port", type=int, default=7071)
    _p.add_argument("--host", default="127.0.0.1")
    _p.add_argument("--workspace", default=None)
    _p.add_argument("--api-key", default=None,
                    help="Require Authorization: Bearer <key> on /v1/evaluate (default: $PRISMOR_EVAL_KEY)")
    _a = _p.parse_args()
    run_eval_server(host=_a.host, port=_a.port,
                    workspace=Path(_a.workspace) if _a.workspace else None,
                    api_key=_a.api_key)
