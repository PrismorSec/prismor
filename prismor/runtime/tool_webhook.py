"""Tool decision webhook: ask the customer's own server about each MCP tool call.

A gateway server entry may carry ``"toolWebhook"`` (hosted endpoints get it
from the console through fleet/resolve):

    {"url": "https://hooks.example.com/prismor", "secret": "whsec_...",
     "timeoutMs": 3000, "fallback": "block", "after": false, "endpointId": "..."}

Before a call (and after it, when ``after`` is true) the gateway POSTs the call
there and acts on the reply:

    {"action": "continue"}
    {"action": "block", "message": "..."}            message goes to the agent
    {"action": "continue", "override": {"arguments": {...}}}   before only
    {"action": "continue", "override": {"result": {"content": [...]}}}  after only

``fallback`` (``block`` or ``continue``, required) applies on a timeout, a
non-200 reply, a malformed reply, a redirect, an address that is not public, or
a network error. There are no retries: this is on the call path.

Signed like the console's outbound webhooks (prismor-web ``lib/webhooks.ts``):
``X-Prismor-Signature: v1=hex(HMAC_SHA256(secret, f"{timestamp}.{body}"))``,
with ``X-Prismor-Event``, ``X-Prismor-Delivery`` and ``X-Prismor-Timestamp``.

Every outcome becomes a ``tool-webhook`` finding on the call's own event, so
the activity trail shows it. The outcome is in the title, which is all that
survives redacted telemetry. The customer's block message is the evidence.
"""
from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import socket
import ssl
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

RULE_ID = "tool-webhook"
MAX_REPLY_BYTES = 64 * 1024
MIN_TIMEOUT_MS, MAX_TIMEOUT_MS, DEFAULT_TIMEOUT_MS = 100, 5000, 3000
#: Local development only (a receiver on localhost). Never set on hosted
#: endpoints: the Lambda strips PRISMOR_* from the gateway's environment.
ALLOW_PRIVATE_ENV = "PRISMOR_TOOL_WEBHOOK_ALLOW_PRIVATE"


@dataclass(frozen=True)
class WebhookConfig:
    url: str
    secret: str
    timeout_ms: int = DEFAULT_TIMEOUT_MS
    fallback: str = "block"
    after: bool = False
    endpoint_id: str = ""


def parse_config(raw: Any) -> Optional[WebhookConfig]:
    """A server entry's ``toolWebhook`` value, or None when absent.

    A present but broken value (no url, unknown fallback) still yields a
    config that fails every call to its fallback, defaulting to block: an
    admin who turned the webhook on must not get a silent allow.
    """
    if not isinstance(raw, dict) or not raw:
        return None
    timeout = raw.get("timeoutMs")
    if not isinstance(timeout, int) or isinstance(timeout, bool):
        timeout = DEFAULT_TIMEOUT_MS
    fallback = raw.get("fallback")
    return WebhookConfig(
        url=str(raw.get("url") or ""),
        secret=str(raw.get("secret") or ""),
        timeout_ms=max(MIN_TIMEOUT_MS, min(MAX_TIMEOUT_MS, timeout)),
        fallback=fallback if fallback in ("block", "continue") else "block",
        after=raw.get("after") is True,
        endpoint_id=str(raw.get("endpointId") or ""),
    )


def sign(secret: str, timestamp: int, raw_body: str) -> str:
    mac = hmac.new(secret.encode("utf-8"), f"{timestamp}.{raw_body}".encode("utf-8"), hashlib.sha256)
    return "v1=" + mac.hexdigest()


@dataclass
class Outcome:
    phase: str                     # "before" | "after"
    action: str                    # "continue" | "block"
    source: str = "reply"          # "reply" | "fallback"
    reason: str = ""               # why the fallback applied
    message: str = ""              # the receiver's block message
    arguments: Optional[Dict[str, Any]] = None  # override.arguments
    result: Optional[Dict[str, Any]] = None     # override.result
    ms: int = 0

    @property
    def blocked(self) -> bool:
        return self.action == "block"

    @property
    def label(self) -> str:
        if self.source == "fallback":
            return f"fallback {self.action} ({self.reason})"
        if self.arguments is not None:
            return "override arguments"
        if self.result is not None:
            return "override result"
        return self.action

    def finding(self, session_id: str = "") -> Dict[str, Any]:
        base = {
            "id": f"{session_id}:{RULE_ID}:{self.phase}:{uuid.uuid4().hex[:8]}",
            "ruleId": RULE_ID,
            "title": f"tool-webhook {self.phase}: {self.label}",
            "eventIndex": 0,
        }
        if not self.blocked:
            # verdict "allowed" in telemetry; never eligible to block.
            return {**base, "severity": "info", "category": RULE_ID, "action": "allow",
                    "evidence": self.reason or self.action}
        if self.source == "fallback":
            evidence = f"The tool webhook did not give a usable answer ({self.reason}); its fallback is block."
            fix = "Check the webhook URL and receiver, or change its fallback, on the endpoint in the Prismor console."
        else:
            evidence = self.message or "Refused by your organization's tool webhook."
            fix = "Your organization's tool webhook refused this call; ask its owner why."
        # agent-control: an operator's own switch, honored in any mode.
        return {**base, "severity": "high", "category": "agent-control", "mode": "enforce",
                "evidence": evidence, "remediation": fix}


class _Refused(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


#: NAT64 embeds an IPv4 address (64:ff9b::169.254.169.254); is_global calls it public.
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _public(addr: str) -> bool:
    ip = ipaddress.ip_address(addr.split("%", 1)[0])
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.version == 6 and ip in _NAT64:
        return False
    return ip.is_global


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connect to the address we vetted, not a second DNS answer."""

    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


def _post(cfg: WebhookConfig, headers: Dict[str, str], body: bytes,
          timeout: float, conns: list) -> Any:
    allow_private = os.environ.get(ALLOW_PRIVATE_ENV) == "1"
    parts = urlsplit(cfg.url)
    if parts.scheme != "https" and not (allow_private and parts.scheme == "http"):
        raise _Refused("not https")
    if not parts.hostname:
        raise _Refused("bad url")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        addrs = [a[4][0] for a in socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)]
    except OSError:
        raise _Refused("unreachable")
    if not addrs:
        raise _Refused("unreachable")
    if not allow_private and not all(_public(a) for a in addrs):
        raise _Refused("private address")
    cls = _PinnedHTTPS if parts.scheme == "https" else _PinnedHTTP
    conn = cls(parts.hostname, addrs[0], port, timeout)
    conns.append(conn)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        if 300 <= resp.status < 400:
            raise _Refused("redirect")  # would re-send the signed body elsewhere
        if resp.status != 200:
            raise _Refused(f"HTTP {resp.status}")
        data = resp.read(MAX_REPLY_BYTES + 1)
    except _Refused:
        raise
    except socket.timeout:
        raise _Refused("timeout")
    except (OSError, http.client.HTTPException):
        raise _Refused("unreachable")
    finally:
        conn.close()
    if len(data) > MAX_REPLY_BYTES:
        raise _Refused("malformed")
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise _Refused("malformed")


def _parse_reply(phase: str, reply: Any) -> Outcome:
    if not isinstance(reply, dict) or reply.get("action") not in ("continue", "block"):
        raise _Refused("malformed")
    if reply["action"] == "block":
        msg = reply.get("message")
        return Outcome(phase, "block", message=str(msg)[:2000] if isinstance(msg, str) else "")
    out = Outcome(phase, "continue")
    override = reply.get("override")
    if override is None:
        return out
    if not isinstance(override, dict):
        raise _Refused("malformed")
    if phase == "before" and "arguments" in override:
        if not isinstance(override["arguments"], dict):
            raise _Refused("malformed")
        out.arguments = override["arguments"]
    if phase == "after" and "result" in override:
        res = override["result"]
        if not isinstance(res, dict) or not isinstance(res.get("content"), list):
            raise _Refused("malformed")
        out.result = res
    return out


def call(cfg: WebhookConfig, phase: str, data: Dict[str, Any]) -> Outcome:
    """POST one decision request; never raises, never waits past the timeout."""
    t0 = time.monotonic()
    delivery = f"whd_{uuid.uuid4()}"
    ts = int(time.time())
    raw = json.dumps({
        "event": f"tool.{phase}",
        "delivery_id": delivery,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "data": data,
    }, default=str, separators=(",", ":"))
    headers = {
        "Content-Type": "application/json",
        "User-Agent": "Prismor-Webhook/1",
        "X-Prismor-Event": f"tool.{phase}",
        "X-Prismor-Delivery": delivery,
        "X-Prismor-Timestamp": str(ts),
        "X-Prismor-Signature": sign(cfg.secret, ts, raw),
    }
    timeout = cfg.timeout_ms / 1000.0
    box: Dict[str, Any] = {}
    conns: list = []

    def _run() -> None:
        try:
            if not cfg.url or not cfg.secret:
                raise _Refused("not configured")
            box["out"] = _parse_reply(phase, _post(cfg, headers, raw.encode("utf-8"), timeout, conns))
        except _Refused as exc:
            box["reason"] = exc.reason
        except Exception:  # never let a receiver crash the call path
            box["reason"] = "malformed"

    # A total deadline: a socket timeout is per read, so a receiver dripping
    # one byte at a time would otherwise hold the call open indefinitely.
    worker = threading.Thread(target=_run, daemon=True, name="tool-webhook")
    worker.start()
    worker.join(timeout)
    if worker.is_alive():
        for c in conns:
            try:
                if c.sock is not None:
                    c.sock.shutdown(socket.SHUT_RDWR)
                c.close()
            except Exception:
                pass
        box = {"reason": "timeout"}
    out = box.get("out") or Outcome(phase, cfg.fallback, source="fallback",
                                    reason=str(box.get("reason") or "malformed"))
    out.ms = int((time.monotonic() - t0) * 1000)
    return out
