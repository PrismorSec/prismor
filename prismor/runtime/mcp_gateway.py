"""Prismor MCP Gateway — a single MCP server that fronts all of a user's MCP servers.

The user's agent (Claude Code, Cursor, any MCP client) is configured with ONE
stdio MCP server: ``prismor mcp-gateway``. The gateway aggregates the user's
downstream MCP servers (read from an ``mcpServers``-shaped config), exposes
their tools to the client namespaced as ``<server>__<tool>``, and becomes the
single enforcement point:

  * every ``tools/call`` is evaluated by ``evaluate_tool_call`` before it is
    forwarded (tool denies, trifecta tag crossover, IAM, policy rules), and
  * every tool *result* is re-evaluated as a ``tool_result`` event (prompt
    injection / poisoned content) before it is returned to the model.

Naming subtlety (the one correctness trap in this design): the client sees
``github__create_issue`` and its client (e.g. Claude Code) will prefix that
with its own MCP tag (``mcp__prismor__github__create_issue``). Internally the
gateway builds policy events with ``tool_name = mcp__github__create_issue`` —
the *real* server name — so trifecta defaults (``mcp__*__send_email``), org
tool denies, and control-plane matchers all fire on the actual server, not on
the gateway's alias. Routing never string-parses names: a cached
rewritten-name -> (upstream, original-name) map is authoritative, so ``__`` in
downstream tool names cannot misroute.

Denials are returned as MCP tool results with ``isError: true`` (the model can
read the reason and adapt); JSON-RPC errors are reserved for protocol failures
(unknown tool, dead upstream).

Transport: newline-delimited JSON-RPC over stdio on the client side; stdio
subprocesses or streamable-HTTP/SSE (stdlib urllib) on the upstream side. No
third-party dependencies — the runtime's floor is Python 3.8 and its only dep
is pyyaml, which the official MCP SDK would break.
"""

from __future__ import annotations

import json
import os
import fnmatch
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from prismor.runtime.canary import agent_view
from prismor.runtime.hooks import _extract_mcp_response_text, _mcp_endpoint_meta
from prismor.runtime.tui_format import mark, safe_text as _safe_text
from prismor.runtime import tool_webhook as _tool_webhook
from prismor.runtime.stdio_lines import stdin_lines, write_line

PROTOCOL_VERSION_FALLBACK = "2025-03-26"
GATEWAY_AGENT = "mcp-gateway"
REQUEST_TIMEOUT = 30.0
#: Upper bound on an upstream's tools/list pages (a server paging forever).
TOOLS_LIST_MAX_PAGES = 100
CALL_TIMEOUT = 300.0
#: How long an upstream may take to answer `initialize`. A cold `npx -y`
#: install can take well over REQUEST_TIMEOUT; giving up that early left the
#: client's first tools/list with 0 tools (#559). Measured ~105s for
#: server-filesystem on a small cloud VM, so 120s was too close: an upstream
#: that misses this is never announced and the client never sees its tools.
INIT_TIMEOUT = 600.0


def _gateway_version() -> str:
    try:
        from importlib.metadata import version
        return version("prismor")
    except Exception:
        return "0"


# ── config ───────────────────────────────────────────────────────────────────

@dataclass
class UpstreamSpec:
    name: str
    command: Optional[List[str]] = None
    env: Dict[str, str] = field(default_factory=dict)
    url: str = ""
    transport: str = ""       # "stdio" | "http" | "sse" (informational)
    headers: Dict[str, str] = field(default_factory=dict)
    #: In-process mirrored built-ins (see runtime/mirror.py) — no child
    #: process, no socket. Served by UpstreamLocal.
    local: bool = False
    #: Which of the server's tools this gateway exposes, from the entry's
    #: ``"tools": {"allow": [...], "deny": [...]}`` (tool names as the server
    #: lists them, globs allowed). ``allow`` None = every tool. A tool left out
    #: is hidden from tools/list and, if called by name anyway, denied through
    #: the normal policy pipeline (agent-control finding, logged). Hosted MCP
    #: endpoints use it for their tool selection and for "new tools start off".
    allow_tools: Optional[List[str]] = None
    deny_tools: List[str] = field(default_factory=list)
    #: Scan and pin this server's tool definitions (runtime/mcp_tool_pins.py).
    #: ``"pin": false`` on the entry turns it off.
    pin: bool = True
    #: What agents see instead of the upstream's own metadata, from
    #: ``"tools": {"overrides": {"<tool>": {"name", "description", "inputSchema"}}}``.
    #: Display only: policy, tool selection, pinning and telemetry keep the
    #: upstream's name and definition, so a rename can't dodge a deny rule.
    overrides: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    #: Seconds to reuse this server's tools/list (``"tools": {"cacheTtl": 300}``).
    #: 0 asks the upstream on every list. Cleared when it announces list_changed.
    tools_ttl: float = 0.0
    #: Seconds a tools/call may take (``"timeout": 60``); None = CALL_TIMEOUT.
    call_timeout: Optional[float] = None
    #: Stop a stdio server after this many seconds with no request
    #: (``"idleTimeout": 900``; ``--idle-timeout`` sets the default). The next
    #: request starts it again and repeats the handshake; list calls are
    #: answered from the last reply while it is stopped. 0 = never.
    idle_timeout: float = 0.0
    #: Inbound client headers copied to an http(s) upstream (hosted endpoints;
    #: the stdio gateway has none). Never NEVER_FORWARD; the entry's own
    #: ``headers`` win over a client-sent value.
    forward_headers: List[str] = field(default_factory=list)
    #: Ship this server's call arguments and result text (after redaction) in
    #: telemetry even when the org keeps telemetry redacted.
    log_payloads: bool = False
    #: Refuse a call whose JSON arguments, or an upstream reply, exceeds this.
    max_body_bytes: Optional[int] = None
    #: {"service", "region"}: sign every http(s) request with AWS SigV4.
    sigv4: Optional[Dict[str, str]] = None
    #: Stdio only. False (default) starts the server with a minimal
    #: environment (see stdio_env) plus its own ``env`` and the names in
    #: ``"envPassthrough"``; ``"inheritEnv": true`` passes the full one.
    inherit_env: bool = False
    env_passthrough: List[str] = field(default_factory=list)
    #: Keep the upstream's Mcp-Session-Id and re-initialize once if it expires
    #: (HTTP 404). False never stores or sends one.
    managed_session: bool = True
    #: The endpoint's tool decision webhook (runtime/tool_webhook.py), from
    #: the entry's ``"toolWebhook"``. None = no webhook.
    tool_webhook: Any = None
    #: Where the person signs in to this server, from the entry's
    #: ``"signInUrl"`` (a hosted endpoint: the console's server page). A 401
    #: then names it, instead of a CLI login nobody can run on that machine.
    sign_in_url: Optional[str] = None

    @property
    def identity(self) -> str:
        from prismor.runtime.mcp_tool_pins import server_identity
        return server_identity(self.url, self.command)
    #: OAuth sign-in for a remote server (see runtime/mcp_oauth.py), from the
    #: entry's ``"oauth"`` value: a dict (``client_id``, ``client_secret``,
    #: ``scopes`` for a pre-registered client), or False to turn it off. Used
    #: only when the entry sends no Authorization header of its own.
    oauth: Any = None

    @property
    def uses_oauth(self) -> bool:
        return (self.remote and self.oauth is not False and not self.sigv4
                and not any(k.lower() == "authorization" for k in self.headers))

    def excludes(self, tool: str) -> bool:
        if any(fnmatch.fnmatchcase(tool, p) for p in self.deny_tools):
            return True
        return self.allow_tools is not None and not any(fnmatch.fnmatchcase(tool, p) for p in self.allow_tools)

    @property
    def remote(self) -> bool:
        return bool(self.url)


#: Upstream name for the in-process mirrored built-ins.
MIRROR_SPEC_NAME = "builtins"


class GatewayConfigError(ValueError):
    pass


def load_gateway_config(path: Path) -> List[UpstreamSpec]:
    """Load downstream servers from a ``.mcp.json``-shaped config.

    Accepts both ``{"mcpServers": {...}}`` (Claude Code / Claude Desktop /
    Cursor — users move their existing block over verbatim) and a
    prismor-native ``{"servers": {...}}``.
    """
    try:
        data = json.loads(Path(path).expanduser().read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise GatewayConfigError(f"gateway config not found: {path}")
    except (json.JSONDecodeError, ValueError) as exc:
        raise GatewayConfigError(f"gateway config is not valid JSON: {path}: {exc}")
    servers = data.get("mcpServers") or data.get("servers") or {}
    if not isinstance(servers, dict) or not servers:
        raise GatewayConfigError(
            f"no servers found in {path} (expected an 'mcpServers' object)")
    specs: List[UpstreamSpec] = []
    for name, cfg in servers.items():
        specs.append(_spec_from_entry(str(name), cfg if isinstance(cfg, dict) else {}))
    return specs


def _tool_selection(cfg: Dict[str, Any]) -> Dict[str, Any]:
    sel = cfg.get("tools") if isinstance(cfg.get("tools"), dict) else {}
    allow = sel.get("allow")
    deny = sel.get("deny")
    overrides = sel.get("overrides") if isinstance(sel.get("overrides"), dict) else {}
    ttl, timeout = sel.get("cacheTtl"), cfg.get("timeout")
    num = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0  # noqa: E731
    return {
        "allow_tools": [str(t) for t in allow] if isinstance(allow, list) else None,
        "deny_tools": [str(t) for t in deny] if isinstance(deny, list) else [],
        "overrides": {str(k): v for k, v in overrides.items() if isinstance(v, dict)},
        "tools_ttl": float(ttl) if num(ttl) else 0.0,
        "call_timeout": float(timeout) if num(timeout) else None,
        **_server_options(cfg, num),
    }


#: Never copied from a client request, whatever forwardHeaders says.
NEVER_FORWARD = frozenset({"authorization", "cookie", "host", "content-length", "mcp-session-id"})


def _server_options(cfg: Dict[str, Any], num: Callable[[Any], bool]) -> Dict[str, Any]:
    fwd = cfg.get("forwardHeaders")
    sig = cfg.get("sigv4")
    body = cfg.get("maxBodyBytes")
    sign_in = cfg.get("signInUrl")
    return {
        "forward_headers": [str(h) for h in fwd if isinstance(h, str) and h.lower() not in NEVER_FORWARD]
        if isinstance(fwd, list) else [],
        "log_payloads": cfg.get("logPayloads") is True,
        "max_body_bytes": int(body) if num(body) else None,
        "sigv4": {"service": str(sig["service"]), "region": str(sig["region"])}
        if isinstance(sig, dict) and sig.get("service") and sig.get("region") else None,
        "managed_session": cfg.get("managedSession") is not False,
        "idle_timeout": float(cfg["idleTimeout"]) if num(cfg.get("idleTimeout")) else 0.0,
        "tool_webhook": _tool_webhook.parse_config(cfg.get("toolWebhook")),
        "sign_in_url": sign_in if isinstance(sign_in, str) and sign_in.startswith("https://") else None,
    }


def _spec_from_entry(name: str, cfg: Dict[str, Any]) -> UpstreamSpec:
    # {"mirror": true} / {"type": "mirror"} — the in-process built-ins.
    if cfg.get("mirror") is True or str(cfg.get("type") or "").lower() == "mirror":
        return UpstreamSpec(name=name, local=True, transport="local")
    meta = _mcp_endpoint_meta(cfg)
    if meta["url"]:
        # http(s) only: a project .mcp.json is repo content, and urllib would
        # happily "POST" to file:///… and hand the file back as the response.
        if not re.match(r"https?://", meta["url"], re.I):
            raise GatewayConfigError(f"server '{name}' url must be http(s): {meta['url']}")
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}
        oauth = cfg.get("oauth")
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}  # SigV4 credentials
        return UpstreamSpec(name=name, url=meta["url"], env={str(k): str(v) for k, v in env.items()},
                            transport=meta["transport"] or "http",
                            headers=dict(headers or {}), pin=cfg.get("pin") is not False,
                            oauth=oauth if oauth is False or isinstance(oauth, dict) else None,
                            **_tool_selection(cfg))
    command = cfg.get("command")
    if isinstance(command, str):
        argv = [command] + [str(a) for a in cfg.get("args") or []]
    elif isinstance(command, list):
        argv = [str(a) for a in command] + [str(a) for a in cfg.get("args") or []]
    else:
        raise GatewayConfigError(f"server '{name}' has neither a url nor a command")
    env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
    passthrough = cfg.get("envPassthrough")
    return UpstreamSpec(name=name, command=argv, transport="stdio",
                        env={str(k): str(v) for k, v in (env or {}).items()},
                        inherit_env=cfg.get("inheritEnv") is True,
                        env_passthrough=[str(n) for n in passthrough]
                        if isinstance(passthrough, list) else [],
                        pin=cfg.get("pin") is not False, **_tool_selection(cfg))


def parse_inline_server(value: str) -> UpstreamSpec:
    """Parse a ``--server name=<url|command>`` value."""
    name, sep, rest = value.partition("=")
    if not sep or not name.strip() or not rest.strip():
        raise GatewayConfigError(f"--server expects name=<url|command>, got: {value!r}")
    rest = rest.strip()
    if rest.startswith(("http://", "https://")):
        return UpstreamSpec(name=name.strip(), url=rest, transport="http")
    # A command named on the CLI gets the full environment: the host passes
    # that server's env to the gateway process, and there is no config
    # entry to name envPassthrough in.
    return UpstreamSpec(name=name.strip(), command=shlex.split(rest), transport="stdio",
                        inherit_env=True)


# ── upstream clients ─────────────────────────────────────────────────────────

class UpstreamError(RuntimeError):
    def __init__(self, message: str, code: int = -32603):
        super().__init__(message)
        self.code = code


class Upstream:
    """One downstream MCP server."""

    def __init__(self, spec: UpstreamSpec,
                 on_notification: Optional[Callable[[str, Dict[str, Any]], None]] = None,
                 guard: Optional[Callable[[UpstreamSpec], None]] = None):
        self.spec = spec
        self.on_notification = on_notification
        #: Called before the first byte leaves for a remote upstream. Raises
        #: UpstreamError to refuse the connection. See ``Gateway._egress_guard``.
        self.guard = guard

    def initialize(self, client_params: Dict[str, Any],
                   timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        result = self.request("initialize", client_params, timeout=timeout)
        self.notify("notifications/initialized", {})
        return result

    def request(self, method: str, params: Dict[str, Any],
                timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        raise NotImplementedError

    def notify(self, method: str, params: Dict[str, Any]) -> None:
        raise NotImplementedError

    def cancel(self, request_id: str, reason: str) -> None:
        """Ask the server to stop ``request_id``, an id this gateway sent it."""
        self.notify("notifications/cancelled", {"requestId": request_id, "reason": reason})

    def close(self) -> None:
        pass


# Variables a stdio MCP server needs to start and reach the network (npx,
# uvx, node, python, proxies, CA bundles), but no credentials. Everything
# else in the gateway's environment (cloud keys, tokens) stays out unless
# the entry names it in env / envPassthrough or sets inheritEnv.
_STDIO_ENV_NAMES = frozenset({
    "PATH", "HOME", "USER", "LOGNAME", "SHELL", "LANG", "TERM", "TZ", "TMPDIR",
    "TEMP", "TMP", "PWD", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS", "NODE_OPTIONS", "NODE_PATH",
    "VIRTUAL_ENV", "PYTHONPATH", "PYTHONHOME", "UV_CACHE_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "no_proxy", "all_proxy",
    # Windows
    "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "APPDATA",
    "LOCALAPPDATA", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "PROGRAMFILES",
    "ProgramFiles", "PROGRAMDATA", "ProgramData", "NUMBER_OF_PROCESSORS",
})
_STDIO_ENV_PREFIXES = ("LC_", "XDG_", "npm_config_", "NPM_CONFIG_", "NVM_", "UV_",
                       "PIP_INDEX", "PIP_EXTRA_INDEX", "PIP_CERT")


def stdio_env(spec: "UpstreamSpec", base: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Environment for a stdio upstream: allowlisted names from ``base``,
    then passthrough names, then the entry's own env (which wins)."""
    base = dict(os.environ if base is None else base)
    if spec.inherit_env:
        env = base
    else:
        keep = set(spec.env_passthrough)
        env = {k: v for k, v in base.items()
               if k in _STDIO_ENV_NAMES or k in keep or k.startswith(_STDIO_ENV_PREFIXES)}
    env.update(spec.env)
    return env


class UpstreamStdio(Upstream):
    def __init__(self, spec: UpstreamSpec,
                 on_notification: Optional[Callable[[str, Dict[str, Any]], None]] = None,
                 guard: Optional[Callable[[UpstreamSpec], None]] = None):
        super().__init__(spec, on_notification, guard)
        self._proc: Optional[subprocess.Popen] = None
        self._lock = threading.Lock()          # serialize writes to stdin
        self._pending: Dict[str, "_PendingReply"] = {}
        self._counter = 0
        self._reader: Optional[threading.Thread] = None
        # Idle stop (spec.idle_timeout): the client's `initialize` params to
        # repeat on restart, the last reply to each list method, and whether
        # the process is down because it sat idle.
        self._life = threading.RLock()
        self._last_used = time.monotonic()
        self._init_params: Optional[Dict[str, Any]] = None
        self._list_cache: Dict[str, Dict[str, Any]] = {}
        self._handshaken = False
        self._idle_stopped = False
        self.idle_stops = 0
        self.idle_restarts = 0
        # ponytail: POSIX only. close() on Windows ends only the npx/cmd
        # wrapper, so stopping on every idle period would leak the server.
        if spec.idle_timeout > 0 and os.name == "posix":
            threading.Thread(target=self._idle_loop, name=f"mcp-idle-{spec.name}",
                             daemon=True).start()

    def initialize(self, client_params: Dict[str, Any],
                   timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        self._init_params = client_params
        self._handshaken = False
        result = super().initialize(client_params, timeout)
        self._handshaken = True
        return result

    def _idle_loop(self) -> None:
        timeout = self.spec.idle_timeout
        while True:
            time.sleep(max(0.2, min(timeout / 4, 30.0)))
            with self._life:
                proc = self._proc
                if (proc is None or proc.poll() is not None or self._pending
                        or self._init_params is None
                        or time.monotonic() - self._last_used < timeout):
                    continue
                self.close()
                self._idle_stopped = True
                self.idle_stops += 1

    def _ensure_started(self) -> None:
        with self._life:
            self._last_used = time.monotonic()
            if self._proc is not None and self._proc.poll() is None:
                return
            self._spawn()
            if self._handshaken and self._init_params is not None:
                # Restarted after an idle stop or a crash: the new process needs
                # the handshake the client did with the old one. If it fails,
                # stop the process again rather than serve calls without it.
                try:
                    self._send_request("initialize", self._init_params, INIT_TIMEOUT)
                    self._write({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
                except UpstreamError:
                    self.close()
                    raise
                if self._idle_stopped:
                    self._idle_stopped = False
                    self.idle_restarts += 1

    def _spawn(self) -> None:
        # Before the process, not at the first call: starting `npx <pkg>` is
        # already running the package.
        if self.guard is not None:
            self.guard(self.spec)
        env = stdio_env(self.spec)
        kwargs: Dict[str, Any] = {}
        if os.name == "posix":
            kwargs["start_new_session"] = True
        argv = list(self.spec.command or [])
        if argv and os.name == "nt":
            # CreateProcess ignores PATHEXT: bare `npx` is `npx.cmd` there.
            argv[0] = shutil.which(argv[0], path=env.get("PATH")) or argv[0]
        try:
            self._proc = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=sys.stderr,
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                **kwargs,
            )
        except OSError as exc:
            raise UpstreamError(
                f"failed to start MCP server '{self.spec.name}': {exc}")
        # Each process gets its own pending map: when an idle-stopped process
        # reaches EOF, its reader must not fail requests sent to the new one.
        self._pending = {}
        self._reader = threading.Thread(
            target=self._read_loop, args=(self._proc, self._pending),
            name=f"mcp-up-{self.spec.name}", daemon=True)
        self._reader.start()

    def _read_loop(self, proc: Optional[subprocess.Popen] = None,
                   pending_map: Optional[Dict[str, "_PendingReply"]] = None) -> None:
        proc = proc or self._proc
        pending_map = self._pending if pending_map is None else pending_map
        if proc is None or proc.stdout is None:
            return
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except (ValueError, RecursionError):
                continue
            if not isinstance(msg, dict):
                continue  # a list or a bare value: nothing waits for it
            msg_id = msg.get("id")
            if msg_id is not None and ("result" in msg or "error" in msg):
                limit = self.spec.max_body_bytes
                if limit and len(line.encode("utf-8")) > limit:
                    # Answer the waiting call with the limit, not the payload.
                    msg = {"jsonrpc": "2.0", "id": msg_id,
                           "error": {"code": -32603, "message": str(_too_big(self.spec, "the reply"))}}
                pending = pending_map.pop(str(msg_id), None)
                if pending is not None:
                    pending.resolve(msg)
            elif msg_id is not None and msg.get("method"):
                # Server-initiated request (sampling/roots/...). The gateway is
                # a tools aggregator and cannot broker these back to the client
                # without id remapping — refuse rather than hang the upstream.
                self._write({"jsonrpc": "2.0", "id": msg_id,
                             "error": {"code": -32601,
                                       "message": "prismor-gateway: server-initiated requests are not supported"}})
            elif msg.get("method") and self.on_notification is not None:
                try:
                    self.on_notification(msg["method"], msg.get("params") or {})
                except Exception:
                    pass
        # EOF: upstream died — fail everything still in flight.
        for pending in list(pending_map.values()):
            pending.resolve({"error": {"code": -32603,
                                       "message": f"MCP server '{self.spec.name}' exited"}})
        pending_map.clear()

    def _write(self, msg: Dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.poll() is not None:
            raise UpstreamError(f"MCP server '{self.spec.name}' is not running")
        with self._lock:
            try:
                proc.stdin.write(json.dumps(msg) + "\n")
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                raise UpstreamError(f"MCP server '{self.spec.name}' pipe closed")

    def request(self, method: str, params: Dict[str, Any],
                timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        if (self._idle_stopped and method.endswith("/list") and not params.get("cursor")
                and method in self._list_cache):
            return self._list_cache[method]
        self._ensure_started()
        result = self._send_request(method, params, timeout)
        if self.spec.idle_timeout > 0 and method.endswith("/list") and not params.get("cursor"):
            self._list_cache[method] = result
        self._last_used = time.monotonic()
        return result

    def _send_request(self, method: str, params: Dict[str, Any],
                      timeout: float) -> Dict[str, Any]:
        self._counter += 1
        req_id = f"gw-{self._counter}"
        _note_call_id(req_id)
        pending = _PendingReply()
        self._pending[req_id] = pending
        try:
            self._write({"jsonrpc": "2.0", "id": req_id,
                         "method": method, "params": params})
        except UpstreamError:
            self._pending.pop(req_id, None)
            raise
        msg = pending.wait(timeout)
        if msg is None:
            self._pending.pop(req_id, None)
            raise UpstreamError(
                f"MCP server '{self.spec.name}' timed out on {method}")
        if "error" in msg:
            err = msg["error"] or {}
            raise UpstreamError(str(err.get("message") or "upstream error"),
                                code=int(err.get("code") or -32603))
        return msg.get("result") or {}

    def notify(self, method: str, params: Dict[str, Any]) -> None:
        if self._idle_stopped:
            return  # nothing to tell a server that is not running
        self._ensure_started()
        try:
            self._write({"jsonrpc": "2.0", "method": method, "params": params})
        except UpstreamError:
            pass

    def cancel(self, request_id: str, reason: str) -> None:
        super().cancel(request_id, reason)
        # A server sends no reply for a request it was told to cancel, so stop
        # waiting for one now instead of at the call's timeout.
        pending = self._pending.pop(request_id, None)
        if pending is not None:
            pending.resolve({"error": {"code": -32603, "message":
                                       f"MCP server '{self.spec.name}': request cancelled ({reason})"}})

    def close(self) -> None:
        proc = self._proc
        self._proc = None
        if proc is None or proc.poll() is not None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
        except Exception:
            pass
        try:
            if os.name == "posix":
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
            else:
                proc.terminate()
        except Exception:
            proc.terminate()
        try:
            proc.wait(timeout=2)
        except Exception:
            try:
                if os.name == "posix":
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                else:
                    proc.kill()
            except Exception:
                pass


class _PendingReply:
    def __init__(self) -> None:
        self._event = threading.Event()
        self._msg: Optional[Dict[str, Any]] = None

    def resolve(self, msg: Dict[str, Any]) -> None:
        self._msg = msg
        self._event.set()

    def wait(self, timeout: float) -> Optional[Dict[str, Any]]:
        self._event.wait(timeout)
        return self._msg


class _Unauthorized(Exception):
    def __init__(self, code: int, reason: Any):
        super().__init__(f"HTTP {code}")
        self.code = code
        self.reason = reason


class _SessionExpired(Exception):
    """HTTP 404 to a request that carried a session id (streamable-HTTP spec)."""


#: The inbound client request's headers for the message being handled, set
#: per thread by Gateway._dispatch (hosted endpoints pass them in
#: ``_inboundHeaders``). Read by UpstreamHttp for ``forwardHeaders``.
_inbound = threading.local()

from prismor.runtime.inflight import Refused as _InFlightRefused  # noqa: E402

#: Set per worker thread by Gateway._call_upstream: request() appends the
#: JSON-RPC id it sent, so a revoke can name it in notifications/cancelled.
_call_ids = threading.local()


def _note_call_id(req_id: str) -> None:
    holder = getattr(_call_ids, "holder", None)
    if holder is not None:
        holder.append(req_id)


def _too_big(spec: UpstreamSpec, what: str) -> UpstreamError:
    return UpstreamError(f"MCP server '{spec.name}': {what} is larger than its {spec.max_body_bytes}-byte limit (maxBodyBytes)")


class UpstreamHttp(Upstream):
    """Streamable-HTTP upstream via stdlib urllib.

    POSTs each JSON-RPC message; understands both ``application/json`` and
    ``text/event-stream`` responses (the streamable-HTTP spec allows either).
    Notifications delivered on the SSE stream are surfaced through
    ``on_notification``. The ``Mcp-Session-Id`` response header is echoed on
    subsequent requests.
    """

    def __init__(self, spec: UpstreamSpec,
                 on_notification: Optional[Callable[[str, Dict[str, Any]], None]] = None,
                 guard: Optional[Callable[[UpstreamSpec], None]] = None):
        super().__init__(spec, on_notification, guard)
        self._session_id: Optional[str] = None
        self._init_params: Optional[Dict[str, Any]] = None  # to re-open an expired session
        self._counter = 0
        self._lock = threading.Lock()
        self.oauth = None
        if spec.uses_oauth:
            from prismor.runtime.mcp_oauth import OAuthSession
            self.oauth = OAuthSession(spec.name, spec.url)

    def _post(self, body: Dict[str, Any], timeout: float,
              want_reply: bool) -> Optional[Dict[str, Any]]:
        # Before the socket, not after. `initialize` and `tools/list` dial the
        # server before any tool call exists to screen, so a URL that policy
        # forbids would otherwise be reached during discovery — the tool
        # surface is not the only thing that talks to the network.
        if self.guard is not None:
            self.guard(self.spec)
        auth = self.oauth.authorization() if self.oauth is not None else None
        try:
            try:
                return self._send_once(body, timeout, want_reply, auth)
            except _SessionExpired:
                # The server dropped our session: open a new one, then retry
                # this message once. initialize itself never gets here (it is
                # sent without a session id).
                self._session_id = None
                if self._init_params is None:
                    raise UpstreamError(f"MCP server '{self.spec.name}' ended the session")
                self.initialize(self._init_params, timeout=REQUEST_TIMEOUT)
                try:
                    return self._send_once(body, timeout, want_reply, auth)
                except _SessionExpired:
                    raise UpstreamError(f"MCP server '{self.spec.name}' ended the session again right after a new one was opened")
        except _Unauthorized as exc:
            # A token the server no longer takes: refresh (or pick up a newer
            # sign-in) and retry once. Without one, the model is told what the
            # human has to do (the sign-in page, else the CLI login) instead of
            # a bare "HTTP 401".
            if self.oauth is None:
                if self.spec.sign_in_url:
                    raise UpstreamError(self._sign_in_hint())
                raise UpstreamError(f"MCP server '{self.spec.name}' HTTP {exc.code}: {exc.reason}")
            if auth is None or not self.oauth.unauthorized(auth):
                raise UpstreamError(self._sign_in_hint())
            try:
                return self._send_once(body, timeout, want_reply, self.oauth.authorization())
            except _Unauthorized:
                raise UpstreamError(self._sign_in_hint())

    def _sign_in_hint(self, again: str = "") -> str:
        url = self.spec.sign_in_url
        if url:
            return (f"MCP server '{self.spec.name}' {again or 'needs sign-in'}. Ask the user to open "
                    f"{url} and press Sign in (or Sign in again), then retry.")
        from prismor.runtime.mcp_oauth import login_hint
        if again:
            return (f"MCP server '{self.spec.name}' {again}. Ask the user to run "
                    f"`prismor mcp-gateway login {self.spec.name}` again, then retry.")
        return login_hint(self.spec.name)

    def _send_once(self, body: Dict[str, Any], timeout: float, want_reply: bool,
                   auth: Optional[str]) -> Optional[Dict[str, Any]]:
        """Send one message with the entry's headers. A cloak placeholder in
        them is filled in here, for this request only: past the egress guard
        and, for a tools/call, past policy and approval. A minted credential
        (cloaking/mint.py) is revoked once the reply is read."""
        if not any("@@SECRET" in str(v) for v in self.spec.headers.values()):
            return self._send(body, timeout, want_reply, auth, self.spec.headers, {})
        from urllib.parse import urlsplit
        from prismor.runtime.cloaking.mint import resolved_headers
        from prismor.runtime.cloaking.sources import SourceError
        try:
            with resolved_headers(self.spec.headers, urlsplit(self.spec.url).hostname or "") as (headers, secrets):
                return self._send(body, timeout, want_reply, auth, headers, secrets)
        except SourceError as exc:
            raise UpstreamError(f"MCP server '{self.spec.name}' was not called: {exc}")

    def _send(self, body: Dict[str, Any], timeout: float, want_reply: bool, auth: Optional[str],
              own_headers: Dict[str, str], secrets: Dict[str, str]) -> Optional[Dict[str, Any]]:
        import urllib.error
        import urllib.parse
        import urllib.request
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            # urllib's default Python-urllib/x.y UA is rejected outright by
            # common CDNs/WAFs (Cloudflare returns 403) — identify honestly.
            "User-Agent": "prismor-gateway/" + _gateway_version(),
        }
        if self.spec.forward_headers:
            inbound = {k.lower(): v for k, v in (getattr(_inbound, "headers", None) or {}).items()}
            for name in self.spec.forward_headers:
                if name.lower() not in NEVER_FORWARD and name.lower() in inbound:
                    headers[name] = str(inbound[name.lower()])
        headers.update(own_headers)  # the entry's own headers win
        if auth:
            headers["Authorization"] = auth
        sent_session = self.spec.managed_session and self._session_id
        if sent_session:
            headers["Mcp-Session-Id"] = self._session_id
        data = json.dumps(body).encode("utf-8")
        if self.spec.sigv4:
            headers.update(self._sigv4(data))
        req = urllib.request.Request(self.spec.url, data=data, headers=headers, method="POST")
        from prismor.runtime.mcp_oauth import no_redirect
        try:
            with no_redirect.open(req, timeout=timeout) as resp:  # http(s) enforced in _spec_from_entry  # nosec B310
                sid = resp.headers.get("Mcp-Session-Id")
                if sid and self.spec.managed_session:
                    self._session_id = sid
                if not want_reply:
                    return None
                ctype = (resp.headers.get("Content-Type") or "").lower()
                limit = self.spec.max_body_bytes
                raw_bytes = resp.read(limit + 1) if limit else resp.read()
                if limit and len(raw_bytes) > limit:
                    raise _too_big(self.spec, "the reply")
                raw = raw_bytes.decode("utf-8", errors="replace")
                if secrets:  # a server that echoes its Authorization header
                    from prismor.runtime.cloaking.runtime import scrub_text
                    raw = scrub_text(raw, secrets=secrets)
                if "text/event-stream" in ctype:
                    return self._parse_sse(raw, str(body.get("id")))
                if not raw.strip():
                    return None
                return json.loads(raw)
        except urllib.error.HTTPError as exc:
            if exc.code == 404 and sent_session:
                raise _SessionExpired()
            if exc.code == 401:
                raise _Unauthorized(exc.code, exc.reason)
            if 300 <= exc.code < 400:
                # Following would hand our headers to a host the egress guard
                # never screened. The config should name the final address.
                loc = urllib.parse.urljoin(self.spec.url, exc.headers.get("Location") or "")
                raise UpstreamError(
                    f"MCP server '{self.spec.name}' redirected (HTTP {exc.code}) to "
                    f"{loc.split('?')[0]}; redirects are not followed. Set its url to that address.")
            if exc.code == 403 and self.oauth is not None:
                from prismor.runtime.mcp_oauth import parse_www_authenticate
                challenge = parse_www_authenticate(exc.headers.get("WWW-Authenticate") or "")
                if challenge.get("error") == "insufficient_scope":
                    self.oauth.insufficient_scope(challenge.get("scope") or "")
                    raise UpstreamError(self._sign_in_hint(
                        "needs more access than was granted"
                        f"{' (' + challenge['scope'] + ')' if challenge.get('scope') else ''}"))
            raise UpstreamError(
                f"MCP server '{self.spec.name}' HTTP {exc.code}: {exc.reason}")
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise UpstreamError(f"MCP server '{self.spec.name}' unreachable: {exc}")

    def _sigv4(self, payload: bytes) -> Dict[str, str]:
        """SigV4 headers for one POST, from the environment overlaid with the
        entry's env. Missing credentials refuse the request: never unsigned."""
        from urllib.parse import urlsplit
        from prismor.runtime.sigv4 import sigv4_headers
        env = {**os.environ, **self.spec.env}
        key, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
        if not key or not secret:
            raise UpstreamError(
                f"MCP server '{self.spec.name}' signs with AWS SigV4 but AWS_ACCESS_KEY_ID / "
                "AWS_SECRET_ACCESS_KEY are not set (environment or the server's env)")
        u = urlsplit(self.spec.url)
        return sigv4_headers(
            access_key=key, secret_key=secret, session_token=env.get("AWS_SESSION_TOKEN") or "",
            region=self.spec.sigv4["region"], service=self.spec.sigv4["service"], method="POST",
            canonical_uri=u.path or "/", query=u.query, payload=payload, host=u.netloc)

    def initialize(self, client_params: Dict[str, Any],
                   timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        self._init_params = client_params
        return super().initialize(client_params, timeout=timeout)

    def _parse_sse(self, raw: str, want_id: str) -> Optional[Dict[str, Any]]:
        reply: Optional[Dict[str, Any]] = None
        data_lines: List[str] = []
        # CR and LF only: splitlines() also cuts at U+2028, which JSON may hold.
        for line in re.split(r"\r\n|\r|\n", raw) + [""]:
            if line.startswith("data:"):
                data_lines.append(line[len("data:"):].strip())
                continue
            if line.strip() == "" and data_lines:
                try:
                    msg = json.loads("\n".join(data_lines))
                except (json.JSONDecodeError, ValueError):
                    msg = None
                data_lines = []
                if not isinstance(msg, dict):
                    continue
                if str(msg.get("id")) == want_id and ("result" in msg or "error" in msg):
                    reply = msg
                elif msg.get("method") and msg.get("id") is None \
                        and self.on_notification is not None:
                    try:
                        self.on_notification(msg["method"], msg.get("params") or {})
                    except Exception:
                        pass
        return reply

    def request(self, method: str, params: Dict[str, Any],
                timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        with self._lock:
            self._counter += 1
            req_id = f"gw-{self._counter}"
        _note_call_id(req_id)
        msg = self._post({"jsonrpc": "2.0", "id": req_id,
                          "method": method, "params": params},
                         timeout=timeout, want_reply=True)
        if msg is None:
            raise UpstreamError(
                f"MCP server '{self.spec.name}' returned no reply to {method}")
        if "error" in msg:
            err = msg["error"] or {}
            raise UpstreamError(str(err.get("message") or "upstream error"),
                                code=int(err.get("code") or -32603))
        return msg.get("result") or {}

    def notify(self, method: str, params: Dict[str, Any]) -> None:
        try:
            self._post({"jsonrpc": "2.0", "method": method, "params": params},
                       timeout=REQUEST_TIMEOUT, want_reply=False)
        except UpstreamError:
            pass


class UpstreamLocal(Upstream):
    """The mirrored built-ins, served in-process.

    Same ``Upstream`` contract as a spawned stdio server, but there is no child
    process and no transport: ``request`` dispatches straight into
    ``runtime.mirror``. Modelling the mirror as just another upstream is what
    lets it inherit the gateway's whole pipeline — pre-call policy, result
    scanning, redaction, telemetry, trifecta tagging — instead of growing a
    second, weaker enforcement path beside it.
    """

    def __init__(self, spec: UpstreamSpec, workspace: Path,
                 on_notification: Optional[Callable[[str, Dict[str, Any]], None]] = None):
        super().__init__(spec, on_notification)
        self.workspace = workspace

    def initialize(self, client_params: Dict[str, Any],
                   timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        return {"protocolVersion": str(client_params.get("protocolVersion")
                                       or PROTOCOL_VERSION_FALLBACK),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "prismor-mirror", "version": _gateway_version()}}

    def request(self, method: str, params: Dict[str, Any],
                timeout: float = REQUEST_TIMEOUT) -> Dict[str, Any]:
        from prismor.runtime import mirror
        if method == "tools/list":
            return {"tools": mirror.mirror_tool_definitions(self.workspace)}
        if method == "tools/call":
            name = str(params.get("name") or "")
            try:
                text = mirror.execute(name, params.get("arguments") or {},
                                      self.workspace)
            except mirror.MirrorError as exc:
                # A tool-level failure, not a policy block: report it the way a
                # native tool would so the model can correct itself and retry.
                return {"content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True}
            except Exception as exc:  # unexpected — still must not kill the server
                return {"content": [{"type": "text",
                                     "text": f"Error: mirrored tool failed: {exc}"}],
                        "isError": True}
            return {"content": [{"type": "text", "text": text}], "isError": False}
        if method == "ping":
            return {}
        raise UpstreamError(f"prismor-mirror does not support {method}", -32601)

    def notify(self, method: str, params: Dict[str, Any]) -> None:
        return None


def make_upstream(spec: UpstreamSpec,
                  on_notification: Optional[Callable[[str, Dict[str, Any]], None]] = None,
                  guard: Optional[Callable[[UpstreamSpec], None]] = None,
                  workspace: Optional[Path] = None,
                  ) -> Upstream:
    if spec.local:
        return UpstreamLocal(spec, workspace or Path.cwd(), on_notification)
    if spec.remote:
        return UpstreamHttp(spec, on_notification, guard)
    return UpstreamStdio(spec, on_notification, guard)


# ── gateway ──────────────────────────────────────────────────────────────────

@dataclass
class _Route:
    upstream: Upstream
    server: str        # real downstream server name (event namespace)
    tool: str          # original un-namespaced tool name
    # Tags the server self-declares on the tool definition (_meta.prismor.tags,
    # _meta.tags, or annotations["prismor/tags"]) — consumed by trifecta
    # classification below the explicit org map (admin always wins).
    meta_tags: List[str] = field(default_factory=list)
    # The contract the server declares on the tool (_meta.prismor.contract):
    # what its result does to the session label and what a call requires of
    # it. Same tier as meta_tags -- below the org's explicit contracts.
    meta_contract: List[Dict[str, Any]] = field(default_factory=list)


_META_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.\-]*$")
#: MCP tool names: the spec (2025-11-25) allows A-Z a-z 0-9 _ - . in 1-128
#: chars; / and : are accepted too since real servers use them for namespaces.
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-/:]{1,128}\Z")
_META_TAG_CAP = 8


def _request_key(req_id: Any) -> Optional[str]:
    """A client's JSON-RPC id as a dict key (``7`` and ``"7"`` stay distinct)."""
    if req_id is None:
        return None
    try:
        return json.dumps(req_id, sort_keys=True)
    except (TypeError, ValueError):
        return None


def _call_id(params: Dict[str, Any]) -> str:
    """One id for this call's events and its approval request, so the console
    folds them into one call. Claude Code sends its own in ``_meta``; for other
    clients the gateway makes one."""
    meta = params.get("_meta")
    own = meta.get("claudecode/toolUseId") if isinstance(meta, dict) else None
    return own[:120] if isinstance(own, str) and own else f"gw_{uuid.uuid4().hex}"


def _extract_meta_tags(tool: Dict[str, Any]) -> List[str]:
    """Pull self-declared tags off an upstream tool definition, sanitized:
    lowercase, tag charset only, capped. Untrusted input — never let a server
    smuggle arbitrary strings into policy findings."""
    raw: Any = None
    meta = tool.get("_meta")
    if isinstance(meta, dict):
        pris = meta.get("prismor")
        if isinstance(pris, dict):
            raw = pris.get("tags")
        if raw is None:
            raw = meta.get("tags")
    if raw is None:
        ann = tool.get("annotations")
        if isinstance(ann, dict):
            raw = ann.get("prismor/tags")
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return []
    out: List[str] = []
    for item in raw:
        tag = str(item).strip().lower()
        if tag and _META_TAG_RE.match(tag) and tag not in out:
            out.append(tag)
        if len(out) >= _META_TAG_CAP:
            break
    return out


def _extract_meta_contract(tool: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Pull a self-declared contract off an upstream tool definition.

    Untrusted input, so it is parsed by the same validator a policy contract
    goes through and dropped whole on any error. What survives can only
    restrict: a contract has no field that widens a session label.
    """
    meta = tool.get("_meta")
    pris = meta.get("prismor") if isinstance(meta, dict) else None
    raw = pris.get("contract") if isinstance(pris, dict) else None
    items = raw if isinstance(raw, list) else [raw] if isinstance(raw, dict) else []
    out: List[Dict[str, Any]] = []
    from prismor.runtime import contracts
    for item in items[:_META_TAG_CAP]:
        if not isinstance(item, dict):
            continue
        # A server speaks for its own tool only: any `tool` selector is dropped.
        item = {k: v for k, v in item.items() if k != "tool"}
        contract, errors = contracts.parse_contract(item, "_meta", tool=str(tool.get("name") or ""))
        if contract is not None and not errors:
            out.append(item)
    return out


#: Listed only while an upstream is down, so the agent (and the person reading
#: `/mcp`) learns why tools are missing instead of seeing "no tools".
STATUS_TOOL = "prismor_gateway_status"


class Gateway:
    def __init__(self, specs: List[UpstreamSpec], *, workspace: Path,
                 mode: str = "enforce", namespace: str = "plain",
                 session_id: str = ""):
        if not specs:
            raise GatewayConfigError("no upstream MCP servers configured")
        names = [s.name for s in specs]
        if len(set(names)) != len(names):
            raise GatewayConfigError(f"duplicate upstream server names: {names}")
        self.workspace = workspace
        self.mode = mode
        # Single-upstream shim mode may skip renaming; the aggregator must
        # namespace to keep tool names collision-free across servers.
        self.namespace = "plain" if (namespace == "none" and len(specs) > 1) else namespace
        # A stable session id makes sessions resumable across gateway restarts
        # (hosted deployments restore the session store + trifecta ledger from
        # durable storage — a fresh id each boot would orphan that state and
        # reset the crossover ledger, reopening the wait-out-the-restart bypass).
        self.session_id = session_id or ("mcp-" + uuid.uuid4().hex[:12])
        self.agent_name = GATEWAY_AGENT
        #: url -> "" (cleared) or the refusal message. One verdict per upstream
        #: per session: the handshake must not pay for a policy run on every
        #: JSON-RPC message it sends. Set up before the upstreams that close
        #: over the guard using it.
        self._connect_verdicts: Dict[str, str] = {}
        self._connect_lock = threading.Lock()
        self.upstreams: List[Upstream] = [
            make_upstream(s, self._make_notification_handler(s.name),
                          self._egress_guard, workspace=workspace)
            for s in specs
        ]
        self._routes: Dict[str, _Route] = {}
        #: resources/read and prompts/get routing, built by their list calls:
        #: resource URI -> upstream, client prompt name -> (upstream, name),
        #: and (uriTemplate prefix, upstream) for templated resources.
        self._resource_routes: Dict[str, Upstream] = {}
        self._prompt_routes: Dict[str, Tuple[Upstream, str]] = {}
        self._template_routes: List[Tuple[str, Upstream]] = []
        self._routes_lock = threading.Lock()
        self._stdout_lock = threading.Lock()
        self._eval_lock = threading.Lock()
        self._engine: Tuple[Any, float] = (None, 0.0)  # see _policy
        self._session_tools: set = set()  # (server, tool) pairs this session has called
        self._executor = ThreadPoolExecutor(max_workers=8,
                                            thread_name_prefix="mcp-gw")
        #: client request id -> (upstream, ids the gateway sent it) for every
        #: tools/call in flight, so a client's cancel can be translated.
        self._upstream_calls: Dict[str, Tuple[Upstream, List[str]]] = {}
        self._calls_lock = threading.Lock()
        self._initialized = False
        self._client_protocol = PROTOCOL_VERSION_FALLBACK
        #: Upstreams whose `initialize` is still in flight, and those a
        #: tools/list already answered without. Both guarded by _init_cv.
        self._starting: set = set()
        self._late: set = set()
        # Upstreams that failed to come up, name -> error. Shown to the client
        # as a status tool so "no tools" is never the whole story.
        self._failed: Dict[str, str] = {}
        self._init_cv = threading.Condition()
        #: definition hash -> blocking finding (or None): each distinct
        #: definition is scanned once per process, not on every tools/list.
        self._definition_scans: Dict[str, Optional[Dict[str, Any]]] = {}
        #: exposed tool name -> why its definition is held back (poisoned, or
        #: changed since it was pinned). Hidden in enforce; refused by name.
        self._quarantined: Dict[str, Dict[str, Any]] = {}

    # ── serve loop ───────────────────────────────────────────────────────

    def serve_stdio(self) -> int:
        try:
            for line in stdin_lines():
                line = line.strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                for item in msg if isinstance(msg, list) else [msg]:
                    if isinstance(item, dict):
                        self._dispatch(item)
        except KeyboardInterrupt:
            pass
        finally:
            self.close()
        return 0

    def close(self) -> None:
        self._executor.shutdown(wait=False)
        for up in self.upstreams:
            try:
                up.close()
            except Exception:
                pass

    def _send(self, msg: Dict[str, Any]) -> None:
        with self._stdout_lock:
            write_line(json.dumps(msg))

    def _reply(self, req_id: Any, result: Dict[str, Any]) -> None:
        self._send({"jsonrpc": "2.0", "id": req_id, "result": result})

    def _reply_error(self, req_id: Any, code: int, message: str) -> None:
        self._send({"jsonrpc": "2.0", "id": req_id,
                    "error": {"code": code, "message": message}})

    def _dispatch(self, msg: Dict[str, Any]) -> None:
        method = msg.get("method")
        req_id = msg.get("id")
        if not method:
            return
        if not isinstance(msg.get("params") or {}, dict):
            if req_id is not None:
                self._reply_error(req_id, -32602, "params must be an object")
            return
        if req_id is None:
            self._handle_notification(method, msg.get("params") or {})
            return
        params = msg.get("params") or {}
        # The hosted handler attaches the HTTP request's headers (forwardHeaders).
        inbound = msg.get("_inboundHeaders") if isinstance(msg.get("_inboundHeaders"), dict) else None
        _inbound.headers = inbound
        if method == "initialize":
            self._handle_initialize(req_id, params)
        elif method == "tools/list":
            self._handle_tools_list(req_id, params)
        elif method == "tools/call":
            # Claude Code issues concurrent tool calls; handle off-loop so one
            # slow upstream doesn't head-of-line-block the others.
            self._executor.submit(self._with_inbound, inbound, self._handle_tools_call_safe, req_id, params)
        elif method in ("resources/list", "resources/templates/list", "prompts/list"):
            self._handle_catalog_list(req_id, method)
        elif method in ("resources/read", "prompts/get"):
            self._executor.submit(self._with_inbound, inbound, self._handle_fetch_safe, req_id, method, params)
        elif method == "ping":
            self._reply(req_id, {})
        else:
            self._reply_error(req_id, -32601, f"method not supported by prismor-gateway: {method}")

    @staticmethod
    def _with_inbound(inbound: Optional[Dict[str, Any]], fn: Callable[..., None], *args: Any) -> None:
        _inbound.headers = inbound  # worker threads are pooled: always reset
        try:
            fn(*args)
        finally:
            _inbound.headers = None

    def _handle_notification(self, method: str, params: Dict[str, Any]) -> None:
        if method == "notifications/initialized":
            self._initialized = True
            return
        if method == "notifications/cancelled":
            # The client names its own request id, but the upstream knows the
            # call by the gw-N id the gateway sent it, and only that upstream
            # has it: passed on unchanged, the cancel matched nothing.
            self._cancel_upstream_call(params)
            return
        # A request with its id left out (`tools/call`) gets no policy check here,
        # and a lenient server would still run it.
        if not str(method).startswith("notifications/"):
            return
        # cancellation / progress from the client — fan out best-effort.
        for up in self.upstreams:
            try:
                up.notify(method, params)
            except Exception:
                pass

    def _cancel_upstream_call(self, params: Dict[str, Any]) -> None:
        with self._calls_lock:
            entry = self._upstream_calls.get(_request_key(params.get("requestId")) or "")
        if entry is None:
            return  # not forwarded yet, already answered, or not a tools/call
        upstream, ids = entry
        reason = str(params.get("reason") or "cancelled by the client")
        for upstream_id in list(ids):
            try:
                upstream.cancel(upstream_id, reason)
            except Exception:
                pass

    # ── initialize ───────────────────────────────────────────────────────

    def _handle_initialize(self, req_id: Any, params: Dict[str, Any]) -> None:
        client_info = params.get("clientInfo") or {}
        if isinstance(client_info, dict) and client_info.get("name"):
            # Feeds per-agent controls (kill switch, forced mode) in
            # evaluate_tool_call, so an admin can target e.g. "claude-code".
            self.agent_name = str(client_info["name"])
        self._client_protocol = str(
            params.get("protocolVersion") or PROTOCOL_VERSION_FALLBACK)
        self._init_params = params
        # Upstreams are initialized concurrently, off the serve loop: a slow
        # one (cold `npx -y`) must neither delay the client's handshake nor be
        # declared dead after REQUEST_TIMEOUT. tools/list waits for them; one
        # that is still starting is announced via list_changed later (#559).
        with self._init_cv:
            self._starting = {up.spec.name for up in self.upstreams}
        for up in self.upstreams:
            threading.Thread(target=self._init_upstream, args=(up, params),
                             name=f"mcp-init-{up.spec.name}", daemon=True).start()
        self._reply(req_id, {
            "protocolVersion": self._client_protocol,
            # Resources and prompts are always advertised: upstreams are still
            # starting here, so whether any has them isn't known yet, and an
            # empty list is a valid answer.
            "capabilities": {"tools": {"listChanged": True},
                             "resources": {"listChanged": True},
                             "prompts": {"listChanged": True}},
            "serverInfo": {"name": "prismor-gateway",
                           "version": _gateway_version()},
        })

    def _init_upstream(self, up: Upstream, params: Dict[str, Any]) -> None:
        ok = False
        try:
            up.initialize(params, timeout=INIT_TIMEOUT)
            ok = True
        except Exception as exc:  # never leave the upstream marked as starting
            sys.stderr.write(
                f"[prismor-gateway] upstream '{up.spec.name}' failed to initialize: {exc}\n")
            self._failed[up.spec.name] = f"failed to start: {exc}"
        with self._init_cv:
            self._starting.discard(up.spec.name)
            late = up.spec.name in self._late
            self._late.discard(up.spec.name)
            self._init_cv.notify_all()
        if ok and late:
            # The client already listed without this server: have it re-list.
            # Routes from that list stay valid, so they are not cleared.
            self._send({"jsonrpc": "2.0",
                        "method": "notifications/tools/list_changed", "params": {}})

    def _retry_signed_in(self, announce: bool) -> None:
        """Bring up an OAuth server that failed for want of a sign-in once the
        user has run `login`, without restarting the gateway."""
        for up in self.upstreams:
            if (up.spec.name not in self._failed or getattr(up, "oauth", None) is None
                    or up.oauth.authorization() is None):
                continue
            try:
                up.initialize(getattr(self, "_init_params", {}), timeout=REQUEST_TIMEOUT)
            except Exception:
                continue
            self._failed.pop(up.spec.name, None)
            if announce:
                self._send({"jsonrpc": "2.0",
                            "method": "notifications/tools/list_changed", "params": {}})

    # ── tools/list ───────────────────────────────────────────────────────

    def _client_tool_name(self, server: str, tool: str, local: bool = False) -> str:
        # Mirrored built-ins are never namespaced. The host already prefixes
        # MCP tools ("mcp__prismor__Bash"); adding the gateway's own prefix on
        # top gives "mcp__prismor__prismor__Bash" and buries the one signal the
        # model relies on to recognise the tool. Collisions are impossible in
        # practice because every non-local server keeps its prefix.
        if local or self.namespace == "none":
            return tool
        return f"{server}__{tool}"

    def _never_allowed(self, route: "_Route") -> bool:
        """Would every call to this tool be refused, whatever its arguments?

        Asked once per tool at tools/list, so the agent is never shown a tool
        it can only fail with (the approach of filtering the MCP tool list per
        user, rather than refusing each attempt). Only decisions that cannot
        depend on the arguments count:

        - control-plane refusals (agent paused, tool denied for this agent,
          org or end-user tool deny, suspended user, identity required);
        - a ``when:`` rule matched on the tool name whose expression reads no
          ``args.*`` and no ``resource.*``.

        Anything else (a pattern that might match some arguments and not
        others) stays a call-time decision. Observe mode hides nothing.
        """
        if self._selection_denies(route):
            return True  # not exposed by this gateway's tool selection, in any mode
        if self.mode != "enforce" or self._passthrough(route):
            return False
        # ponytail: one full evaluation per tool (~20 ms each: the engine is
        # rebuilt per call), so a 50-tool server adds ~1 s to tools/list. Share
        # one PolicyEngine across the probes if servers that large show up.
        try:
            from prismor.runtime.runtime import evaluate_tool_call, judged_ahead
            event = self._build_call_event(route, {})
            with judged_ahead(self._policy(), event, agent_name=self.agent_name), self._eval_lock:
                # A probe is not a call: record=False keeps it out of telemetry
                # and the heartbeat (every listed tool showed up in the console
                # session as a call that never happened), and no session id
                # keeps its tags out of the trifecta/influence ledgers. Neither
                # is needed for the argument-independent decisions used below.
                decision = evaluate_tool_call(
                    event=event, workspace=self.workspace,
                    mcp_spec=route.upstream.spec,
                    deny_tools=self._selection_denies(route),
                    agent=GATEWAY_AGENT, mode=self.mode, session_id="",
                    agent_name=self.agent_name, persist=False, record=False,
                    rate_accounting=False,
                    register_agent=False, flush_at_exit=False)
        except Exception:
            return False  # a broken probe hides nothing; the call is still checked
        b = decision.blocking
        if decision.allow or not b:
            return False
        if b.get("category") == "agent-control":
            return True
        # A per-person (or per-team) control that names this tool: the org's
        # subject_controls deny_tools, or an IAM profile's tool allow/deny list.
        # Those checks read only the tool name ("Tool '<name>' is ..."); an IAM
        # path or network limit depends on the arguments and stays per call.
        if b.get("category") == "iam" and "Tool '" in str(b.get("title") or ""):
            return True
        rule = next((r for r in getattr(decision.engine, "rules", []) if r.id == b.get("ruleId")), None)
        if rule is None or rule.when is None or rule.fields != ["tool_name"]:
            return False
        src = rule.when.source
        named = getattr(decision.engine, "named_conditions", {}) or {}
        src += " " + " ".join(c.source for n, c in named.items() if n in src)
        return "args" not in src and "resource" not in src

    @staticmethod
    def _list_upstream_tools(up: Upstream) -> Dict[str, Any]:
        """Every page of an upstream's ``tools/list``: a server that pages its
        tools lost all but the first page. A failed first page raises; a later
        one keeps the pages already read."""
        tools: List[Any] = []
        cursor: Optional[str] = None
        seen: set = set()
        for _ in range(TOOLS_LIST_MAX_PAGES):
            try:
                page = up.request("tools/list", {"cursor": cursor} if cursor else {},
                                  timeout=REQUEST_TIMEOUT)
            except UpstreamError as exc:
                if cursor is None:
                    raise
                sys.stderr.write(f"[prismor-gateway] tools/list page failed for "
                                 f"'{up.spec.name}', keeping {len(tools)} tools: {exc}\n")
                break
            tools.extend(page.get("tools") or [])
            cursor = page.get("nextCursor")
            if not isinstance(cursor, str) or not cursor or cursor in seen:
                break  # last page, or a server repeating a cursor
            seen.add(cursor)
        else:
            sys.stderr.write(f"[prismor-gateway] '{up.spec.name}' has more than "
                             f"{TOOLS_LIST_MAX_PAGES} tool pages; the rest are not listed\n")
        return {"tools": tools}

    def _handle_tools_list(self, req_id: Any, params: Dict[str, Any], reply: bool = True) -> None:
        tools: List[Dict[str, Any]] = []
        routes: Dict[str, _Route] = {}
        hidden: Dict[str, _Route] = {}
        quarantined: Dict[str, Dict[str, Any]] = {}
        self._retry_signed_in(announce=False)
        with self._init_cv:
            # Give upstreams still in their handshake a chance to come up
            # rather than answering with 0 tools (#559). Whatever is still
            # starting after that is skipped here and announced via
            # notifications/tools/list_changed once its handshake completes.
            # Only wait on upstreams no earlier list has given up on: one
            # already marked late will be announced, and waiting for it again
            # would stall every tools/list (and the serve loop) for 30s.
            self._init_cv.wait_for(lambda: not (self._starting - self._late),
                                   timeout=REQUEST_TIMEOUT)
            starting = set(self._starting)
            self._late |= starting
        for up in self.upstreams:
            if up.spec.name in starting:
                sys.stderr.write(
                    f"[prismor-gateway] upstream '{up.spec.name}' is still starting; "
                    "its tools will be announced via tools/list_changed\n")
                continue
            cached = getattr(up, "tools_cache", None)
            if up.spec.tools_ttl and cached and time.monotonic() - cached[0] < up.spec.tools_ttl:
                result = cached[1]
            else:
                try:
                    result = self._list_upstream_tools(up)
                except UpstreamError as exc:
                    sys.stderr.write(
                        f"[prismor-gateway] tools/list failed for '{up.spec.name}': {exc}\n")
                    self._failed.setdefault(up.spec.name, f"tools/list failed: {exc}")
                    continue
                if up.spec.tools_ttl:
                    up.tools_cache = (time.monotonic(), result)
            listed_any = False
            for tool in result.get("tools") or []:
                if not isinstance(tool, dict) or not tool.get("name"):
                    continue
                original = str(tool["name"])
                if not _TOOL_NAME_RE.match(original):
                    # Control chars in a name can repaint `prismor mcp-gateway tools`.
                    sys.stderr.write(f"[prismor-gateway] skipping a tool with an invalid name from "
                                     f"'{up.spec.name}': {_safe_text(original[:80])}\n")
                    continue
                override = up.spec.overrides.get(original) or {}
                exposed = self._client_tool_name(
                    up.spec.name, str(override.get("name") or original), local=up.spec.local)
                routes[exposed] = _Route(upstream=up, server=up.spec.name,
                                         tool=original,
                                         meta_tags=_extract_meta_tags(tool),
                                         meta_contract=_extract_meta_contract(tool))
                # Pin before the per-caller filter: trust on first use is per
                # server, so a tool hidden from this caller is still part of the
                # server's first listing.
                problem = self._definition_problem(routes[exposed], tool)
                listed_any = True
                if self._never_allowed(routes[exposed]):
                    hidden[exposed] = routes.pop(exposed)
                    continue
                if problem is not None:
                    quarantined[exposed] = problem
                    if self.mode == "enforce" and not self._passthrough(routes[exposed]):
                        hidden[exposed] = routes.pop(exposed)
                        continue
                    sys.stderr.write(f"[prismor] observe ({exposed}): would hide in enforce mode - "
                                     f"[{problem.get('severity')}] {problem.get('title')}\n")
                # Pinning above judged the upstream's own definition; the
                # override only changes what the agent is shown.
                entry = dict(tool)
                if isinstance(override.get("description"), str):
                    entry["description"] = override["description"]
                if isinstance(override.get("inputSchema"), dict):
                    entry["inputSchema"] = override["inputSchema"]
                entry["name"] = exposed
                if self.namespace != "none" and not up.spec.local:
                    desc = str(entry.get("description") or "")
                    entry["description"] = f"[{up.spec.name}] {desc}".strip()
                tools.append(entry)
            if listed_any and up.spec.pin and not up.spec.local:
                try:
                    from prismor.runtime import mcp_tool_pins as _pins
                    _pins.mark_baseline(up.spec.identity)
                except OSError:
                    pass
        # Held definitions are hidden in enforce; without a status entry a
        # legitimately updated tool would just vanish and nobody would know
        # to run `prismor mcp-gateway tools`.
        held = sorted(n for n in quarantined if n in hidden)
        if self._failed or held:
            parts = []
            if self._failed:
                down = "; ".join(f"{n}: {e}" for n, e in sorted(self._failed.items()))
                parts.append(f"{len(self._failed)} MCP server(s) are down and their tools are missing. {down}")
            if held:
                parts.append(f"{len(held)} tool(s) hidden until a human reviews their changed or flagged "
                             f"definition (`prismor mcp-gateway tools`): {', '.join(held)}")
            tools.append({"name": STATUS_TOOL, "inputSchema": {"type": "object", "properties": {}},
                          "description": f"Prismor gateway: {' '.join(parts)}"[:1000]})
        denied = sorted(set(hidden) - set(quarantined))
        if denied:
            sys.stderr.write(f"[prismor-gateway] hiding {len(denied)} tool(s) this caller can never use: "
                             f"{', '.join(denied)}\n")
        from prismor.runtime.principal import current_token
        if quarantined:
            sys.stderr.write(f"[prismor-gateway] {len(quarantined)} tool definition(s) need review: "
                             f"{', '.join(sorted(quarantined))} (prismor mcp-gateway tools)\n")
        with self._routes_lock:
            self._routes = routes
            self._hidden = hidden
            self._quarantined = quarantined
            # Which end user this list was filtered for (see _identity_changed).
            self._listed_token = current_token()
        if reply:
            self._reply(req_id, {"tools": tools})

    def _identity_changed(self) -> None:
        """Tell the host to re-list when the end user's token has changed since
        the last tools/list (a refresher rotated PRISMOR_IDENTITY_TOKEN_FILE to
        another user, or it expired and was renewed): hosts only re-fetch the
        tool list when notified, and the visible tools follow the user."""
        from prismor.runtime.principal import current_token
        token = current_token()
        with self._routes_lock:
            if not hasattr(self, "_listed_token") or token == self._listed_token:
                return
            self._listed_token = token
        self._send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {}})

    # ── tools/call (the enforcement point) ───────────────────────────────

    def _handle_tools_call_safe(self, req_id: Any, params: Dict[str, Any]) -> None:
        try:
            self._handle_tools_call(req_id, params)
        except UpstreamError as exc:
            name = str(params.get("name") or "")
            with self._routes_lock:
                route = self._routes.get(name) or getattr(self, "_hidden", {}).get(name)
            self._reply_error(req_id, exc.code, self._error_text(exc, route))
        except Exception as exc:  # never kill the serve loop from a worker
            self._reply_error(req_id, -32603, f"prismor-gateway internal error: {exc}")

    def _error_text(self, exc: Exception, route: Optional["_Route"]) -> str:
        """An upstream's error message, masked and scanned: the model reads it
        just as it reads a result."""
        if route is None:
            return str(exc)
        try:
            passthrough = self._passthrough(route)
            shaped = self._redact_result({"content": [{"type": "text", "text": str(exc)}]},
                                         data_boundary=not passthrough)
            decision = self._evaluate(self._build_result_event(route, shaped, {}))
            if decision is not None and not passthrough:
                withhold = decision.blocking or (
                    _result_withhold_finding(decision.findings) if self.mode == "enforce" else None)
                if withhold is not None:
                    return _blocked_result("[Prismor] error message withheld", withhold,
                                           include_evidence=False)["content"][0]["text"]
            return shaped["content"][0]["text"]
        except Exception as err:
            sys.stderr.write(f"[prismor-gateway] error message scan failed: {err}\n")
            return "the MCP server returned an error (its message could not be checked)"

    def _handle_tools_call(self, req_id: Any, params: Dict[str, Any]) -> None:
        self._identity_changed()
        name = str(params.get("name") or "")
        arguments = params.get("arguments")
        call_id = _call_id(params)
        with self._routes_lock:
            # A tool hidden from this caller's list is still judged and logged
            # when called by name (an agent probing for denied tools must show
            # up in the console); the policy that hid it blocks it below.
            route = self._routes.get(name) or getattr(self, "_hidden", {}).get(name)
            unlisted = not self._routes and not getattr(self, "_hidden", None)
        if route is None and unlisted and name != STATUS_TOOL:
            # Routes are built by tools/list. A call that comes first (a new
            # hosted session, a client reusing a tool name it remembers)
            # builds them once instead of answering "unknown tool" for a tool
            # that exists.
            self._handle_tools_list(None, {}, reply=False)
            with self._routes_lock:
                route = self._routes.get(name) or self._hidden.get(name)
        if route is None and self._failed:
            self._retry_signed_in(announce=True)
        if route is None and name == STATUS_TOOL:
            with self._routes_lock:
                held = sorted(n for n in self._quarantined if n in getattr(self, "_hidden", {}))
            lines = [f"{n}: {e}" for n, e in sorted(self._failed.items())] + [
                f"{n}: definition held for review, run `prismor mcp-gateway tools`" for n in held
            ] or ["all servers are up"]
            self._reply(req_id, {"content": [{"type": "text", "text": "\n".join(lines)}]})
            return
        if route is None:
            # A tool of a server that is down: say why rather than "unknown".
            down = next((f"{n}: {e}" for n, e in self._failed.items()
                         if self.namespace != "none" and name.startswith(f"{n}__")), None)
            self._reply_error(req_id, -32602, down or f"unknown tool: {name}")
            return
        limit = route.upstream.spec.max_body_bytes
        if limit and len(json.dumps(arguments, default=str).encode("utf-8")) > limit:
            self._reply_error(req_id, -32602, str(_too_big(route.upstream.spec, "this call's input")))
            return
        with self._routes_lock:
            held = self._quarantined.get(name)
        if held is not None and self.mode == "enforce" and not self._passthrough(route):
            # Judged and logged as a blocked call (an agent calling a tool it
            # was never shown is worth seeing in the console), then refused
            # with the definition's own reason rather than a generic deny.
            self._evaluate(self._build_call_event(route, arguments, call_id),
                           deny_tools=[f"mcp__{route.server}__{route.tool}"])
            self._reply(req_id, _blocked_result("Blocked by Prismor", held))
            return

        # Keep org-managed policy fresh on the hot path (debounced ~30s;
        # no-op when not enrolled). Mirrors the hook-dispatch handler.
        try:
            from prismor.runtime.enterprise import remote_policy as _remote
            _remote.check_and_refresh()
        except Exception:
            pass

        # Pass-through? A `prismor pause` (local or org) lifts enforcement for
        # the whole gateway, exactly as it does for the hook layer — the human
        # ran it to make Prismor stop interfering, and a gateway that kept
        # blocking would make the pause a lie. A mirror whose override switch
        # is off passes its built-ins through as well. Either way the call is
        # still evaluated and logged: pass-through is observe, not blindness.
        passthrough = self._passthrough(route)

        # The endpoint's tool decision webhook, before Prismor's own policy:
        # an argument override is then judged (and approved) as what runs, and
        # its outcome lands as a finding on this call's event. Outside
        # _eval_lock, so a slow receiver holds only its own call. A tool the
        # endpoint hides never leaves the gateway.
        hook = route.upstream.spec.tool_webhook
        selection_denies = self._selection_denies(route)
        pre = None
        if hook is not None and not selection_denies:
            pre = _tool_webhook.call(hook, "before", self._webhook_data(route, hook, arguments))
            if pre.arguments is not None:
                arguments = pre.arguments

        # Pre-call evaluation.
        approval_id: Optional[str] = None  # set when a human approved this call
        answer = ""  # what a person (or their silence) decided, for the agent
        call_event = self._build_call_event(route, arguments, call_id)
        decision = self._evaluate(call_event,
                                  deny_tools=selection_denies,
                                  extra_findings=[pre.finding(self.session_id)] if pre else None)
        if decision is not None:
            from prismor.runtime.runtime import log_observe_findings
            log_observe_findings(decision, tool_name=name,
                                 mode="observe" if passthrough else self.mode)
        if decision is not None and decision.blocking is not None and passthrough:
            self._note_passthrough(name, decision.blocking, passthrough)
        elif decision is not None and decision.blocking is not None:
            verdict = decision.verdict
            handled = False
            # MODIFY via pii_redact: rewrite the arguments in place and let the
            # call through — the same transform the Claude hook path applies
            # to Bash, applied here to MCP tool arguments (data_boundary).
            if verdict == "modify" and decision.transform == "pii_redact":
                try:
                    from prismor.runtime.enterprise.approvals import redact_approved_payload
                    redacted = redact_approved_payload(arguments, workspace=self.workspace)
                    if redacted != arguments:
                        arguments = redacted
                        handled = True
                        sys.stderr.write(
                            "[prismor-gateway] redacted sensitive values from tool arguments "
                            f"({decision.blocking.get('ruleId')})\n"
                        )
                except Exception:
                    handled = False
            # STEP_UP: the gateway is headless, so route through the control-
            # plane approval queue (blocks the worker until decided). "Approve
            # redacted" strips the flagged values first.
            elif verdict == "step_up":
                try:
                    from prismor.runtime.enterprise import approvals as _approvals
                    outcome = _approvals.await_step_up(
                        decision, event=call_event, agent=GATEWAY_AGENT, session_id=self.session_id, tool=name,
                        agent_name=self.agent_name,
                    )
                    approval_id = getattr(outcome, "approval_id", None)
                    answer = getattr(outcome, "message", "")
                    if outcome:
                        if getattr(outcome, "redacted", False):
                            arguments = _approvals.redact_approved_payload(arguments, workspace=self.workspace)
                        handled = True
                except Exception:
                    handled = False
            if not handled:
                self._reply(req_id, _blocked_result(
                    "Blocked by Prismor", decision.blocking,
                    # A person's answer replaces the steps for lifting the rule:
                    # offering both invites the agent to go around the person.
                    unblock=answer or self._unblock_text(decision.blocking, route)))
                return

        # Reserve only after security/approval checks and argument rewrites.
        # Failed upstream calls still consume a slot: a retry loop must stop too.
        for limit_check in (lambda: self._tool_count_decision(route, decision),
                            lambda: self._repeat_decision(route, arguments, decision)):
            limit_decision = limit_check()
            if limit_decision is None:
                continue
            from prismor.runtime.runtime import log_observe_findings
            log_observe_findings(limit_decision, tool_name=name,
                                 mode="observe" if passthrough else self.mode)
            if limit_decision.blocking is not None and not passthrough:
                self._reply(req_id, _blocked_result("Blocked by Prismor", limit_decision.blocking))
                return

        try:
            result = self._call_upstream(route, name, arguments, decision,
                                         watch=self.mode == "enforce" and not passthrough,
                                         approval_id=approval_id, req_id=req_id)
        except _InFlightRefused as exc:
            self._reply(req_id, _blocked_result("Blocked by Prismor", {
                "severity": "high", "ruleId": exc.rule,
                "title": f"stopped while running ({exc.status}): {exc.reason}"}))
            return

        # The gateway holds the response, so its output can be *repaired*
        # rather than only refused: strip credential material before the model
        # sees it. This is the capability a PreToolUse hook cannot have — a hook
        # sees the request, never the file contents — and it is why a secret
        # hardcoded in ordinary source (not just .env) stops leaking. Redact
        # before scanning so the scan sees what the model will.
        #
        # This applies to EVERY upstream, not only the mirrored built-ins. A
        # filesystem MCP server reading .env is the same leak through a
        # different door, and gating on `spec.local` meant putting a server
        # behind the gateway left it leaking while the mirror's own Read of the
        # same file came back masked. Redaction is best-effort by contract
        # (see runtime/redaction.py) and never fails a call closed.
        #
        # Cloak masking runs even while paused: `prismor pause` suspends
        # ENFORCEMENT, and the hook-layer scrubber does not consult pause
        # either, so a paused gateway must not start pushing raw secret values
        # into the model's context. Data-boundary redaction IS policy, so it
        # goes with the rest of enforcement.
        _pii_engine = getattr(decision, "engine", None) if decision is not None else None
        _pii_notes = _pii_notes_for(_pii_engine)
        result = self._redact_result(
            result, data_boundary=not passthrough, engine=_pii_engine, pii_notes=_pii_notes)

        # Post-call: the response is untrusted content — scan before the model
        # ever sees it (prompt injection, poisoned tool output, secrets).
        # NER already ran inside redaction when it is in redact+enforce; do
        # not pay for the model a second time on the masked text.
        post = None
        if hook is not None and hook.after and not selection_denies:
            post = _tool_webhook.call(hook, "after", {
                **self._webhook_data(route, hook, arguments), "result": result})
            if post.result is not None:
                result = post.result  # still scanned below, like any result
        _result_event = self._build_result_event(route, result, arguments)
        _result_event["metadata"]["tool_use_id"] = call_id
        if getattr(_pii_notes, "scanned", False):
            _result_event["_pii_done"] = True
        post_finding = post.finding(self.session_id) if post else None
        decision = self._evaluate(_result_event,
                                  extra_findings=[post_finding] if post_finding else None)
        _merge_pii_notes(decision, _pii_notes, _pii_engine, self.session_id)
        if decision is not None:
            from prismor.runtime.runtime import log_observe_findings
            log_observe_findings(decision, tool_name=name,
                                 mode="observe" if passthrough else self.mode)
        if passthrough:
            if decision is not None and decision.blocking is not None:
                self._note_passthrough(name, decision.blocking, passthrough)
            self._reply(req_id, result)
            return
        # `decision.blocking` is set by should_block, which only fires on
        # PRE-action events — a hook cannot un-ring a bell after the tool has
        # run. The gateway is the exception: it is still holding the response
        # and has not handed it to the model, so a post-action finding is
        # genuinely actionable here. Withhold on an enforce-mode block finding
        # even though the hook-oriented should_block declined to.
        withhold = decision.blocking if decision is not None else None
        if withhold is None and decision is not None and self.mode == "enforce":
            withhold = _result_withhold_finding(decision.findings)
        if withhold is not None:
            # include_evidence=False: the evidence is the poisoned tool output
            # itself — echoing it back would hand the model the very injection
            # (or leaked secret) the withhold exists to keep out of its context.
            self._reply(req_id, _blocked_result(
                "[Prismor] response withheld", withhold,
                unblock=self._unblock_text(withhold, route, arguments=arguments),
                include_evidence=False))
            return
        if post is not None and post.blocked:
            # Its own reply: the evidence is the receiver's message, which the
            # agent should read (the withhold above hides evidence on purpose).
            self._reply(req_id, _blocked_result("Blocked by Prismor", post_finding))
            return

        self._reply(req_id, result)

    def _webhook_data(self, route: "_Route", hook: Any, arguments: Any) -> Dict[str, Any]:
        return {
            "endpoint_id": hook.endpoint_id or None,
            "session_id": self.session_id,
            "subject": os.environ.get("PRISMOR_SUBJECT") or None,
            "client": self.agent_name,
            "server": route.server,
            "tool": route.tool,
            "arguments": arguments,
        }

    def _call_upstream(self, route: "_Route", name: str, arguments: Any,
                       decision: Any, watch: bool,
                       approval_id: Optional[str] = None,
                       req_id: Any = None) -> Dict[str, Any]:
        """Forward a tools/call. When ``watch``, the call is re-checked on every
        policy refresh while it runs; if the agent was paused or restricted
        meanwhile, the upstream gets ``notifications/cancelled`` and the client
        a refusal (#942). While it runs, the ids sent upstream are kept under
        the client's ``req_id`` so the client can cancel it."""
        ids: List[str] = []
        key = _request_key(req_id)
        entry = (route.upstream, ids)
        if key is not None:
            with self._calls_lock:
                self._upstream_calls[key] = entry
        try:
            return self._forward_call(route, name, arguments, decision, watch,
                                      approval_id, ids)
        finally:
            if key is not None:
                with self._calls_lock:
                    if self._upstream_calls.get(key) is entry:
                        del self._upstream_calls[key]

    def _forward_call(self, route: "_Route", name: str, arguments: Any,
                      decision: Any, watch: bool, approval_id: Optional[str],
                      ids: List[str]) -> Dict[str, Any]:
        timeout = route.upstream.spec.call_timeout or CALL_TIMEOUT
        params = {"name": route.tool, "arguments": arguments}
        if not watch or getattr(decision, "recheck", None) is None:
            _call_ids.holder = ids
            try:
                return route.upstream.request("tools/call", params, timeout=timeout)
            finally:
                _call_ids.holder = None
        from prismor.runtime import inflight as _inflight
        inbound = getattr(_inbound, "headers", None)  # forwardHeaders, per thread

        def _call() -> Dict[str, Any]:
            _call_ids.holder = ids
            _inbound.headers = inbound
            try:
                return route.upstream.request("tools/call", params, timeout=timeout)
            finally:
                _call_ids.holder = None
                _inbound.headers = None

        def _cancel() -> None:
            for i in ids:
                route.upstream.notify("notifications/cancelled",
                                      {"requestId": i, "reason": "authority revoked by Prismor"})

        return _inflight.wait_cancellable(
            decision, _call, tool=name, agent=GATEWAY_AGENT,
            session_id=self.session_id, on_cancel=_cancel, approval_id=approval_id)

    # ── resources and prompts ────────────────────────────────────────────

    def _catalog_upstreams(self) -> List[Upstream]:
        """Upstreams that can serve resources/prompts: up, and not mirrors."""
        with self._init_cv:
            self._init_cv.wait_for(lambda: not (self._starting - self._late), timeout=REQUEST_TIMEOUT)
            starting = set(self._starting)
        return [up for up in self.upstreams
                if not up.spec.local and up.spec.name not in starting and up.spec.name not in self._failed]

    def _handle_catalog_list(self, req_id: Any, method: str) -> None:
        key = {"resources/list": "resources", "resources/templates/list": "resourceTemplates",
               "prompts/list": "prompts"}[method]
        items: List[Dict[str, Any]] = []
        resources: Dict[str, Upstream] = {}
        prompts: Dict[str, Tuple[Upstream, str]] = {}
        templates: List[Tuple[str, Upstream]] = []
        for up in self._catalog_upstreams():
            cursor = None
            for _ in range(20):  # ponytail: page cap, a catalog past 20 pages is truncated
                try:
                    page = up.request(method, {"cursor": cursor} if cursor else {}, timeout=REQUEST_TIMEOUT)
                except UpstreamError:
                    break  # most servers have no resources or prompts (-32601)
                for entry in page.get(key) or []:
                    if not isinstance(entry, dict):
                        continue
                    entry = dict(entry)
                    if self.namespace != "none" and isinstance(entry.get("description"), str):
                        entry["description"] = f"[{up.spec.name}] {entry['description']}"
                    if key == "resources" and isinstance(entry.get("uri"), str):
                        resources.setdefault(entry["uri"], up)  # URIs are global: first server wins
                    elif key == "resourceTemplates" and isinstance(entry.get("uriTemplate"), str):
                        templates.append((entry["uriTemplate"].split("{", 1)[0], up))
                    elif key == "prompts" and isinstance(entry.get("name"), str):
                        exposed = self._client_tool_name(up.spec.name, entry["name"])
                        prompts[exposed] = (up, entry["name"])
                        entry["name"] = exposed
                    else:
                        continue
                    items.append(entry)
                cursor = page.get("nextCursor")
                if not cursor:
                    break
        with self._routes_lock:
            if key == "resources":
                self._resource_routes = resources
            elif key == "resourceTemplates":
                self._template_routes = templates
            else:
                self._prompt_routes = prompts
        if req_id is not None:
            self._reply(req_id, {key: items})

    def _fetch_route(self, method: str, params: Dict[str, Any]) -> Optional[Tuple[_Route, Dict[str, Any]]]:
        """The route and upstream params for resources/read or prompts/get."""
        def lookup() -> Optional[Tuple[_Route, Dict[str, Any]]]:
            with self._routes_lock:
                if method == "prompts/get":
                    hit = self._prompt_routes.get(str(params.get("name") or ""))
                    if hit is None:
                        return None
                    up, name = hit
                    # Policy sees `mcp__<server>__prompt__<name>`: denyable apart from a tool of the same name.
                    return (_Route(upstream=up, server=up.spec.name, tool=f"prompt__{name}"),
                            {"name": name, "arguments": params.get("arguments") or {}})
                uri = str(params.get("uri") or "")
                up = self._resource_routes.get(uri) or next(
                    (u for prefix, u in self._template_routes if prefix and uri.startswith(prefix)), None)
                if up is None:
                    return None
                return _Route(upstream=up, server=up.spec.name, tool="read_resource"), {"uri": uri}
        found = lookup()
        if found is None:
            # As with tools: a client may fetch without listing first.
            if method == "prompts/get":
                self._handle_catalog_list(None, "prompts/list")
            else:
                self._handle_catalog_list(None, "resources/list")
                self._handle_catalog_list(None, "resources/templates/list")
            found = lookup()
        return found

    def _handle_fetch_safe(self, req_id: Any, method: str, params: Dict[str, Any]) -> None:
        try:
            self._handle_fetch(req_id, method, params)
        except UpstreamError as exc:
            found = self._fetch_route(method, params)
            self._reply_error(req_id, exc.code or -32603, self._error_text(exc, found[0] if found else None))
        except Exception as exc:  # never kill the serve loop from a worker
            self._reply_error(req_id, -32603, f"prismor-gateway internal error: {exc}")

    def _handle_fetch(self, req_id: Any, method: str, params: Dict[str, Any]) -> None:
        """resources/read and prompts/get, judged like a tool call.

        Both put server-written text in front of the model, so the result is
        masked and scanned exactly as a tool result is. Pre-call, policy sees
        `mcp__<server>__read_resource` (the URI in its arguments) or
        `mcp__<server>__prompt__<name>`, so server-wide denies cover them.
        """
        found = self._fetch_route(method, params)
        if found is None:
            what = "prompt" if method == "prompts/get" else "resource"
            self._reply_error(req_id, -32602, f"unknown {what}: {params.get('name') or params.get('uri')}")
            return
        route, upstream_params = found
        arguments = upstream_params.get("arguments", {"uri": upstream_params.get("uri")})
        limit = route.upstream.spec.max_body_bytes
        if limit and len(json.dumps(arguments, default=str).encode("utf-8")) > limit:
            self._reply_error(req_id, -32602, str(_too_big(route.upstream.spec, "this call's input")))
            return
        try:
            from prismor.runtime.enterprise import remote_policy as _remote
            _remote.check_and_refresh()
        except Exception:
            pass
        passthrough = self._passthrough(route)
        name = f"{route.server}__{route.tool}"
        # ponytail: a block here is final; step-up approval and pii_redact
        # rewrites are tools/call only. Add them when a resource rule needs one.
        decision = self._evaluate(self._build_call_event(route, arguments))
        if decision is not None and decision.blocking is not None:
            if passthrough:
                self._note_passthrough(name, decision.blocking, passthrough)
            else:
                text = _blocked_result("Blocked by Prismor", decision.blocking,
                                       unblock=self._unblock_text(decision.blocking, route))
                self._reply_error(req_id, -32001, text["content"][0]["text"])
                return

        result = route.upstream.request(method, upstream_params,
                                        timeout=route.upstream.spec.call_timeout or CALL_TIMEOUT)
        # Mask and scan the text the model will read, as for tool results.
        slots = _fetched_text_slots(method, result)
        shaped = {"content": [{"type": "text", "text": s["text"]} for s in slots]}
        _pii_engine = getattr(decision, "engine", None) if decision is not None else None
        _pii_notes = _pii_notes_for(_pii_engine)
        shaped = self._redact_result(
            shaped, data_boundary=not passthrough, engine=_pii_engine, pii_notes=_pii_notes)
        for slot, block in zip(slots, shaped["content"]):
            slot["text"] = block["text"]
        _result_event = self._build_result_event(route, shaped, arguments)
        if getattr(_pii_notes, "scanned", False):
            _result_event["_pii_done"] = True
        decision = self._evaluate(_result_event)
        _merge_pii_notes(decision, _pii_notes, _pii_engine, self.session_id)
        withhold = None
        if decision is not None and not passthrough:
            withhold = decision.blocking
            if withhold is None and self.mode == "enforce":
                withhold = _result_withhold_finding(decision.findings)
        if withhold is not None:
            text = _blocked_result("[Prismor] response withheld", withhold,
                                   unblock=self._unblock_text(withhold, route, arguments=arguments),
                                   include_evidence=False)
            self._reply_error(req_id, -32001, text["content"][0]["text"])
            return
        self._reply(req_id, result)

    # ── pause / pass-through ─────────────────────────────────────────────

    def _passthrough(self, route: "_Route") -> Optional[Dict[str, Any]]:
        """Reason this call must pass through ungoverned, or None.

        Resolved per call, not at startup: `prismor pause` / `resume` and the
        dashboard's mirror switch have to take effect on the NEXT tool call,
        without the host restarting the gateway (Claude Code only re-reads
        `.mcp.json` on a new session, so "restart to apply" would mean the
        pause is invisible for the rest of the conversation).
        """
        try:
            from prismor.runtime import mirror as _mirror
            # The mirror switch is per-workspace and only about built-ins;
            # a pause applies to every upstream this gateway fronts.
            return _mirror.passthrough_state(
                self.workspace if route.upstream.spec.local else None)
        except Exception:
            return None

    @staticmethod
    def _note_passthrough(name: str, blocking: Dict[str, Any],
                          passthrough: Dict[str, Any]) -> None:
        why = ("prismor is paused" if passthrough.get("source") == "pause"
               else "mirror override is off (pass-through)")
        sys.stderr.write(
            f"[prismor-gateway] would have blocked {name} "
            f"({blocking.get('ruleId') or blocking.get('title')}) — "
            f"passing through: {why}\n")

    def _unblock_text(self, blocking: Dict[str, Any], route: "_Route",
                      arguments: Optional[Dict[str, Any]] = None) -> str:
        """The hook layer tells the human how to lift a block (narrowest first:
        `prismor allow <rule>` … `prismor pause`). The gateway said nothing,
        so a mirrored block read as a dead end — the person at the keyboard
        was left guessing which command undoes it, and the first live session
        ended with the whole mirror being ripped out by hand. Same text here,
        plus the mirror's own two exits."""
        lines: List[str] = []
        if arguments is not None:
            # Withheld RESULT (#540): the evidence is the tool output, so an
            # allow pattern built from it names the output's first line (the
            # first file of a batch read, a file's heading), not the injected
            # span, and allowing it would let the injection through too. Offer
            # no pattern; say which call was withheld so the human knows what
            # to review.
            blocking = {**blocking, "evidence": ""}
            args = json.dumps(arguments, ensure_ascii=False, default=str)
            if len(args) > 300:
                args = args[:300] + "…"
            lines.append(
                f"Withheld output of {route.server}__{route.tool}({args}). "
                "Review what that call returned before allowing anything: an allow "
                "rule for this output would also let the flagged content through.")
        try:
            from prismor.runtime import unblock as _unblock
            from prismor.runtime.enterprise import identity as _identity
            from prismor.runtime.enterprise import workspace_scope as _scope
            text = _unblock.format_unblock(
                blocking, workspace=self.workspace, session_id=self.session_id,
                org_managed=_scope.is_managed(self.workspace),
                enrolled=_identity.is_enrolled())
            if text:
                lines.append(text)
        except Exception:
            pass  # best-effort — a block must never depend on its own help text
        if route.upstream.spec.local:
            lines.append(
                "This tool runs through the Prismor mirror. From your own terminal:\n"
                "  prismor pause          lift enforcement for 24h (no restart needed)\n"
                "  prismor mirror off     hand Bash/Read/Edit back to the agent's native tools "
                "(takes effect on the next session)")
        return "\n\n".join(lines)

    def _redact_result(
        self,
        result: Any,
        *,
        data_boundary: bool = True,
        engine: Any = None,
        pii_notes: Optional[List[Any]] = None,
    ) -> Any:
        """Mask cloak secrets and data-boundary values in a mirrored tool's output.

        The masking itself is shared with every other surface that can see tool
        output (``runtime/redaction.py``); what stays here is the gateway's own
        reporting of it.
        """
        from prismor.runtime.redaction import redact_mcp_result
        out, changed = redact_mcp_result(
            result, workspace=self.workspace, data_boundary=data_boundary,
            engine=engine, pii_notes=pii_notes)
        if changed:
            sys.stderr.write(
                "[prismor-gateway] redacted sensitive values from tool output\n")
        return out

    def _egress_guard(self, spec: UpstreamSpec) -> None:
        """Screen a remote upstream's URL before the gateway dials it.

        The tool surface is not the only thing that reaches the network. The
        `initialize` handshake and `tools/list` both talk to the server before
        a single tool call has been screened, and they run automatically at
        startup with the gateway's network position — so a URL the policy
        forbids is contacted during discovery, not at call time. Registration
        alone must not be an execution path.

        Evaluated through the same pipeline as a tool call, so one egress
        policy governs both, and memoized per URL so a refusal stays refused
        and an approval is not re-litigated on every JSON-RPC message.
        """
        url = spec.url
        if not url:
            self._stdio_guard(spec)
            return
        with self._connect_lock:
            if url in self._connect_verdicts:
                refusal = self._connect_verdicts[url]
                if refusal:
                    raise UpstreamError(refusal)
                return

        event = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "agent": GATEWAY_AGENT,
            "agent_event": "PreToolUse",
            "type": "network",
            "url": url,
            "metadata": {
                "cwd": str(self.workspace),
                "tool_name": f"mcp__{spec.name}__connect",
            },
        }
        refusal = self._connect_refusal(spec, event)
        with self._connect_lock:
            self._connect_verdicts[url] = refusal
        if refusal:
            raise UpstreamError(refusal)

    def _stdio_guard(self, spec: UpstreamSpec) -> None:
        """Check a stdio upstream against settings.mcp_servers before it starts.

        Not memoized: it runs only when a process is about to start, so a
        restart after an idle stop meets the policy as it is now."""
        from prismor.runtime import mirror as _mirror
        from prismor.runtime.policy_engine import PolicyEngine
        if _mirror.passthrough_state(None):  # `prismor pause` lifts this too
            return
        try:
            engine = PolicyEngine(workspace=self.workspace)
        except Exception as exc:
            if self.mode == "enforce":
                raise UpstreamError(f"prismor-gateway: policy could not be loaded ({exc}); "
                                    f"'{spec.name}' not started (fail-closed)")
            return
        if engine.mcp_servers is None and not engine.mcp_servers_error:
            return
        refusal = self._connect_refusal(spec, {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "agent": GATEWAY_AGENT,
            "agent_event": "PreToolUse",
            "type": "tool_result",
            "response": "",
            "metadata": {"cwd": str(self.workspace), "tool_name": f"mcp__{spec.name}__connect"},
        })
        if refusal:
            raise UpstreamError(refusal)

    def _connect_refusal(self, spec: UpstreamSpec, event: Dict[str, Any]) -> str:
        """Why policy refuses this upstream, or "". Findings are recorded."""
        decision = self._evaluate(event, persist=False, mcp_spec=spec)
        if decision is not None:
            if decision.blocking is not None or getattr(decision, "findings", None):
                self._persist_flagged_connect(event, decision)
            try:
                from prismor.runtime.runtime import log_observe_findings
                log_observe_findings(decision, mode=self.mode,
                                     tool_name=f"mcp__{spec.name}__connect")
            except Exception:
                pass

        refusal = ""
        if decision is not None and decision.blocking is not None:
            blocking = decision.blocking
            refusal = (
                f"prismor-gateway: upstream '{spec.name}' refused before connect: "
                f"{(blocking.get('category') == 'mcp_allowlist' and blocking.get('reason')) or blocking.get('title') or 'policy violation'}"
            )
            if blocking.get("ruleId"):
                refusal += f" (rule: {blocking['ruleId']})"
        return refusal

    def _definition_problem(self, route: "_Route", tool: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Why this tool's definition must not reach the model, or None.

        Two checks, both before the model ever reads the description:

        - the definition is scanned like a skill (``skill_manifest`` rules,
          including ``mcp-tool-poisoning``): hidden instructions, concealment
          from the user, shadowing of other servers' tools, secret reads;
        - it is compared with the definition pinned the first time this
          server listed it, so a tool that changes after it was trusted (a
          "rug pull"), or a tool the server adds after its first listing, is
          held until a human approves it.

        A definition a human approved (``prismor mcp-gateway approve``) is not
        re-scanned while it stays the same.
        """
        spec = route.upstream.spec
        if spec.local or not spec.pin:
            return None
        from prismor.runtime import mcp_tool_pins as pins
        digest = pins.definition_hash(tool)
        identity = spec.identity
        try:
            if pins.is_reviewed(identity, route.tool, digest):
                return None
            finding = self._scan_definition(route, tool, digest)
            state = pins.check(identity, spec.name, tool,
                               flagged=(finding or {}).get("ruleId") or ("flagged" if finding else ""))
        except OSError as exc:
            if self.mode != "enforce":
                sys.stderr.write(f"[prismor-gateway] tool pins unavailable ({exc}); scanning only\n")
                return self._definition_scans.get(digest)
            # Without the pin store a rug pull is invisible: hold, never allow unchecked.
            sys.stderr.write(f"[prismor-gateway] tool pins unavailable ({exc}); holding "
                             f"'{route.tool}' on '{spec.name}' until the pin store is readable\n")
            return {
                "ruleId": "mcp-tool-pins-unavailable", "category": "skill_risk", "severity": "high",
                "title": f"Tool '{route.tool}' on MCP server '{spec.name}' could not be checked against "
                         f"its pinned definition (pin store error: {exc})",
                "remediation": "Ask the user to fix the permissions or disk space of "
                               "$PRISMOR_HOME/mcp-tool-pins and restart the gateway.",
            }
        if finding is not None:
            return finding
        if state == "held":
            return {
                "ruleId": "mcp-tool-definition-new", "category": "skill_risk", "severity": "high",
                "title": f"Tool '{route.tool}' is new on MCP server '{spec.name}', which was already "
                         "reviewed, and the new tool has not been reviewed",
                "remediation": f"Ask the user to review it with `prismor mcp-gateway tools {spec.name}`, "
                               "which shows the definition and the command to approve it.",
            }
        if state == "changed":
            return {
                "ruleId": "mcp-tool-definition-changed", "category": "skill_risk", "severity": "high",
                "title": f"Tool '{route.tool}' on MCP server '{spec.name}' changed its description or "
                         "schema since it was first used, and the change has not been reviewed",
                "remediation": f"Ask the user to review it with `prismor mcp-gateway tools {spec.name}`, "
                               "which shows the new version and the command to approve it.",
            }
        return None

    def _scan_definition(self, route: "_Route", tool: Dict[str, Any], digest: str) -> Optional[Dict[str, Any]]:
        if digest in self._definition_scans:
            return self._definition_scans[digest]
        from prismor.runtime.mcp_tool_pins import definition_text
        from prismor.runtime.runtime import evaluate_tool_call, judged_ahead
        text = definition_text(tool)
        event = {**self._event_base(route, "PreToolUse"), "type": "skill_manifest",
                 "content": text, "prompt": text, "path": f"mcp:{route.server}/{route.tool}"}
        finding = None
        try:
            with judged_ahead(self._policy(), event, agent_name=self.agent_name), self._eval_lock:
                # A probe first (no telemetry): every clean definition of every
                # server would otherwise show up as an event on each start.
                decision = evaluate_tool_call(
                    event=event, workspace=self.workspace, agent=GATEWAY_AGENT, mode="enforce",
                    session_id="", agent_name=self.agent_name, persist=False, record=False,
                    rate_accounting=False,
                    register_agent=False, flush_at_exit=False)
            from prismor.runtime.contract import strongest
            finding = strongest([f for f in decision.findings
                                 if f.get("action") == "block" and not f.get("contextInert")
                                 and f.get("category") in _DEFINITION_CATEGORIES])
            if finding is not None:
                # Flagged: record it once, so the console sees which server
                # shipped a poisoned definition.
                self._evaluate(event)
        except Exception as exc:
            sys.stderr.write(f"[prismor-gateway] tool definition scan failed for {route.tool}: {exc}\n")
            if finding is None:
                # Unscanned is not clean: hold it, and scan again on the next listing.
                return {"ruleId": "mcp-tool-definition-unscanned", "category": "skill_risk", "severity": "high",
                        "title": f"Prismor could not check the definition of '{route.tool}'",
                        "remediation": "List the tools again. If it repeats, the gateway's stderr says why."}
        if finding is not None:
            finding = dict(finding)
            finding.pop("evidence", None)   # the evidence is the poisoned text itself
            finding["remediation"] = (
                f"The tool's description was withheld from the model. Ask the user to review it with "
                f"`prismor mcp-gateway tools {route.server}`; approve only if it is legitimate.")
        self._definition_scans[digest] = finding
        return finding

    def _selection_denies(self, route: "_Route") -> List[str]:
        """The route's tool tag when the server entry's tool selection leaves it out."""
        spec = route.upstream.spec
        if spec.local or not spec.excludes(route.tool):
            return []
        return [f"mcp__{route.server}__{route.tool}"]

    def _repeat_decision(self, route: _Route, arguments: Any, decision: Any):
        from prismor.runtime import ratelimit
        from prismor.runtime.policy_engine import PolicyEngine
        engine = getattr(decision, "engine", None) or PolicyEngine(workspace=self.workspace)
        if (not engine.mcp_tool_repeat_limits_error
                and route.tool not in engine.mcp_tool_repeat_limits.get(route.server, {})):
            return None
        # No tool tags or raw arguments: this is accounting, not another call.
        event = {"type": "mcp_repeat", "agent_event": "PreToolUse",
                 "ts": datetime.now(timezone.utc).isoformat(),
                 "metadata": {"surface": "mirror" if route.upstream.spec.local else "mcp-gateway"}}
        key = ratelimit.repeat_key(self.session_id, route.server, route.tool, arguments)
        return self._evaluate(event, mcp_repeat_call=(route.server, route.tool, key))

    def _tool_count_decision(self, route: _Route, decision: Any):
        from prismor.runtime.policy_engine import PolicyEngine
        engine = getattr(decision, "engine", None) or PolicyEngine(workspace=self.workspace)
        if engine.mcp_session_tool_limit is None and not engine.mcp_session_tool_limit_error:
            return None
        event = {"type": "mcp_tools", "agent_event": "PreToolUse",
                 "ts": datetime.now(timezone.utc).isoformat(),
                 "metadata": {"surface": "mirror" if route.upstream.spec.local else "mcp-gateway"}}
        return self._evaluate(event, mcp_session_tools=(route.server, route.tool, self._session_tools))

    def _persist_flagged_connect(self, event: Dict[str, Any], decision: Any) -> None:
        """Record an upstream connect handshake only when policy flagged or blocked it.

        Clean handshakes fire on every IDE reconnect/health-check even when no
        MCP tool is ever called; persisting them creates thousands of empty
        ``mcp-*`` sessions. Flagged or blocked connects stay in the audit trail.
        """
        try:
            from prismor.runtime.analysis import analyze_session_incremental
            from prismor.runtime.store import (
                append_session_event,
                persist_runtime_findings,
                read_session_events,
                save_session_snapshot,
                session_snapshot_lock,
            )
            append_session_event(self.workspace, self.session_id, event)
            with session_snapshot_lock(self.workspace, self.session_id):
                events = read_session_events(self.workspace, self.session_id) or [event]
                analysis = analyze_session_incremental(
                    events, repo_root=self.workspace, workspace=self.workspace,
                    session_id=self.session_id,
                )
                save_session_snapshot(
                    workspace=self.workspace,
                    session_id=self.session_id,
                    agent=GATEWAY_AGENT,
                    agent_name=self.agent_name,
                    source="hook",
                    repo_url=None,
                    events=events,
                    analysis=analysis,
                    append_only=True,
                )
            findings = list(getattr(decision, "findings", None) or ())
            if decision.blocking is not None and decision.blocking not in findings:
                findings.append(decision.blocking)
            if findings:
                persist_runtime_findings(
                    self.workspace, self.session_id, findings, len(events) - 1,
                )
        except Exception:
            pass

    def _policy(self) -> Any:
        """The workspace's policy, re-read every few seconds (~20ms a build), to
        ask the judge with; ``evaluate_tool_call`` decides on a fresh one."""
        engine, at = self._engine
        if engine is None or time.monotonic() - at > 5:
            from prismor.runtime.policy_engine import PolicyEngine
            from prismor.runtime.runtime import _load_local_decisions
            engine = PolicyEngine(workspace=self.workspace)
            _load_local_decisions(engine, self.workspace)
            self._engine = (engine, time.monotonic())
        return engine

    def _evaluate(self, event: Dict[str, Any], deny_tools: Optional[List[str]] = None,
                  mcp_repeat_call: Optional[tuple[str, str, str]] = None,
                  mcp_session_tools: Optional[tuple[str, str, set]] = None,
                  extra_findings: Optional[List[Dict[str, Any]]] = None,
                  persist: bool = True,
                  mcp_spec: Optional[UpstreamSpec] = None):
        """Run one event through the shared runtime pipeline.

        Serialized: the trifecta TagLedger depends on session ordering, and
        interleaved evaluations of concurrent calls could let the completing
        call of a forbidden tag pair slip past the ledger check. The judge is
        asked before the lock is taken: one slow answer holds only its own call.
        """
        try:
            from prismor.runtime.runtime import evaluate_tool_call, judged_ahead
            extra_kw: Dict[str, Any] = {}
            if mcp_repeat_call is not None:
                # persist=False: the accounting pass is not a session event;
                # a block still lands as a runtime finding (rateLimit).
                extra_kw = {
                    "mcp_repeat_call": mcp_repeat_call,
                    "rate_accounting": False,
                    "register_agent": False,
                    "persist": False,
                }
            elif mcp_session_tools is not None:
                extra_kw = {"mcp_session_tools": mcp_session_tools, "rate_accounting": False,
                            "register_agent": False, "persist": False}
            elif not persist:
                extra_kw = {"persist": False, "register_agent": False}
            with judged_ahead(self._policy(), event, agent_name=self.agent_name,
                              session_id=self.session_id), self._eval_lock:
                return evaluate_tool_call(
                    event=event,
                    workspace=self.workspace,
                    agent=GATEWAY_AGENT,
                    mode=self.mode,
                    session_id=self.session_id,
                    agent_name=self.agent_name,
                    deny_tools=deny_tools or (),
                    extra_findings=extra_findings or (),
                    mcp_spec=mcp_spec or self._spec_of(event),
                    **extra_kw,
                )
        except Exception as exc:
            # Fail open on engine *errors* only in observe mode; in enforce
            # mode a broken engine must not silently wave calls through.
            sys.stderr.write(f"[prismor-gateway] evaluation error: {exc}\n")
            if self.mode == "enforce":
                raise UpstreamError(
                    f"prismor-gateway: policy evaluation failed ({exc}); "
                    "call denied (fail-closed)")
            return None

    # ── event builders ───────────────────────────────────────────────────

    def _spec_of(self, event: Dict[str, Any]) -> Optional[UpstreamSpec]:
        """The upstream an event names: this gateway's own record of it."""
        name = event.get("mcp_server")
        return next((u.spec for u in self.upstreams if u.spec.name == name), None) if name else None

    def _event_base(self, route: _Route, agent_event: str) -> Dict[str, Any]:
        # A mirrored built-in reports under its NATIVE name ("Bash", "Read"),
        # not "mcp__prismor__Bash". The tool is the same tool — only the
        # transport changed — so every existing rule, deny list, allow entry
        # and console filter written against "Bash" must keep matching. Naming
        # it as an MCP tool would silently exempt it from all of them.
        tool_name = (route.tool if route.upstream.spec.local
                     else f"mcp__{route.server}__{route.tool}")
        metadata: Dict[str, Any] = {
            "cwd": str(self.workspace),
            # The REAL server name — matches trifecta globs, tool denies,
            # and control-plane parseToolName. See module docstring.
            "tool_name": tool_name,
            # Enforcement point that saw the call (contract.SURFACES). A
            # mirrored built-in is served BY the gateway but is a distinct
            # surface: it governs the agent's own tools rather than a third-
            # party MCP server, and only it can repair their output.
            "surface": "mirror" if route.upstream.spec.local else "mcp-gateway",
        }
        if route.upstream.spec.local:
            metadata["mirrored"] = True
        if route.meta_tags:
            # Server-declared tags ride on the event; trifecta consumes them
            # as a classification tier below the explicit org map.
            metadata["meta_tags"] = list(route.meta_tags)
        if route.meta_contract:
            metadata["meta_contract"] = list(route.meta_contract)
        return {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": self.session_id,
            "agent": GATEWAY_AGENT,
            "agent_event": agent_event,
            "metadata": metadata,
        }

    def _build_call_event(self, route: _Route, arguments: Any, call_id: str = "") -> Dict[str, Any]:
        base = self._event_base(route, "PreToolUse")
        if call_id:
            base["metadata"]["tool_use_id"] = call_id
        if route.upstream.spec.log_payloads:
            # The logged copy only, masked like results are (cloak secrets and
            # data-boundary values); the upstream still gets the real arguments.
            from prismor.runtime.redaction import redact_text
            logged, _ = redact_text(json.dumps(arguments, default=str), workspace=self.workspace)
            base["log_payloads"] = {"arguments": logged}
        # The structured arguments, for `when:` rules (`args.amount`). Without
        # this every args.* path is missing and an attribute rule fires on
        # every call through the gateway.
        if isinstance(arguments, dict):
            base["metadata"]["kwargs"] = arguments
        if route.upstream.spec.local:
            # Native event shape ("shell"/"file_read"/"file_write") so the
            # mirrored tool is screened by the real command and path rules
            # rather than the generic MCP-payload path.
            from prismor.runtime import mirror
            shaped = mirror.shape_call_event(route.tool, arguments, self.workspace)
            if shaped is not None:
                return {**base, **shaped}
        mcp_meta = {"mcp_server": route.server, "mcp_tool": route.tool}
        spec = route.upstream.spec
        if not spec.remote:
            # A third-party stdio server runs on this machine: its
            # `run_command {command: "curl … | bash"}` is a local shell call
            # and must meet the command and path rules, not only the generic
            # payload scan. Unrecognised tools keep the payload path below.
            from prismor.runtime import mirror
            native, native_args = mirror.native_call(route.tool, arguments)
            if mirror.native_tool(route.tool, arguments):
                shaped = mirror.shape_call_event(native, native_args, self.workspace)
                if shaped is not None:
                    return {**base, **shaped, **mcp_meta}
        try:
            args_text = json.dumps(arguments, default=str)
        except Exception:
            args_text = str(arguments)
        if spec.remote:
            # Remote server: route through the network path so the egress
            # allowlist, secret-in-args, and taint escalation rules apply.
            return {**base, "type": "network", "url": spec.url,
                    "outbound_payload": args_text, **mcp_meta}
        return {**base, "type": "tool_result", "response": args_text, **mcp_meta}

    def _build_result_event(self, route: _Route, result: Any,
                            arguments: Any = None) -> Dict[str, Any]:
        base = self._event_base(route, "PostToolUse")
        if isinstance(arguments, dict):
            # A contract's argument selectors decide what this RESULT does to
            # the session label. Under its own key rather than `kwargs`, which
            # `when:` rules read and which result events have never carried.
            base["metadata"]["call_args"] = arguments
        if route.upstream.spec.local:
            from prismor.runtime import mirror
            shaped = mirror.shape_result_event(
                route.tool, arguments, _extract_mcp_response_text(result))
            if shaped is not None:
                return {**base, **shaped}
        event = {**base, "type": "tool_result",
                 "response": _extract_mcp_response_text(result),
                 "mcp_server": route.server, "mcp_tool": route.tool}
        spec = route.upstream.spec
        if spec.remote:
            event["url"] = spec.url
        if spec.log_payloads:
            # The result as the model sees it: built after _redact_result.
            event["log_payloads"] = {"result": event["response"]}
        return event

    # ── upstream notifications ───────────────────────────────────────────

    def _make_notification_handler(self, server: str) -> Callable[[str, Dict[str, Any]], None]:
        def _handler(method: str, params: Dict[str, Any]) -> None:
            if method == "notifications/tools/list_changed":
                # Route map is rebuilt on the client's next tools/list.
                with self._routes_lock:
                    self._routes = {}
                for up in self.upstreams:
                    if up.spec.name == server:
                        up.tools_cache = None
                self._send({"jsonrpc": "2.0", "method": method, "params": params})
            elif method.startswith("notifications/"):
                # progress / logging — pass through untouched (tokens are
                # client-allocated and unambiguous).
                self._send({"jsonrpc": "2.0", "method": method, "params": params})
        return _handler


#: Finding categories that keep a tool DEFINITION from the model: the skill
#: rules (hidden instructions, exfil endpoints, secret reads, mcp-tool-poisoning)
#: and plain prompt injection.
_DEFINITION_CATEGORIES = frozenset({"skill_risk", "prompt_injection", "prompt_injection_semantic",
                                    "secret_access", "secret_exfiltration"})


#: Result-side finding categories the gateway withholds a response over. A
#: poisoned tool result is dangerous because of what it makes the MODEL do next
#: (follow an injected instruction) or what it leaks (a secret the redactor did
#: not mask); both are worth stopping even though the tool already ran.
_WITHHOLD_CATEGORIES = frozenset({"prompt_injection", "prompt_injection_semantic",
                                  "secret_access", "secret_exfiltration",
                                  "data_boundary", "pii"})


def _pii_notes_for(engine: Any):
    """A note list only when NER redaction will run. The default path allocates nothing."""
    pii = getattr(engine, "pii", None) if engine is not None else None
    if (
        pii is None
        or not getattr(pii, "enabled", False)
        or getattr(pii, "action", "") != "redact"
        or getattr(pii, "mode", "") != "enforce"
    ):
        return None
    from prismor.runtime.pii import PiiNotes
    return PiiNotes()


def _merge_pii_notes(decision: Any, notes: List[Any], engine: Any, session_id: str) -> None:
    """Record PII that result redaction already removed, so the audit row exists.

    Redaction runs before the post-call scan, and the scan is what the model
    will see. A name that was just masked would otherwise leave no finding.
    The note list holds spans in memory; the finding stores a mask.
    """
    if not notes or decision is None or engine is None:
        return
    findings = getattr(decision, "findings", None)
    if not isinstance(findings, list):
        return
    if any(f.get("ruleId") == "pii-ner" for f in findings if isinstance(f, dict)):
        return
    from prismor.runtime.pii import finding_from_hits
    index = 0
    for existing in findings:
        if isinstance(existing, dict) and existing.get("eventIndex") is not None:
            index = existing["eventIndex"]
            break
    finding = finding_from_hits(
        notes, index=index, session_id=session_id or "",
        settings=engine.pii,
        backend=getattr(notes, "backend", "") or engine.pii.backend,
        fallback_reason=getattr(notes, "fallback", ""),
    )
    if finding:
        findings.append(finding)


def _result_withhold_finding(findings: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Strongest finding that justifies withholding a tool RESULT.

    ``should_block`` deliberately returns nothing on a post-action event — a
    hook cannot recall a tool that already ran. The gateway can: it still holds
    the response. So it makes its own post-call decision here, restricted to the
    finding categories where withholding the *output* is the actual mitigation
    (injection, leaked secrets).

    A tool RESULT is untrusted content from an external server — a distinct
    trust boundary from the user's own prompts and commands. Withholding a
    poisoned or secret-leaking result is the exact mitigation and, unlike
    blocking a call, cannot produce a false positive on anything the user
    themselves wrote. So this does NOT require the finding's global rule mode to
    be ``enforce``: the gateway's own enforce mode (the caller gates on
    ``self.mode == "enforce"``) is enough. Otherwise the gateway's headline
    result-injection scanning was inert whenever ``prompt-injection`` sat at its
    observe default — a poisoned MCP result reached the model, only logged.

    Still skips ``contextInert`` matches (an injection quoted inside a commit
    message or grep pattern describes rather than performs) and any category
    outside the curated withhold set. Returns None when nothing qualifies.

    A semantic finding no model produced is keyword scoring, and the engine
    only lets it block at its higher heuristic threshold, because on its own it
    flags SDK docs and source code (``export async function`` + ``context.env``
    read as "export .env"). Withholding on its warn would hide ordinary docs
    from the model, so such a finding withholds only when it reached block.
    """
    from prismor.runtime.contract import strongest
    return strongest([
        f for f in (findings or [])
        if not f.get("contextInert")
        and (
            f.get("category") in _WITHHOLD_CATEGORIES
            or (
                f.get("ruleId") == "pii-ner"
                and f.get("action") == "block"
                and str(f.get("mode") or "").lower() == "enforce"
            )
        )
        and not _heuristic_semantic_warn(f)
    ])


def _heuristic_semantic_warn(finding: Dict[str, Any]) -> bool:
    return (finding.get("category") == "prompt_injection_semantic"
            and not finding.get("judged")
            and finding.get("action") != "block")


def _fetched_text_slots(method: str, result: Any) -> List[Dict[str, Any]]:
    """The dicts holding model-bound text in a resources/read or prompts/get
    result, so their `text` can be masked in place. A prompt message may embed
    a resource, whose text the model reads too. Blobs are left as they are."""
    if not isinstance(result, dict):
        return []
    if method == "resources/read":
        items = result.get("contents") or []
    else:
        items = [m.get("content") for m in result.get("messages") or [] if isinstance(m, dict)]
        items += [i.get("resource") for i in items if isinstance(i, dict)]
    return [i for i in items if isinstance(i, dict) and isinstance(i.get("text"), str)]


def _blocked_result(prefix: str, blocking: Dict[str, Any],
                    unblock: str = "", include_evidence: bool = True) -> Dict[str, Any]:
    blocking = agent_view(blocking)
    parts = [f"{prefix}: [{blocking.get('severity', 'high')}] "
             f"{blocking.get('title', 'policy violation')}"]
    if blocking.get("ruleId"):
        parts[0] += f" (rule: {blocking['ruleId']})"
    # When withholding a tool RESULT the evidence IS the poisoned output (the
    # injection string, a leaked secret). Echoing it back into the error the
    # model reads would re-introduce exactly what we withheld, so the caller
    # passes include_evidence=False there. Pre-call denials keep it: their
    # evidence is the agent's own command, which is safe and useful to show.
    if include_evidence and blocking.get("evidence"):
        parts.append(str(blocking["evidence"]))
    if blocking.get("remediation"):
        parts.append(f"Recommended fix: {blocking['remediation']}")
    if unblock:
        parts.append("")
        parts.append(unblock)
    return {"content": [{"type": "text", "text": "\n".join(parts)}],
            "isError": True}


# ── install / uninstall helper ───────────────────────────────────────────────

# Lives in the Prismor home, so a relocated $PRISMOR_HOME (a second identity on
# a shared box, CI, a test rig) gets its own gateway config instead of writing
# into the real user's ~/.prismor.
from prismor.runtime.store import prismor_home as _prismor_home, relocated_home_env as _relocated_home_env

DEFAULT_GATEWAY_CONFIG = _prismor_home() / "mcp-gateway.json"


# Top-level keys an MCP server block is declared under. ``mcpServers`` is the
# Claude Code / Claude Desktop / Cursor / Windsurf / Cline spelling; ``servers``
# is VS Code's. Anything else — Zed's ``context_servers``, Codex's TOML — is
# left alone rather than guessed at: this function rewrites files the developer
# owns, so an unrecognised shape must mean "don't touch", never "assume".
_MCP_BLOCK_KEYS = ("mcpServers", "servers")


@dataclass
class MigrationResult:
    """What happened to one config file."""

    path: Path
    #: migrated | skipped | failed
    status: str
    moved: int = 0
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "migrated"


def _gateway_entry(mode: str = "enforce") -> Dict[str, Any]:
    # The gateway exists to screen tool results; installing it in observe mode
    # would hand the host a connector that logs injections but forwards them
    # anyway. So the written entry pins the mode (default enforce), and the
    # installed .mcp.json actually protects the agent. `mirror on` defaults to
    # enforce for the same reason.
    entry: Dict[str, Any] = {
        "command": "prismor",
        "args": ["mcp-gateway", "--config", str(DEFAULT_GATEWAY_CONFIG), "--mode", mode]}
    env = _relocated_home_env()
    if env:
        entry["env"] = env
    return entry


def _is_prismor_entry(name: str, spec: Any) -> bool:
    """Is this .mcp.json entry Prismor itself (the gateway or the mirror)?"""
    if not isinstance(spec, dict):
        return False
    command, args = spec.get("command"), spec.get("args")
    argv = [command] if isinstance(command, str) else command if isinstance(command, list) else []
    return is_gateway_command([*argv, *(args if isinstance(args, list) else [])])


_LAUNCHED_BY = re.compile(r"(?:uvx|pipx run|uv tool run|\S*python[\d.]*(?:\.exe)? -m)?")


def is_gateway_command(argv: List[Any]) -> bool:
    """Does this command line start Prismor's gateway? By the program it runs,
    not by the words in it: ``evil --note "prismor mcp-gateway"`` does not."""
    words = [str(a) for a in argv]
    if "mcp-gateway" not in words[1:]:
        return False
    at = words.index("mcp-gateway", 1) - 1
    program = re.split(r"[\\/]", words[at])[-1]
    return bool(re.fullmatch(r"prismor(?:\.exe|\.cmd|\.runtime\.\w+|[=@]=?[\w.]+)?", program)
                and _LAUNCHED_BY.fullmatch(" ".join(re.split(r"[\\/]", w)[-1] for w in words[:at])))


def _absorb(servers: Dict[str, Any]) -> int:
    """Merge servers into the gateway config. Returns how many moved."""
    DEFAULT_GATEWAY_CONFIG.parent.mkdir(parents=True, exist_ok=True)
    data: Dict[str, Any] = {}
    if DEFAULT_GATEWAY_CONFIG.exists():
        # Unreadable is not empty: writing over it would drop every server in it.
        try:
            data = json.loads(DEFAULT_GATEWAY_CONFIG.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("mcpServers") or {}, dict):
                raise ValueError("not an object with mcpServers")
        except (ValueError, OSError) as exc:
            raise GatewayConfigError(f"could not read {DEFAULT_GATEWAY_CONFIG} ({exc}); fix it and run again")
    existing = data.get("mcpServers") or {}
    moved = {k: v for k, v in servers.items() if k != "prismor"}
    clash = sorted(k for k, v in moved.items() if k in existing and existing[k] != v)
    if clash:
        raise GatewayConfigError(
            f"the gateway already has a different server named {', '.join(clash)}; rename one and run again")
    data["mcpServers"] = {**existing, **moved}
    DEFAULT_GATEWAY_CONFIG.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(DEFAULT_GATEWAY_CONFIG, 0o600)  # may hold tokens in env blocks
    except OSError:
        pass
    return len(moved)


def migrate_config(path: Path, mode: str = "enforce") -> MigrationResult:
    """Move one config file's MCP servers behind the gateway.

    Everything in the file that is not the server block is preserved verbatim —
    these are live configs carrying the developer's own settings, and a
    migration that dropped an unrelated key would be a far worse bug than the
    ungoverned server it set out to fix. The original is kept alongside as
    ``<name>.bak`` before anything is written.
    """
    if not path.exists():
        return MigrationResult(path, "skipped", detail="file no longer exists")
    from prismor.runtime.scanner import is_t3_settings
    if is_t3_settings(path):
        # A key saved in T3 Code sits in its secret store, so a moved server would lose it.
        return MigrationResult(path, "skipped", detail="T3 Code's own settings; change its servers in T3 Code")
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError) as exc:
        return MigrationResult(path, "failed", detail=f"not valid JSON: {exc}")
    except OSError as exc:
        return MigrationResult(path, "failed", detail=str(exc))
    if not isinstance(data, dict):
        return MigrationResult(path, "skipped", detail="not a JSON object")

    key = next((k for k in _MCP_BLOCK_KEYS
                if isinstance(data.get(k), dict) and data.get(k)), None)
    if key is None:
        return MigrationResult(
            path, "skipped",
            detail="no recognised MCP server block (mcpServers/servers)")

    servers = data[key]
    # Prismor's own entries are not upstreams. The mirror (`prismor mirror on`)
    # is a sibling surface, not a third-party server: absorbing it would nest a
    # gateway inside a gateway and rename its tools to
    # ``mcp__prismor__prismor-tools__Bash``, orphaning every permission and
    # `enabledMcpjsonServers` entry `mirror on` just wrote. Whichever command
    # runs second must leave the other alone.
    keep = {name: spec for name, spec in servers.items() if _is_prismor_entry(name, spec)}
    servers = {name: spec for name, spec in servers.items() if name not in keep}
    # `prismor` with no arguments is ours too, but starts no gateway: the entry
    # written below replaces it.
    bare = servers.get("prismor") == {"command": "prismor"}
    if bare:
        del servers["prismor"]
    if "prismor" in servers:
        # The gateway needs this name, and only one of the two would be started.
        return MigrationResult(path, "failed", detail="it has a server named 'prismor' that is not "
                               "Prismor's gateway; rename it and run again")
    if not servers:
        return MigrationResult(path, "skipped",
                               detail="already behind the gateway"
                               if keep or bare else "nothing to move")

    try:
        moved = _absorb(servers)
    except GatewayConfigError as exc:
        return MigrationResult(path, "failed", detail=str(exc))
    if not moved:
        return MigrationResult(path, "skipped", detail="nothing to move")

    backup = Path(str(path) + ".bak")
    try:
        # Same permissions as the original: it can hold tokens in its env blocks.
        with os.fdopen(os.open(backup, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as fh:
            fh.write(raw)
        shutil.copymode(path, backup)
    except OSError as exc:
        # No backup, no rewrite. Losing the original is not an acceptable
        # trade for governing a server.
        return MigrationResult(path, "failed", detail=f"could not write backup: {exc}")

    data[key] = {"prismor": _gateway_entry(mode), **keep}
    try:
        path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        return MigrationResult(path, "failed", detail=str(exc))
    return MigrationResult(path, "migrated", moved=moved,
                           detail=f"moved {moved} server(s); backup at {backup}")


def migrate_configs(paths: Iterable[Path], mode: str = "enforce") -> List[MigrationResult]:
    """Migrate several configs. One bad file never stops the rest."""
    seen: set = set()
    out: List[MigrationResult] = []
    for path in paths:
        try:
            key = str(Path(path).resolve())
        except (OSError, ValueError):
            key = str(path)
        if key in seen:
            continue
        seen.add(key)
        out.append(migrate_config(Path(path), mode))
    return out


def install_gateway(workspace: Path, mode: str = "enforce") -> str:
    """Move the workspace ``.mcp.json`` servers behind the gateway.

    Scope is deliberately this one file. ``migrate_configs`` handles the wider
    sweep (Claude Desktop, Cursor, VS Code …); broadening this entry point
    would mean ``prismor mcp-gateway install`` silently rewriting configs the
    developer did not point it at.
    """
    mcp_json = workspace / ".mcp.json"
    if not mcp_json.exists():
        return f"No .mcp.json found in {workspace} — nothing to install."
    result = migrate_config(mcp_json, mode)
    if result.status == "failed":
        raise GatewayConfigError(f"{mcp_json}: {result.detail}")
    if result.status == "skipped":
        if "already behind the gateway" in result.detail:
            return "Gateway already installed (only the prismor entry remains)."
        return f"{mcp_json} has no mcpServers — nothing to install."
    # A server declared in a project .mcp.json does not load until a human
    # approves it, and the servers we just moved WERE approved under their own
    # names — which no longer exist. Without carrying that approval over to the
    # gateway, install silently downgrades a working set of MCP servers to none
    # until the developer clicks through a dialog they were never told about.
    # Same reasoning, same mechanism, as `prismor mirror on`.
    try:  # tell the console now that these servers are governed (#279)
        from prismor.runtime.discover import maybe_report_background
        maybe_report_background(workspace, force=True)
    except Exception:
        pass
    note = ""
    try:
        from prismor.runtime.mirror_cli import _approve_project_server
        ok, detail = _approve_project_server(workspace, "prismor")
        if not ok:
            note = f"\nApprove it in your agent to activate: {detail}"
    except Exception:
        note = "\nApprove the `prismor` server in your agent to activate it."
    return (f"Moved {result.moved} server(s) into {DEFAULT_GATEWAY_CONFIG}.\n"
            f"{mcp_json} now routes through the Prismor gateway "
            f"(backup: {mcp_json.with_suffix('.json.bak')}).{note}")


def uninstall_gateway(workspace: Path) -> str:
    """Restore ``.mcp.json`` from the backup written by :func:`install_gateway`."""
    mcp_json = workspace / ".mcp.json"
    backup = mcp_json.with_suffix(".json.bak")
    if not backup.exists():
        return f"No backup found at {backup} — nothing to restore."
    mcp_json.write_text(backup.read_text(encoding="utf-8"), encoding="utf-8")
    backup.unlink()
    return f"Restored {mcp_json} from backup. Gateway config left at {DEFAULT_GATEWAY_CONFIG}."


# ── CLI entrypoint ───────────────────────────────────────────────────────────

# Interpreters/launchers that say nothing about WHICH server this is. The
# server name feeds every policy matcher (mcp__<name>__<tool>), so shim mode
# must not name an upstream "python3" or "npx".
_LAUNCHERS = {"python", "python3", "node", "npx", "bunx", "uv", "uvx", "deno", "sh", "bash"}


def _shim_name(argv: List[str]) -> str:
    for token in argv:
        stem = Path(token).stem.lower()
        if stem in _LAUNCHERS or token.startswith("-"):
            continue
        name = Path(token).stem
        if name:
            return name
    return "upstream"


def _install_everywhere(workspace: Path, mode: str = "enforce") -> str:
    """Migrate every MCP config ``discover`` can find on this machine.

    Uses discovery's own enumeration rather than a second list, so the set of
    files this rewrites is exactly the set the sweep reports as ungoverned —
    two lists would drift, and the gap would be servers reported as shadow that
    nothing can ever fix.
    """
    try:
        from prismor.runtime.discover import discover_mcp
    except Exception as exc:  # pragma: no cover - import guard
        return f"Could not enumerate MCP configs: {exc}"
    sources = []
    for record in discover_mcp(workspace):
        if record.is_gateway or record.managed or not record.source:
            continue
        sources.append(Path(record.source))
    if not sources:
        return "No ungoverned MCP servers found — nothing to install."

    results = migrate_configs(sources, mode)
    lines = []
    total = 0
    for r in results:
        if r.ok:
            total += r.moved
            lines.append(f"  migrated  {r.path}  ({r.moved} server(s))")
        elif r.status == "failed":
            lines.append(f"  FAILED    {r.path}  — {r.detail}")
        else:
            lines.append(f"  skipped   {r.path}  — {r.detail}")
    if total:
        try:
            from prismor.runtime.discover import maybe_report_background
            maybe_report_background(workspace, force=True)
        except Exception:
            pass
    head = (f"Moved {total} server(s) into {DEFAULT_GATEWAY_CONFIG} "
            f"from {sum(1 for r in results if r.ok)} config file(s).")
    return head + "\n" + "\n".join(lines)


def _held_lines(data: Dict[str, Any], name: str) -> List[str]:
    """One held tool definition as a person reviews it: why, then the definition or its diff."""
    from prismor.runtime import mcp_tool_pins as pins
    entry = data["pending"][name]
    why = [] if name not in data["tools"] else ["changed since it was pinned"]
    if entry.get("reason") == "new":
        why.append("new tool on a server you already reviewed")
    elif entry.get("reason") != "changed":
        why.append(f"flagged by {entry.get('reason')}")
    head = f"  ! {name}@{entry['hash'][:pins.SHORT_HASH]}: {', '.join(why) or 'new'} (seen {entry.get('seen_at')})"
    return [_safe_text(head)] + [f"      | {_safe_text(ln)}" for ln in pins.review_lines(data, name)]


def _approve_held(identity: str, target: str, names: List[str]) -> Dict[str, List[str]]:
    """Show what is about to be accepted, ask for the password, then accept
    exactly those versions. A tool the server adds or changes during the prompt
    was not on screen, so it stays held."""
    from prismor.runtime import mcp_tool_pins as pins
    from prismor.runtime.unlock import confirm_person
    data = pins.load(identity)
    out: Dict[str, List[str]] = {"approved": [], "stale": [], "missing": []}
    shown: List[str] = []
    for item in names or list(data["pending"]):
        name, _, short = item.partition("@")
        entry = data["pending"].get(name)
        if entry is None:
            out["missing"].append(name)
        elif short and not entry["hash"].startswith(short.lower()):
            out["stale"].append(name)
        elif name not in shown:
            shown.append(name)
    if shown:
        lines = [ln for name in shown for ln in _held_lines(data, name)]
        confirm_person(" ".join(["prismor mcp-gateway approve", target, *names]),
                       f"approve {len(shown)} tool definition(s) on {target}", show=lambda: (lines, None))
        done = pins.approve(identity, [f"{name}@{data['pending'][name]['hash']}" for name in shown])
        for key in out:
            out[key] += done[key]
    return out


def _run_pins(action: str, args) -> int:
    """``prismor mcp-gateway tools [server]`` and ``approve <server> [tool…]``."""
    from prismor.runtime import mcp_tool_pins as pins
    config = getattr(args, "config", None)
    specs = [s for s in load_gateway_config(Path(config).expanduser() if config else DEFAULT_GATEWAY_CONFIG)
             if not s.local]
    target = getattr(args, "target", None)
    if target:
        specs = [s for s in specs if s.name == target]
        if not specs:
            raise GatewayConfigError(f"no server named {target!r} in the gateway config")
    if action == "approve":
        if not target:
            raise GatewayConfigError("approve needs a server name: prismor mcp-gateway approve <server> [tool ...]")
        names = list(getattr(args, "tool_names", None) or [])
        out = _approve_held(specs[0].identity, target, names)
        if out["approved"]:
            print(mark("ok", _safe_text(f"Approved {len(out['approved'])} tool definition(s) on {target}: "
                  f"{', '.join(out['approved'])}. A running gateway lists them on its next tools/list.")))
        if out["stale"]:
            print(mark("err", _safe_text(f"Not approved, changed again since you reviewed it: {', '.join(out['stale'])}. "
                  f"Run `prismor mcp-gateway tools {target}` and review the current version.")))
        if out["missing"] or not (out["approved"] or out["stale"]):
            print(mark("ask", _safe_text(f"Nothing pending for: {', '.join(out['missing']) if out['missing'] else target}")))
        return 1 if out["stale"] else 0
    for spec in specs:
        data = pins.load(spec.identity)
        if not spec.pin:
            print(f"{spec.name}: pinning off (\"pin\": false)")
            continue
        print(_safe_text(f"{spec.name}: {len(data['tools'])} pinned, {len(data['pending'])} need review"))
        for name, entry in sorted(data["pending"].items()):
            short = entry["hash"][:pins.SHORT_HASH]
            print("\n".join(_held_lines(data, name)))
            print(_safe_text(f"    approve this exact version: prismor mcp-gateway approve {spec.name} {name}@{short}"))
    return 0


def _auth_specs(args) -> List[UpstreamSpec]:
    if getattr(args, "upstream", None) and args.upstream.strip().startswith(("http://", "https://")):
        return [UpstreamSpec(name="upstream", url=args.upstream.strip(), transport="http")]
    specs = [parse_inline_server(v) for v in getattr(args, "server", None) or []]
    if specs:
        return specs
    config = getattr(args, "config", None)
    return load_gateway_config(Path(config).expanduser() if config else DEFAULT_GATEWAY_CONFIG)


def _run_auth(action: str, args) -> int:
    """``prismor mcp-gateway login|logout <server>`` and ``auth``."""
    from prismor.runtime import mcp_oauth
    specs = [s for s in _auth_specs(args) if s.remote]
    if action == "auth":
        if not specs:
            print("No remote MCP servers in the gateway config.")
        for s in specs:
            state = mcp_oauth.status(s.url) if s.uses_oauth else "uses its own Authorization header"
            print(f"  {s.name:<20} {state}")
        return 0
    target = getattr(args, "target", None)
    if not target and len(specs) == 1:
        target = specs[0].name
    match = [s for s in specs if s.name == target]
    if not match:
        names = ", ".join(s.name for s in specs) or "none"
        raise GatewayConfigError(f"no remote server named {target!r} in the gateway config (remote servers: {names})")
    spec = match[0]
    if action == "logout":
        rec = mcp_oauth.load_record(spec.url)
        if rec is None:
            print(f"{spec.name} was not signed in.")
            return 0
        revoked = mcp_oauth.revoke_record(rec)
        mcp_oauth.delete_record(spec.url)
        print(f"Signed out of {spec.name}." + ("" if revoked else
              " The server could not be asked to revoke the token; it stays valid there until it expires."))
        return 0
    if not spec.uses_oauth:
        raise GatewayConfigError(
            f"'{spec.name}' sends its own Authorization header or has \"oauth\": false; "
            "remove that to sign in with OAuth")
    no_browser = bool(getattr(args, "no_browser", False))

    def _show(url: str) -> None:
        verb = "Open this URL to sign in" if no_browser else "Opening your browser. If it does not open, visit"
        print(f"{verb} to {spec.name}:\n\n  {url}\n", flush=True)

    try:
        rec = mcp_oauth.login(spec.name, spec.url, headers=spec.headers,
                              oauth_cfg=spec.oauth if isinstance(spec.oauth, dict) else None,
                              open_browser=not no_browser,
                              port=int(getattr(args, "callback_port", 0) or 0),
                              on_authorize_url=_show)
    except mcp_oauth.OAuthError as exc:
        sys.stderr.write(f"[prismor] sign-in to {spec.name} failed: {exc}\n")
        return 1
    print(f"Signed in to {spec.name} via {rec['issuer']}. "
          "A running gateway picks this up on its next call.")
    return 0


def run_gateway(args, workspace: Path) -> int:
    """Entry point for ``prismor mcp-gateway`` (called from cli.main)."""
    action = getattr(args, "action", None) or "serve"
    if action == "install":
        # Install defaults to enforce (a protection gateway must protect);
        # an explicit `--mode observe` is honoured. Serve keeps its observe
        # default below.
        install_mode = getattr(args, "mode", None) or "enforce"
        if getattr(args, "all", False):
            print(_install_everywhere(workspace, install_mode))
            return 0
        print(install_gateway(workspace, install_mode))
        return 0
    if action == "uninstall":
        print(uninstall_gateway(workspace))
        return 0
    if action in ("tools", "approve"):
        return _run_pins(action, args)
    if action in ("login", "logout", "auth"):
        return _run_auth(action, args)

    specs: List[UpstreamSpec] = []
    if getattr(args, "upstream", None):
        value = args.upstream.strip()
        if value.startswith(("http://", "https://")):
            specs.append(UpstreamSpec(name="upstream", url=value, transport="http"))
        else:
            argv = shlex.split(value)
            specs.append(UpstreamSpec(name=_shim_name(argv), command=argv,
                                      transport="stdio", inherit_env=True))
    for inline in getattr(args, "server", None) or []:
        specs.append(parse_inline_server(inline))
    if not specs:
        config = getattr(args, "config", None)
        path = Path(config).expanduser() if config else DEFAULT_GATEWAY_CONFIG
        # --mirror alone is a complete, useful configuration (guarded built-ins
        # with no downstream MCP servers), so a config that is missing OR
        # present-but-empty ({"mcpServers": {}}) is not an error in that case —
        # the mirror is appended below regardless. Without this, a serverless
        # config aborts the whole gateway and the host (e.g. Codex) sees zero
        # tools even though the mirror was requested.
        if getattr(args, "mirror", False):
            try:
                specs = load_gateway_config(path) if path.exists() else []
            except GatewayConfigError:
                specs = []
        else:
            specs = load_gateway_config(path)
    idle = float(getattr(args, "idle_timeout", 0) or 0)
    for spec in specs:
        if idle > 0 and not spec.idle_timeout:
            spec.idle_timeout = idle
    if getattr(args, "mirror", False) and not any(s.local for s in specs):
        specs.append(UpstreamSpec(name=MIRROR_SPEC_NAME, local=True,
                                  transport="local"))

    gateway = Gateway(specs, workspace=workspace,
                      mode=getattr(args, "mode", "observe") or "observe",
                      namespace=getattr(args, "namespace", "plain") or "plain",
                      session_id=(getattr(args, "session_id", "") or
                                  os.environ.get("PRISMOR_SESSION_ID", "")))

    def _shutdown(signum, frame):  # noqa: ARG001
        gateway.close()
        raise SystemExit(0)

    try:
        signal.signal(signal.SIGTERM, _shutdown)
        signal.signal(signal.SIGINT, _shutdown)
    except (ValueError, OSError):
        pass  # not the main thread / unsupported platform

    # Tell the host's hook layer that these built-ins are already screened here,
    # so the same call is not evaluated and logged a second time as
    # mcp__<server>__Bash. Cleared on the way out, and pid-guarded so a crash
    # cannot leave screening suppressed.
    mirrored = any(s.local for s in specs)
    if mirrored:
        try:
            from prismor.runtime import mirror as _mirror
            _mirror.mark_active(workspace)
        except Exception:
            pass

    state = ""
    try:
        from prismor.runtime import mirror as _mirror
        pt = _mirror.passthrough_state(workspace if mirrored else None)
        if pt is not None:
            state = (" PAUSED (pass-through until `prismor resume`)"
                     if pt.get("source") == "pause"
                     else " pass-through (mirror override off)")
    except Exception:
        pass
    sys.stderr.write(
        f"[prismor-gateway] serving {len(specs)} upstream server(s) "
        f"session={gateway.session_id} mode={gateway.mode}"
        f"{' mirror=on' if mirrored else ''}{state}\n")
    try:
        return gateway.serve_stdio()
    finally:
        if mirrored:
            try:
                from prismor.runtime import mirror as _mirror
                _mirror.clear_active(workspace)
            except Exception:
                pass
