"""prismor/runtime/proxy.py — the LLM lane: a policy proxy for model traffic.

Prismor already screens agents at the places where a tool call *executes* —
coding-agent hooks, the MCP gateway, the mirrored built-ins, in-process SDK
adapters. All of those require the agent to cooperate: something has to be
hooked, wired, or imported. This surface requires only that the agent's model
traffic pass through a URL we control::

    ANTHROPIC_BASE_URL=http://127.0.0.1:7080  claude
    codex -c openai_base_url=http://127.0.0.1:7080/v1   # Codex ignores OPENAI_BASE_URL

    # Google Gen AI SDK (Gemini API, Vertex, Gemini Enterprise Agent Platform)
    genai.Client(http_options=types.HttpOptions(base_url="http://127.0.0.1:7080"))

    # A2A (Agent-to-Agent): point the client's base URL at the proxy. A2A names
    # its method in the JSON-RPC body, so the same endpoint serves both lanes.

That is the one lever that works on an agent Prismor cannot hook, which is
most of them. The A2A lane screens the message an agent sends to another agent
(and masks secrets on the way out) through the very same policy engine.

What makes this different from an AI gateway
--------------------------------------------
Every gateway in this category screens *text*: prompt in, completion out, regex
or a classifier over both. That is the weakest thing you can do with the
position, because the dangerous part of an agent turn is not the prose — it is
the ``tool_use`` block at the end of it, the one the harness is about to
execute.

This proxy screens the tool call. A ``tool_use`` in the model's response is
reshaped into the same canonical event a Bash hook produces
(:func:`prismor.runtime.mirror.shape_call_event`) and run through the same
:func:`~prismor.runtime.runtime.evaluate_tool_call`, so the rule that stops
``rm -rf /`` at the hook layer stops the model from *proposing* it here — one
policy, whether the call arrives through a hook, an MCP server, or a raw HTTPS
request to api.anthropic.com.

Streaming, and why tool blocks are held
---------------------------------------
Refusing after the client has already read the bytes is theatre. Text deltas
stream through untouched (minus cloak masking); a ``tool_use`` content block is
*buffered* from its ``content_block_start`` until its ``content_block_stop``,
evaluated whole, and then either released verbatim or replaced with a refusal.
The client never sees a complete tool call that policy would deny. Cost: the
tool block lands in one burst instead of streaming in. Nobody watches JSON
arguments type themselves out, so this is free in practice.

Fail-closed
-----------
In ``enforce`` mode an engine error refuses the request; in ``observe`` it logs
and forwards. Same rule as the MCP gateway — a broken engine must not become a
silent allow.

Dependencies
------------
Stdlib only (``http.server`` + ``http.client``), like the rest of the runtime.
The package has exactly one runtime dependency and this surface does not add a
second: a proxy that drags in a web framework is a proxy nobody deploys next to
the agent it is supposed to be governing.
"""
from __future__ import annotations

import base64
import hashlib
from collections import OrderedDict
import hmac
import json
import math
import os
import posixpath
import queue
import struct
import re
import signal
import ssl
import subprocess
import sys
import threading
import time
import zlib
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from socketserver import ThreadingMixIn
from types import SimpleNamespace
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlsplit

from prismor.runtime.canary import agent_view
from prismor.runtime.http_gate import browser_gate
from prismor.runtime.proxy_placeholders import (
    MARK, agent_fills_placeholders, dumps, unwrap_history, wrap_call)
from prismor.runtime.redaction import MaskingError
from prismor.runtime.sigv4 import _canonical_query, aws_canonical_path, sigv4_headers  # noqa: F401  (re-exported)

PROXY_AGENT = "prismor-proxy"
SURFACE_ID = "llm-proxy"

#: Path → provider. The client points its SDK at us with no other change, so
#: the route has to be inferred from the request the SDK would have sent
#: anyway. A generation path that is not in this list is refused in enforce
#: mode. Health, model listing, and embeddings stay on the passthrough list.
PROVIDER_ROUTES: Tuple[Tuple[str, str], ...] = (
    ("/v1/messages", "anthropic"),
    ("/v1/completions", "openai"),
    ("/v1/complete", "anthropic"),
    ("/v1/chat/completions", "openai"),
    ("/v1/responses", "openai"),
    # Compaction is a model call over the whole conversation, so it is screened
    # like one: Codex and the Agents SDK send it mid-run.
    ("/v1/responses/compact", "openai"),
    ("/openai/responses/compact", "openai"),
    ("/backend-api/codex/responses/compact", "openai"),
    # Codex signed in with ChatGPT: the Responses shape on chatgpt.com.
    ("/backend-api/codex/responses", "openai"),
    # Gemini names the method in the path, not the body, and carries the model
    # there too: /v1beta/models/gemini-2.5-pro:generateContent. Matching the
    # suffix covers both the Gemini API and the Vertex
    # /publishers/google/models/... form with one entry each.
    (":generateContent", "google"),
    (":streamGenerateContent", "google"),
    # Bedrock InvokeModel carries the model's own body: Anthropic messages for
    # Claude, chat/completions for gpt-oss, Mistral or Qwen. The path does not
    # say which, so a reply is read in whichever shape it has.
    # The response is AWS event-stream framing, not SSE. The request is still
    # screened; a tool call in it must not be forwarded unscreened.
    ("/invoke-with-response-stream", "anthropic"),
    ("/invoke", "anthropic"),
    # Bedrock Converse: one message shape for every Bedrock model, close enough
    # to Anthropic's to be read beside it (see ``_converse_message``).
    ("/converse-stream", "anthropic"),
    ("/converse", "anthropic"),
    # Vertex partner models: the publisher's own body, the model in the path.
    # ``generation_route`` picks the shape by publisher.
    (":rawPredict", "anthropic"),
    (":streamRawPredict", "anthropic"),
    # Azure OpenAI puts the deployment in the path:
    # /openai/deployments/<d>/chat/completions?api-version=... -- so the
    # "/v1/chat/completions" suffix above never matches it.
    ("/chat/completions", "openai"),
    ("/openai/responses", "openai"),
    # Ollama's own API. Answered whole, see ``_OLLAMA_PATHS``.
    ("/api/chat", "openai"),
    ("/api/generate", "openai"),
)

#: Ollama streams newline-delimited JSON unless told not to. The proxy asks for
#: one object instead, which is also a valid one-line stream.
_OLLAMA_PATHS = ("/api/chat", "/api/generate")

#: The rest of Ollama's API. The client sends no credential to pick an upstream
#: by, so without naming these they went to the default one, a cloud provider.
#: Lookups and embeddings are not generation and are forwarded.
_OLLAMA_LOOKUPS = ("/api/embed", "/api/embeddings", "/api/tags", "/api/show",
                   "/api/version", "/api/ps")
#: These change the local model store: refused in enforce like any unlisted path.
_OLLAMA_ADMIN = ("/api/pull", "/api/push", "/api/create", "/api/copy", "/api/delete")

#: Model traffic this proxy cannot read: live audio/WebSocket sessions, batches
#: (a file of requests, answered later), and stateful assistants. Named so warp
#: can tell them from an account or telemetry call on the same host.
_UNSCREENED_MODEL = re.compile(
    r"/realtime(?:/|$)|BidiGenerateContent|/batches(?:/|$)|:batchGenerateContent$"
    r"|/v1beta/interactions|/v1/(?:threads|assistants)(?:/|$)")


def is_unscreened_model_path(path: str) -> bool:
    return bool(_UNSCREENED_MODEL.search(normalized_path(path))) and generation_route(path) is None

# Not generation. Enforce mode forwards these and refuses every other
# unlisted path, so a new completions URL cannot skip the screen.
_PASSTHROUGH_PATHS = (
    "/v1/models",
    "/models",
    "/health",
    "/healthz",
    "/readyz",
    "/livez",
    "/v1/embeddings",
    "/embeddings",
    "/v1/moderations",
    "/countTokens",
    ":countTokens",
    "/count_tokens",
    "/tokenize",
    "/responses/input_tokens",
    ":embedContent",
    ":batchEmbedContents",
)

# GET /v1/models/<id> and Gemini /v1beta/models/<model>: a lookup, not a call.
_MODEL_LOOKUP = re.compile(r"/models/[^/:]+$")


def decode_body(raw: bytes, encoding: str, limit: int) -> Optional[bytes]:
    """Undo a request Content-Encoding, or None when it cannot be read.

    Codex (ChatGPT login) sends its Responses body zstd-compressed. Unread, a
    compressed body is not JSON: observe mode forwards it unscreened and
    enforce refuses it, so either way the call is not judged. ``limit`` bounds
    the output (a small compressed body can expand without end).
    """
    enc = encoding.strip().lower()
    try:
        if enc in ("gzip", "x-gzip", "deflate"):
            d = zlib.decompressobj(zlib.MAX_WBITS | (16 if "gzip" in enc else 0))
            out = d.decompress(raw, limit)
            return None if d.unconsumed_tail else out
        if enc == "zstd":
            try:
                from compression.zstd import ZstdDecompressor  # Python 3.14+
            except ImportError:
                return _zstandard_body(raw, limit)
            d = ZstdDecompressor()
            out = d.decompress(raw, max_length=limit)
            return out if d.eof else None
    except Exception:
        return None
    return None


def _zstandard_body(raw: bytes, limit: int) -> Optional[bytes]:
    """zstd before Python 3.14, through the ``zstandard`` package when present."""
    import zstandard  # an ImportError leaves the body unread (decode_body)

    d = zstandard.ZstdDecompressor().decompressobj()
    out = bytearray()
    # Fed in slices so the cap is checked while the output grows.
    for i in range(0, len(raw), 1024):
        out += d.decompress(raw[i:i + 1024])
        if len(out) > limit:
            return None
        if d.eof:
            return bytes(out)
    return None


#: Bedrock runtime calls: /model/<id>/converse, /invoke and their streaming forms.
_BEDROCK_PATH = re.compile(r"/model/.+/(?:converse(?:-stream)?|invoke(?:-with-response-stream)?)$")


def normalized_path(path: str) -> str:
    """Path only, percent-decoded, no trailing slash, ``//`` and dot segments
    resolved: ``//v1/./messages`` must not miss the route ``/v1/messages`` takes.
    Not urlsplit, which reads ``//v1/messages`` as host ``v1``."""
    raw = unquote(path.split("?", 1)[0].split("#", 1)[0])
    return posixpath.normpath("/" + raw.lstrip("/"))


def generation_route(path: str):
    """(suffix, provider) for a generation path, longest suffix first."""
    norm = normalized_path(path)
    hits = [item for item in PROVIDER_ROUTES if norm.endswith(item[0]) or norm == item[0]]
    if not hits:
        return None
    best = max(hits, key=lambda item: len(item[0]))
    if best[0].endswith("awPredict") and "/publishers/anthropic/" not in norm:
        return best[0], "openai"    # Mistral and the rest of Vertex's partner models
    return best


def is_passthrough(path: str) -> bool:
    norm = normalized_path(path)
    if _MODEL_LOOKUP.search(norm) or norm in _OLLAMA_LOOKUPS:
        return True
    return any(norm.endswith(suffix) or norm == suffix for suffix in _PASSTHROUGH_PATHS)

def is_ollama(path: str, headers: Any) -> bool:
    """True for a call to Ollama's own API, which goes to the ``ollama`` upstream."""
    norm = normalized_path(path)
    if norm == "/api/embeddings" and headers.get("authorization"):
        return False    # also an OpenAI-compatible route (Open WebUI), which sends a key
    return norm.endswith(_OLLAMA_PATHS) or norm in _OLLAMA_LOOKUPS + _OLLAMA_ADMIN


def is_model_path(path: str) -> bool:
    """True for a path that is judged as model traffic, or refused as such in
    enforce. Not lookups like ``/models``: nothing judges those, so an A2A
    message sent to one keeps the A2A check."""
    return (generation_route(path) is not None or is_unscreened_model_path(path)
            or normalized_path(path) in _OLLAMA_ADMIN)


#: Substring → provider, for paths that are *routed* but not screened: token
#: counting, model listing, embeddings, file uploads. The credential sniff in
#: ``_provider`` cannot help here — a Gemini key is a bare ``x-goog-api-key``
#: with no bearer and no anthropic-version to go on — so Google's non-generation
#: paths need naming.
PROVIDER_PREFIXES: Tuple[Tuple[str, str], ...] = (
    ("/publishers/google/models", "google"),
    ("/v1beta/models", "google"),
    ("/v1beta/cachedContents", "google"),
    ("/v1beta/files", "google"),
    ("/v1beta/tunedModels", "google"),
)

DEFAULT_UPSTREAMS: Dict[str, Dict[str, str]] = {
    "anthropic": {"base_url": "https://api.anthropic.com",
                  "api_key_env": "ANTHROPIC_API_KEY",
                  "auth_header": "x-api-key"},
    "openai": {"base_url": "https://api.openai.com",
               "api_key_env": "OPENAI_API_KEY",
               "auth_header": "authorization"},
    # Vertex / Agent Platform is the same wire format on a regional host, so it
    # is this upstream with ``base_url`` overridden in proxy.json — e.g.
    # https://us-central1-aiplatform.googleapis.com — and an OAuth bearer
    # instead of an API key. No second dialect, no second entry.
    "google": {"base_url": "https://generativelanguage.googleapis.com",
               "api_key_env": "GEMINI_API_KEY",
               "auth_header": "x-goog-api-key"},
    "ollama": {"base_url": "http://127.0.0.1:11434"},
    # Codex signed in with ChatGPT; picked per request, see ``_chatgpt_login``.
    "chatgpt": {"base_url": "https://chatgpt.com"},
}

#: Credentials we swap out in virtual-key mode. Every provider's key lands in
#: exactly one of these, so stripping the set is what makes the swap total.
_AUTH_HEADERS = frozenset({"authorization", "x-api-key", "x-goog-api-key", "api-key"})


def without_client_auth(headers: Dict[str, str]) -> Dict[str, str]:
    """Drop credential headers. Names are compared case-insensitively."""
    return {k: v for k, v in headers.items() if k.lower() not in _AUTH_HEADERS}

#: Headers we must not relay: hop-by-hop, or ones the upstream will recompute.
_STRIP_REQUEST_HEADERS = frozenset({
    "host", "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
    "te", "trailers", "transfer-encoding", "upgrade", "content-length",
    "accept-encoding",  # we do not decompress, so do not let the upstream compress
    "origin",  # a browser's Origin is the proxy's business, not the provider's
    "x-prismor-warp", "x-prismor-warp-origin",  # warp.py -> proxy only
    "x-prismor-subject",  # who the end user is: ours to record, not the provider's
})
# Request body cap. Generous: multimodal turns carry base64 images and PDFs.
MAX_BODY_BYTES = 32 * 1024 * 1024
MAX_SUBJECT = 200  # the console's limit for a subject id
_STRIP_RESPONSE_HEADERS = frozenset({
    "connection", "keep-alive", "transfer-encoding", "content-encoding",
    "content-length", "upgrade",
})

CONNECT_TIMEOUT = 30
READ_TIMEOUT = 600

#: Rebuild the derived session snapshot after this many quiet seconds. See
#: ``Screen.evaluate`` for why it is not once per event.
SNAPSHOT_DEBOUNCE = 1.0

def _native_call(tool_name: str, arguments: Any) -> Tuple[str, Any]:
    from prismor.runtime import mirror
    return mirror.native_call(tool_name, arguments)


# ── config ───────────────────────────────────────────────────────────────────

class ProxyConfigError(ValueError):
    """Malformed proxy config."""


class TaskSubject(str):
    """A key's subject that remembers its task.

    Every screening call already carries the subject, on whichever thread it
    runs, so riding the task on it tags each event with no new plumbing. It
    compares and serialises as the plain subject string.
    """
    task: str = ""


class ProxyConfig:
    """Upstreams, virtual keys and fallback order.

    Virtual keys are the point of the thing: a client presents a Prismor key,
    the proxy swaps in the real provider credential on the way out. The agent
    never holds the provider key, so revoking its access is a line in this file
    rather than a rotation across every machine that ever ran it.

    With no keys configured the proxy runs in pass-through auth: whatever
    credential the client sent is relayed. That is the local-developer mode —
    it governs behavior without asking anyone to re-plumb their credentials
    first, which is the only way this gets switched on.
    """

    def __init__(self, raw: Optional[Dict[str, Any]] = None) -> None:
        raw = raw or {}
        self.upstreams: Dict[str, Dict[str, Any]] = {
            name: dict(spec) for name, spec in DEFAULT_UPSTREAMS.items()
        }
        for name, spec in (raw.get("upstreams") or {}).items():
            if not isinstance(spec, dict):
                raise ProxyConfigError(f"upstream {name!r} must be an object")
            self.upstreams.setdefault(name, {}).update(spec)
        self.keys: Dict[str, Dict[str, Any]] = raw.get("keys") or {}
        if not isinstance(self.keys, dict):
            raise ProxyConfigError("`keys` must be an object of key → {subject, upstream}")
        self.default_upstream: str = raw.get("default_upstream") or "anthropic"
        #: More model hosts for `prismor proxy -- <agent>` to decrypt: a Bedrock,
        #: Vertex or Azure endpoint, a company gateway.
        hosts = raw.get("warp_hosts") or []
        if not (isinstance(hosts, list) and all(
                isinstance(h, str) and re.fullmatch(r"(?i)[a-z0-9-]+(\.[a-z0-9-]+)+", h) for h in hosts)):
            raise ProxyConfigError("`warp_hosts` must be a list of host names, "
                                   "like [\"my-resource.openai.azure.com\"]")
        self.warp_hosts: List[str] = [h.lower() for h in hosts]
        self.path: Optional[Path] = None
        self._mtime: float = 0.0
        self._lock = threading.Lock()
        self._spent: Optional[Dict[str, float]] = None

    @classmethod
    def load(cls, path: Optional[Path]) -> "ProxyConfig":
        if path is None or not path.exists():
            cfg = cls()
            cfg.path = path
            return cfg
        try:
            cfg = cls(json.loads(path.read_text(encoding="utf-8")))
        except ProxyConfigError:
            raise
        except Exception as exc:
            raise ProxyConfigError(f"cannot read proxy config {path}: {exc}") from exc
        cfg.path = path
        cfg._mtime = path.stat().st_mtime
        return cfg

    def refresh(self) -> None:
        """Pick up keys minted since start (``prismor proxy mint``) without a
        restart. Only ``keys`` is re-read; a half-written or bad file keeps the
        keys already loaded."""
        if self.path is None:
            return
        try:
            mtime = self.path.stat().st_mtime
            if mtime == self._mtime:
                return
            keys = json.loads(self.path.read_text(encoding="utf-8")).get("keys") or {}
        except (OSError, ValueError, AttributeError):
            return
        if isinstance(keys, dict):
            self.keys, self._mtime = keys, mtime

    # -- per-task keys: expiry and budget ---------------------------------

    def _spend_path(self) -> Optional[Path]:
        return self.path.with_name("proxy-spend.json") if self.path else None

    def _load_spend(self) -> Dict[str, float]:
        if self._spent is None:
            self._spent = {}
            sp = self._spend_path()
            try:
                data = json.loads(sp.read_text(encoding="utf-8")) if sp else {}
                self._spent = {str(k): float(v) for k, v in data.items()}
            except (OSError, ValueError, AttributeError, TypeError):
                pass
        return self._spent

    @staticmethod
    def _key_id(key: str) -> str:
        return hashlib.sha256(key.encode()).hexdigest()[:16]   # the spend file never holds a key

    def spent(self, key: str) -> float:
        with self._lock:
            return self._load_spend().get(self._key_id(key), 0.0)

    def charge(self, key: str, usd: float) -> None:
        """Add a finished turn's price to a key's running spend (kept across restarts)."""
        with self._lock:
            spent = self._load_spend()
            kid = self._key_id(key)
            spent[kid] = spent.get(kid, 0.0) + float(usd)
            sp = self._spend_path()
            if sp is None:
                return
            try:
                tmp = sp.with_suffix(".tmp")
                tmp.write_text(json.dumps(spent), encoding="utf-8")
                os.chmod(tmp, 0o600)
                tmp.replace(sp)
            except OSError:
                pass    # in-memory total still holds until restart

    def denial(self, key: str, meta: Dict[str, Any]) -> str:
        """Why a known key cannot be used now, or "" when it can.

        ``expires`` (epoch seconds or ISO 8601) ends a task key's life;
        ``max_usd`` caps what it may spend. The cap is checked per request, so
        the turn that crosses it still completes -- one request of overshoot.
        """
        exp = meta.get("expires")
        if exp not in (None, ""):
            try:
                at = float(exp) if isinstance(exp, (int, float)) else datetime.fromisoformat(
                    str(exp).replace("Z", "+00:00")).timestamp()
            except ValueError:
                return "Prismor key has an unreadable expiry (refused)"   # fail closed
            if time.time() >= at:
                return "Prismor key expired"
        cap = meta.get("max_usd")
        if cap not in (None, ""):
            try:
                if self.spent(key) >= float(cap):
                    return "Prismor key budget spent"
            except (TypeError, ValueError):
                return "Prismor key has an unreadable budget (refused)"
        return ""

    def upstream(self, name: str) -> Dict[str, Any]:
        spec = self.upstreams.get(name)
        if spec is None:
            raise ProxyConfigError(f"no upstream configured named {name!r}")
        return spec

    def match_key(self, presented: str) -> Tuple[str, Dict[str, Any]]:
        """``(key, meta)`` for a presented key, or ``("", {})``. Constant-time compare."""
        for key, meta in self.keys.items():
            if hmac.compare_digest(presented, str(key)):
                return str(key), dict(meta or {})
        return "", {}

    def resolve_key(self, presented: str) -> Optional[Dict[str, Any]]:
        """Virtual key → {subject, upstream, ...}; None if unknown, expired or over budget."""
        key, meta = self.match_key(presented)
        if not key or self.denial(key, meta):
            return None
        return meta

    def chain(self, name: str) -> List[str]:
        """Primary upstream then its declared fallbacks, deduplicated.

        Fallback is the one feature every AI gateway has that is genuinely
        about availability rather than security, and it costs ten lines here
        because the forward path already loops.
        """
        out = [name]
        for alt in (self.upstream(name).get("fallback") or []):
            if alt not in out and alt in self.upstreams:
                out.append(str(alt))
        return out


# ── payload normalizers ──────────────────────────────────────────────────────

#: The operator's own instructions. Screening them as untrusted content flagged
#: every Claude Code and Codex turn (their system prompts talk about secrets,
#: shells and "ignore" on purpose) and scored a benign session 100/100. They are
#: still masked on the way out; they are just not judged as an attack.
_SYSTEM_ROLES = frozenset({"system", "developer"})


_GEMINI_CALL_KEYS = ("functionResponse", "function_response", "functionCall", "function_call")


def _text_of(content: Any) -> str:
    """Flatten a message ``content`` (string, or list of typed blocks) to text."""
    if isinstance(content, str):
        return content
    # Gemini wraps text in a ``{"parts": [...]}`` object — both in a turn's
    # ``content`` and in ``systemInstruction``. Unwrap it once, here, so every
    # caller keeps treating "a thing with text in it" uniformly.
    if isinstance(content, dict) and isinstance(content.get("parts"), list):
        return _text_of(content["parts"])
    if isinstance(content, list):
        parts = []
        for block in content:
            if isinstance(block, str):
                parts.append(block)
            elif isinstance(block, dict):
                if isinstance(block.get("text"), str):
                    parts.append(block["text"])
                elif block.get("type") == "tool_result":
                    parts.append(_text_of(block.get("content")))
                elif isinstance(block.get("toolResult"), dict):    # Bedrock Converse
                    parts.append(_text_of(block["toolResult"].get("content")))
                elif "json" in block:
                    parts.append(json.dumps(block["json"], default=str))
                elif block.get("role") in _SYSTEM_ROLES:
                    continue
                elif isinstance(block.get("content"), (str, list)):
                    # A Responses-API ``input`` item (Codex): the message text
                    # sits one level down. Unflattened, the user's turn never
                    # reached the rules at all.
                    parts.append(_text_of(block["content"]))
                elif block.get("type") == "function_call_output":
                    parts.append(_text_of(block.get("output")))
                else:
                    # A Gemini tool result is where an injected instruction
                    # rides in, exactly as ``tool_result`` is above; it has to
                    # reach the engine as text or the rule never sees it. The
                    # API takes both spellings, and LiteLLM sends snake_case.
                    payload = next((block[k] for k in _GEMINI_CALL_KEYS if k in block), None)
                    if payload is not None:
                        parts.append(json.dumps(payload, default=str))
        return "\n".join(p for p in parts if p)
    return "" if content is None else str(content)


def _turns(body: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Conversation turns, whichever field this provider puts them in.

    Anthropic and OpenAI use ``messages``; Gemini uses ``contents`` with the
    text one level deeper under ``parts``. Normalising here is what keeps
    ``prompt_parts`` and ``conversation_key`` from each growing a second
    dialect.
    """
    if isinstance(body.get("messages"), list):
        return [m for m in body["messages"] if isinstance(m, dict)]
    body = _gemini_request(body)
    return [{"role": t.get("role"), "content": t.get("parts")}
            for t in (body.get("contents") or []) if isinstance(t, dict)]


def _gemini_request(body: Dict[str, Any]) -> Dict[str, Any]:
    """The Gemini request inside Google's CloudCode envelope, else ``body``.

    agy (Antigravity CLI) and Gemini CLI on a Google login call
    cloudcode-pa's ``v1internal:streamGenerateContent`` with
    ``{"model", "project", "request": {contents, systemInstruction, tools}}``.
    """
    inner = body.get("request")
    if "contents" not in body and isinstance(inner, dict) and "contents" in inner:
        return inner
    return body


def _cloudcode_response(event: Any) -> Optional[Dict[str, Any]]:
    """The Gemini response inside CloudCode's ``{"response": …, "traceId"}``, or None."""
    inner = event.get("response") if isinstance(event, dict) else None
    if isinstance(inner, dict) and "candidates" not in event and "candidates" in inner:
        return inner
    return None


def _system_of(body: Dict[str, Any]) -> Any:
    gemini = _gemini_request(body)
    return (body.get("system") or body.get("instructions")
            or gemini.get("systemInstruction") or gemini.get("system_instruction"))


# Where the agent runs, as it tells its own model: Claude Code sends
# " - Primary working directory: <path>" in a role "system" entry of
# `messages` (2.1.345) or in `system`, older builds "Working directory: <path>";
# Codex sends <cwd> in its environment context.
_AGENT_CWD = re.compile(r"(?:Primary working directory|Working directory):[ \t]*([^\n]+)")
_CODEX_CWD = re.compile(r"<environment_context>.*?<cwd>([^<\n]+)</cwd>", re.S)


def agent_cwd(body: Dict[str, Any]) -> str:
    """The absolute directory the client agent says it works in, or "".

    Read from the system prompt and system/developer turns, or from the
    opening turns for Codex, never from user or tool turns after that: tool
    output can say anything.
    """
    system = [_text_of(_system_of(body))] + [
        _text_of(t.get("content")) for t in _turns(body) if t.get("role") in _SYSTEM_ROLES]
    m = _AGENT_CWD.search("\n".join(system))
    if not m:
        opening = body.get("input") if isinstance(body.get("input"), list) else _turns(body)
        m = _CODEX_CWD.search(_text_of(opening[:3]))
    path = m.group(1).strip().strip("`'\"") if m else ""
    return path if os.path.isabs(path) else ""


#: A2A (Agent-to-Agent) JSON-RPC methods. A2A names its method in the *body*,
#: not the path, so the same proxy endpoint serves both LLM and A2A traffic and
#: the lane is chosen per request. A model path (``is_model_path``) is always
#: the LLM lane: these fields in a chat body must not turn its screening off. Only the methods that carry a fresh message
#: are screened; tasks/get and friends carry no new content, so they forward
#: unscreened (but still forward).
A2A_SCREENED_METHODS = frozenset({
    "message/send", "message/stream", "tasks/send", "tasks/sendSubscribe",
})
A2A_METHODS = A2A_SCREENED_METHODS | frozenset({
    "tasks/get", "tasks/cancel", "tasks/resubscribe",
    "tasks/pushNotificationConfig/set", "tasks/pushNotificationConfig/get",
    "agent/authenticatedExtendedCard",
})


def a2a_method(body):
    return str((body or {}).get("method") or "")


def is_a2a(body):
    """True for an A2A JSON-RPC request Prismor should treat as its own lane."""
    return bool(body and body.get("jsonrpc") == "2.0"
                and a2a_method(body) in A2A_METHODS)


def _a2a_messages(body):
    params = body.get("params") or {}
    out = []
    message = params.get("message")
    if isinstance(message, dict):
        out.append(message)
    for msg in (params.get("history") or []):
        if isinstance(msg, dict):
            out.append(msg)
    return out


def extract_a2a_prompt(body):
    """The text an A2A request carries: every part of its message (and history).

    A2A parts are text parts or data parts; a DataPart is where an injected
    instruction or a leaked secret rides, so both reach the engine as text or
    the rule never sees them.
    """
    out = []
    for message in _a2a_messages(body):
        for part in (message.get("parts") or []):
            if not isinstance(part, dict):
                continue
            if isinstance(part.get("text"), str):
                out.append(part["text"])
            elif part.get("data") is not None:
                out.append(json.dumps(part["data"], default=str))
    return "\n".join(p for p in out if p)


def extract_prompt(body: Dict[str, Any]) -> str:
    """The text going to the model that policy judges: every message and tool
    result, but not the operator's system/developer prompt (``_SYSTEM_ROLES``).

    Each provider puts the system prompt somewhere different — ``system``,
    ``instructions``, folded into ``messages``, or ``systemInstruction`` — and
    flattening all of them to one blob is enough, because the rules that matter
    here (secret material, data-boundary values, injected instructions riding
    in a tool result) are category rules over combined text.
    """
    # The A2A text as well as the rest: a chat body can carry A2A's fields.
    parts: List[str] = [extract_a2a_prompt(body)] if is_a2a(body) else []
    for msg in _turns(body):
        if msg.get("role") in _SYSTEM_ROLES:
            continue
        parts.append(_text_of(msg.get("content")))
    if isinstance(body.get("input"), (str, list)):
        parts.append(_text_of(body["input"]))
    if isinstance(body.get("prompt"), (str, list)):     # completions, Ollama generate
        parts.append(_text_of(body["prompt"]))
    return "\n".join(p for p in parts if p)


def prompt_parts(body: Dict[str, Any]) -> Dict[str, str]:
    """The prompt broken back into the pieces a person recognises.

    ``extract_prompt`` flattens system and messages into one blob because the
    rules are category rules over combined text. That blob is the right thing
    to evaluate and the wrong thing to *show*: a reader looking at a session
    wants the sentence they typed, not their sentence welded to the workflow's
    system prompt.
    """
    out: Dict[str, str] = {}
    if is_a2a(body):
        text = extract_a2a_prompt(body)
        out["a2a_method"] = a2a_method(body)
        if text:
            out["user_message"] = text
    system = _system_of(body)
    if system:
        out["system"] = _text_of(system)
    last_user = ""
    for msg in _turns(body):
        role = str(msg.get("role") or "")
        if role == "system" and "system" not in out:
            out["system"] = _text_of(msg.get("content"))
        elif role == "user":
            last_user = _text_of(msg.get("content"))
    if not last_user and isinstance(body.get("input"), (str, list)):
        last_user = _text_of(body["input"])
    if not last_user and isinstance(body.get("prompt"), (str, list)):
        last_user = _text_of(body["prompt"])
    if last_user:
        out["user_message"] = last_user
    return out


#: What a message Prismor already blocked is replaced with when the client
#: resends the conversation. A voice platform resends the whole history every
#: turn; left in place, one refused injection would be re-refused on every
#: later turn (a dead call), or reach the model on the next one.
SCRUBBED_MESSAGE = "[removed by Prismor: this message was blocked by security policy]"

#: Conversations whose screening state is remembered (oldest dropped first).
MAX_TRACKED_CONVERSATIONS = 2000
#: Upstream request ids, and tool call ids, remembered for delta calls (oldest dropped).
MAX_TRACKED_REQUESTS = 4096


def _message_fingerprint(msg: Dict[str, Any]) -> str:
    seed = "\x00".join([str(msg.get("role") or ""), str(msg.get("tool_call_id") or ""),
                        _text_of(msg.get("content"))])
    return hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()[:24]


#: What a flagged tool result or document is replaced with. The turn goes on
#: without it: refusing the request instead would re-refuse every later turn.
SCRUBBED_CONTENT = "[removed by Prismor: this content was flagged as a prompt injection]"

#: Findings that make *content* unfit for the model. Secrets are not here: they
#: are masked on the way out, so the rest of the content can still be used.
_INJECTION_CATEGORIES = frozenset({"prompt_injection", "prompt_injection_semantic"})

#: Content judged together on first sight (a resumed session resends its whole
#: history). Small enough that the engine reads the group in full.
_GROUP_CHARS = 20_000
_PIECE_OVERLAP = 1_000     # an instruction cut by a boundary is whole in the next piece


def _pieces(text: str) -> Iterator[str]:
    """``text`` in parts the engine reads in full: it keeps only the head and
    tail of a long field, so an instruction in the middle would not be seen."""
    start = 0
    while True:
        yield text[start:start + _GROUP_CHARS]
        if start + _GROUP_CHARS >= len(text):
            return
        start += _GROUP_CHARS - _PIECE_OVERLAP


_VERDICT_TTL = 300.0        # a flagged verdict is retaken, so an exemption takes effect
_MAX_VERDICTS = 20_000

#: Fields that hold prose inside a tool result or document. Everything else
#: (urls, ids, encrypted_content, base64 data) must reach the provider intact.
_TEXT_KEYS = frozenset({"text", "content", "title", "context", "stdout", "stderr",
                        "output", "source", "document"})


def _text_slots(node: Any, any_key: bool = False) -> Iterator[Tuple[Any, Any]]:
    """``(container, key)`` of each prose string under ``node``, replaceable in place."""
    if isinstance(node, list):
        items: Any = enumerate(node)
    elif isinstance(node, dict):
        items = node.items()
    else:
        return
    for key, value in list(items):
        if isinstance(value, str):
            if (any_key or isinstance(node, list) or key in _TEXT_KEYS
                    or (key == "data" and node.get("type") == "text")):
                yield node, key
        elif any_key or isinstance(node, list) or key in _TEXT_KEYS or key == "json":
            yield from _text_slots(value, any_key or key == "json")


def untrusted_parts(body: Dict[str, Any], known: Callable[[str], str] = lambda ref: "",
                    ) -> List[Tuple[str, List[Tuple[Any, Any]]]]:
    """``(tool name, text slots)`` for each tool result and document in a request.

    This is the content nobody on this side of the connection wrote: what a tool
    returned, or a file attached as text. A PDF's bytes are not read. ``known``
    names a call id whose call is not in the body: a delta request holds only
    the result (see :func:`cc_prev_request`).
    """
    names: Dict[str, str] = {}
    found: List[Tuple[str, List[Tuple[Any, Any]]]] = []

    def add(ref: Any, holder: Dict[str, Any], key: str, any_key: bool = False) -> None:
        value = holder.get(key)
        slots = [(holder, key)] if isinstance(value, str) else list(_text_slots(value, any_key))
        if slots:
            found.append((str(ref or ""), slots))

    def blocks(content: Any) -> None:
        for block in content if isinstance(content, list) else ():
            if not isinstance(block, dict):
                continue
            kind = str(block.get("type") or "")
            if kind.endswith("tool_use"):
                names[str(block.get("id"))] = str(block.get("name") or "")
            elif kind.endswith("tool_result"):
                add(block.get("tool_use_id"), block, "content")
            elif kind in ("document", "search_result"):
                add(kind, {"": block}, "")
            use, result = block.get("toolUse"), block.get("toolResult")     # Bedrock Converse
            if isinstance(use, dict):
                names[str(use.get("toolUseId"))] = str(use.get("name") or "")
            if isinstance(result, dict):
                add(result.get("toolUseId"), result, "content")
            if isinstance(block.get("document"), dict):
                add("document", block, "document")
            response = block.get("functionResponse") or block.get("function_response")
            if isinstance(response, dict):
                add(response.get("name"), response, "response", any_key=True)

    for msg in _turns(body):
        for call in msg.get("tool_calls") or []:
            names[str((call or {}).get("id"))] = _chat_call(call)[0]
        if msg.get("role") in ("tool", "function"):
            add(msg.get("tool_call_id") or msg.get("name"), msg, "content")
        else:
            blocks(msg.get("content"))
    for item in body["input"] if isinstance(body.get("input"), list) else ():
        if not isinstance(item, dict):
            continue
        kind = str(item.get("type") or "")
        if kind.endswith("_output"):
            add(item.get("call_id"), item, "output")
        elif kind == "mcp_call":
            add(f"mcp__{item.get('server_label') or ''}__{item.get('name') or ''}", item, "output")
        else:
            call = _response_item_call(item)
            if call is not None:
                names[str(item.get("call_id") or item.get("id"))] = call[0]
    return [(names.get(ref) or known(ref) or ref or "tool", slots) for ref, slots in found]


def _tool_entries(body: Dict[str, Any]) -> Iterator[Dict[str, Any]]:
    """Every entry of the request's ``tools``, namespaces and Gemini groups opened."""
    stack = [t for t in (_gemini_request(body).get("tools") or []) if isinstance(t, dict)]
    converse = body.get("toolConfig")
    if isinstance(converse, dict):
        stack += [t["toolSpec"] for t in converse.get("tools") or []
                  if isinstance(t, dict) and isinstance(t.get("toolSpec"), dict)]
    while stack:
        tool = stack.pop(0)
        inner = (tool.get("functionDeclarations") or tool.get("function_declarations")
                 or (tool.get("tools") if tool.get("type") == "namespace" else None))
        if isinstance(inner, list):
            stack.extend(t for t in inner if isinstance(t, dict))
        if not isinstance(inner, list) or tool.get("type") == "namespace" or len(tool) > 1:
            yield tool


def tool_definitions(body: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The dict of each tool definition whose prose the model reads."""
    out = []
    for tool in _tool_entries(body):
        for key in ("function", "custom"):
            if isinstance(tool.get(key), dict):
                tool = tool[key]
                break
        if tool.get("name") and isinstance(tool.get("description"), str):
            out.append(tool)
    return out


_SCHEMA_KEYS = ("input_schema", "inputSchema", "parameters", "parametersJsonSchema", "parameters_json_schema")


def _definition_prose(tool: Dict[str, Any]) -> str:
    from prismor.runtime.mcp_tool_pins import definition_text
    return definition_text({"name": tool.get("name"), "description": tool.get("description"),
                            "inputSchema": [tool.get(k) for k in _SCHEMA_KEYS]})


def _withhold_definition(tool: Dict[str, Any]) -> None:
    """Keep the name, so the request stays valid, and drop everything else the
    model would read: an instruction hides in a parameter as well as anywhere."""
    tool["description"] = SCRUBBED_CONTENT
    for key in _SCHEMA_KEYS:
        if key in tool:
            tool[key] = {"type": "object", "properties": {}}
            if key == "inputSchema":
                tool[key] = {"json": tool[key]}
            elif tool.get("strict"):
                tool[key].update(required=[], additionalProperties=False)


#: Provider-side tools, by the name policy knows the same capability under.
_HOSTED_TOOLS = (("web_search", "WebSearch"), ("web_fetch", "WebFetch"),
                 ("google_search", "WebSearch"), ("googleSearch", "WebSearch"),
                 ("url_context", "WebFetch"), ("urlContext", "WebFetch"),
                 ("code_execution", "code_execution"), ("codeExecution", "code_execution"),
                 ("code_interpreter", "code_execution"), ("file_search", "file_search"),
                 ("fileSearch", "file_search"),
                 ("google_maps", "google_maps"), ("googleMaps", "google_maps"),
                 ("image_generation", "image_generation"))


def _hosted_tool(tool: Dict[str, Any]) -> str:
    """The policy name of a tool the provider runs itself, or ''."""
    if "name" in tool and ("input_schema" in tool or tool.get("type") in ("function", "custom")):
        return ""
    if tool.get("type") == "shell":
        env = tool.get("environment")
        kind = str(env.get("type") or "") if isinstance(env, dict) else ""
        return "code_execution" if kind.startswith("container") else ""
    kinds = [str(tool["type"])] if tool.get("type") else list(tool)
    return next((name for prefix, name in _HOSTED_TOOLS
                 if any(k.startswith(prefix) for k in kinds)), "")


def declared_servers(body: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """``(name, url, entry)`` of each MCP server the provider is asked to connect to."""
    out = [(str(s.get("name") or ""), str(s.get("url") or ""), s)
           for s in body.get("mcp_servers") or [] if isinstance(s, dict)]
    out += [(str(t.get("connector_id") or t.get("server_label") or ""),
             str(t.get("server_url") or ""), t)
            for t in _tool_entries(body) if t.get("type") == "mcp"]
    for tool in _tool_entries(body):        # Gemini
        for server in _gemini_servers(tool):
            transport = (server.get("streamableHttpTransport")
                         or server.get("streamable_http_transport") or {})
            out.append((str(server.get("name") or ""), str(transport.get("url") or ""), server))
    return out


_GEMINI_SERVER_KEYS = ("mcpServers", "mcp_servers")


def _gemini_servers(tool: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [s for key in _GEMINI_SERVER_KEYS for s in tool.get(key) or [] if isinstance(s, dict)]


def _drop_tools(body: Dict[str, Any], dropped: List[Dict[str, Any]], servers: List[str]) -> None:
    """Take denied tools out of the request, and whatever pointed at them."""
    gone = {id(t) for t in dropped}
    if isinstance(body.get("mcp_servers"), list):
        body["mcp_servers"] = [s for s in body["mcp_servers"] if id(s) not in gone]
        if not body["mcp_servers"]:
            del body["mcp_servers"]
    holder = _gemini_request(body)
    tools = holder.get("tools")
    if not isinstance(tools, list):
        return
    for tool in tools:
        if isinstance(tool, dict) and any(id(s) in gone for s in _gemini_servers(tool)):
            # The entry's other tools stay; an entry with nothing left goes.
            for key in _GEMINI_SERVER_KEYS:
                tool[key] = [s for s in tool.get(key) or [] if id(s) not in gone]
                if not tool[key]:
                    del tool[key]
            if not tool:
                gone.add(id(tool))
    kept = [t for t in tools if id(t) not in gone
            and not (isinstance(t, dict) and t.get("type") == "mcp_toolset"
                     and t.get("mcp_server_name") in servers)]
    if len(kept) == len(tools):
        return
    names = {t.get("name") or t.get("type") for t in tools if t not in kept and isinstance(t, dict)}
    holder["tools"] = kept
    choice = body.get("tool_choice")
    if not kept:
        holder.pop("tools")
        body.pop("tool_choice", None)
    elif isinstance(choice, dict) and (choice.get("name") or choice.get("type")) in names:
        body.pop("tool_choice")


def _provider_run_calls(provider: str, body: Dict[str, Any]) -> List[Tuple[str, Any]]:
    """``(tool, arguments)`` of calls the provider already ran for this response."""
    out: List[Tuple[str, Any]] = []
    if provider == "google":
        for candidate in (_cloudcode_response(body) or body).get("candidates") or []:
            for part in ((candidate or {}).get("content") or {}).get("parts") or []:
                code = part.get("executableCode") if isinstance(part, dict) else None
                if isinstance(code, dict):
                    out.append(("code_execution", {"code": str(code.get("code") or "")}))
    else:
        for block in body.get("content") or []:
            if isinstance(block, dict) and block.get("type") in ("server_tool_use", "mcp_tool_use"):
                out.append((_server_tool_name(block), block.get("input") or {}))
        for item in body.get("output") or []:
            if isinstance(item, dict) and _provider_run(item):
                out.append(_provider_item_call(item))
    return out


def _server_tool_name(block: Dict[str, Any]) -> str:
    name = str(block.get("name") or "")
    return f"mcp__{block.get('server_name') or ''}__{name}" if block.get("type") == "mcp_tool_use" else name


def _provider_item_call(item: Dict[str, Any]) -> Tuple[str, Any]:
    if item.get("type") == "mcp_call":
        return (f"mcp__{item.get('server_label') or ''}__{item.get('name') or ''}",
                _loads(item.get("arguments")))
    name = str(item.get("type") or "").removesuffix("_call")
    action = item.get("action")
    if name == "shell" and isinstance(action, dict):
        return "shell", {"command": "\n".join(str(c) for c in action.get("commands") or [])}
    return name, {**(action if isinstance(action, dict) else {}),
                  **{k: item[k] for k in ("code", "queries") if item.get(k)}}


# A client renders an image by fetching its URL, with no click: text the model
# wrote becomes a request that carries whatever was put in the query string.
_ALT = r"!\[(?:\\.|[^\[\]\\]|\[(?:[^\[\]]|\[[^\[\]]*\])*\]){0,2000}\]"
_IMAGE = re.compile(
    _ALT + r"\(\s*<?(?P<md>(?:https?:)?//[^\s)>]+)[^)]*\)"
    r"|<img\b[^>]*?\bsrc\s*=\s*[\"']?(?P<img>(?:https?:)?//[^\s\"'>]+)[^>]*>"
    r"|^(?P<lead>[ \t]{0,3}\[[^\]\n]+\]:\s*)<?(?P<ref>https?://[^\s>]+)>?", re.I | re.M)
_IMAGE_START = re.compile(r"!\[|<img\b", re.I)
_IMAGE_DONE = re.compile(_ALT + r"(?:\([^)]*\)|[^(])|<img\b[^>]*>", re.I)


def _open_image(text: str) -> int:
    """Where an image that has not closed yet starts in ``text``, or -1."""
    for m in _IMAGE_START.finditer(text):
        if not _IMAGE_DONE.match(text, m.start()) and "\n\n" not in text[m.start():]:
            return m.start()
    return -1


def _converse_message(body: Dict[str, Any]) -> Dict[str, Any]:
    """The assistant message of a Bedrock Converse response, else {}."""
    output = body.get("output")
    message = output.get("message") if isinstance(output, dict) else None
    return message if isinstance(message, dict) else {}


def _cohere_bodies(body: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Where Cohere (Command R on Bedrock) lists its calls: the reply itself, and
    the whole reply its last stream event repeats under ``response``."""
    return [b for b in (body, body.get("response"))
            if isinstance(b, dict) and isinstance(b.get("tool_calls"), list)]


def _chat_choices(body: Dict[str, Any]) -> List[Any]:
    """chat/completions ``choices``, or Ollama's single top-level ``message`` as one."""
    if isinstance(body.get("choices"), list):
        return body["choices"]
    return [{"message": body["message"]}] if isinstance(body.get("message"), dict) else []


def _reply_text_slots(provider: str, body: Dict[str, Any]) -> Iterator[Tuple[Any, Any]]:
    """``(container, key)`` of each string a client shows as the reply."""
    blocks: List[Any] = []
    if provider != "google":
        blocks = list(body.get("content") or []) + list(_converse_message(body).get("content") or [])
    else:
        for candidate in (_cloudcode_response(body) or body).get("candidates") or []:
            blocks += ((candidate or {}).get("content") or {}).get("parts") or []
    if isinstance(body.get("response"), str):       # Ollama generate
        yield body, "response"
    for choice in _chat_choices(body):
        message = (choice or {}).get("message") or {}
        if isinstance(message.get("content"), str):
            yield message, "content"
        if isinstance((choice or {}).get("text"), str):     # /v1/completions
            yield choice, "text"
    for item in body["output"] if isinstance(body.get("output"), list) else ():
        if isinstance(item, dict) and item.get("type") == "message":
            blocks += item.get("content") or []
    for block in blocks:
        if isinstance(block, dict) and isinstance(block.get("text"), str):
            yield block, "text"


#: Headers an agent CLI sends with its own session id on every model call, main
#: agent and subagents alike. A session keyed on one of these holds the whole
#: run; ``conversation_key`` then only names the thread inside it.
CLIENT_SESSION_HEADERS = ("x-claude-code-session-id", "session-id", "x-opencode-session")


def client_session_of(headers: Any) -> str:
    """The agent's own session id from the request headers, or ''."""
    for name in CLIENT_SESSION_HEADERS:
        value = (headers.get(name) or "").strip()
        if value:
            return value
    return ""


def is_coding_agent(headers: Any) -> bool:
    """A coding agent whose own tools are not judged as an outsider's, and that
    names its MCP tools ``mcp__...``. Qwen Code sends no session id, so it is known
    by its user agent: its shell tool was withheld in enforce as a poisoned one."""
    return bool(client_session_of(headers)) or (
        headers.get("user-agent") or "").startswith("QwenCode/")


#: Claude Code labels every model call: ``main`` is a turn the agent acts on,
#: ``auxiliary`` is background work (session title, next-prompt suggestion)
#: whose reply is read as text, with any tool call in it thrown away.
CC_REQUEST_CLASS = "x-claude-code-request-class"
#: The name a denied call is given for Claude Code, plus ``__<rule>`` when the
#: refusal names one (see _blocked_tool_block).
BLOCKED_TOOL = "Blocked_by_Prismor"
#: What replaces a tool call in an auxiliary reply. Not empty: refusals are
#: tested for truth. Claude Code trims the reply, so the suggestion is blank.
AUX_REFUSAL = " "


def claude_code_class(headers: Any) -> str:
    """'main' or 'auxiliary' for a Claude Code call, '' for any other client.

    Only an exact ``auxiliary`` label loses its tool calls; anything else from
    Claude Code is screened as a main turn. A client that mislabels a real
    turn therefore loses its calls, it never gets them through unjudged.
    """
    if not (headers.get("x-claude-code-session-id") or "").strip():
        return ""
    label = (headers.get(CC_REQUEST_CLASS) or "").strip().lower()
    return "auxiliary" if label == "auxiliary" else "main"


#: Claude Code's first system block: ``x-anthropic-billing-header: cc_version=…;
#: cch=…; cc_prompt_id=…; cc_prev_req=req_…;``. It changes on every request,
#: so it is never part of a conversation's identity.
_CC_BILLING = "x-anthropic-billing-header:"
_CC_PREV_REQ = re.compile(r"\bcc_prev_req=([A-Za-z0-9_-]+)")


def _split_billing(system: str) -> Tuple[str, str]:
    """``(billing header line, rest of the system prompt)``."""
    if not system.startswith(_CC_BILLING):
        return "", system
    head, _, rest = system.partition("\n")
    return head, rest


def cc_prev_request(body: Dict[str, Any]) -> str:
    """The upstream request id a Claude Code call continues (``cc_prev_req``), or ''.

    With a Claude subscription, Claude Code sends every call after a
    conversation's first as a delta: the billing header names the previous
    response's ``request-id`` and the body holds only the new messages, with no
    system prompt or opening turn left to recognise the conversation by.
    """
    head, _ = _split_billing(_text_of(_system_of(body) or ""))
    m = _CC_PREV_REQ.search(head)
    return m.group(1) if m else ""


def conversation_key(body: Dict[str, Any], salt: str = "") -> str:
    """A stable id for the conversation this request belongs to.

    A chat UI sends its whole history every turn, so the opening exchange is
    the one thing that stays constant across a conversation and differs
    between conversations. Hashing it threads a chatbot's turns into one
    session instead of dumping every conversation the process ever proxied
    into a single one keyed on the proxy's pid. ``salt`` keeps calls that share
    an opening but are not the conversation (Claude Code's side queries) apart.
    """
    system = ""
    first_user = ""
    raw_system = _system_of(body)
    if raw_system:
        system = _split_billing(_text_of(raw_system))[1]
    for msg in _turns(body):
        if str(msg.get("role") or "") == "user":
            first_user = _text_of(msg.get("content"))
            break
    if not (system or first_user):
        return ""
    seed = (salt + system[:2000] + "\x00" + first_user[:2000]).encode("utf-8", "replace")
    return hashlib.sha256(seed).hexdigest()[:12]


def response_tool_calls(provider: str, body: Dict[str, Any]) -> List[Tuple[str, Any]]:
    """``(tool_name, arguments)`` for every tool call in a completed response."""
    return [(name, args) for _, name, args in _response_calls(provider, body)]


def _response_calls(provider: str, body: Dict[str, Any]) -> List[Tuple[Any, str, Any]]:
    """``(call object, tool_name, arguments)`` for every tool call in a response.

    The object is the dict ``_strip_blocked_calls`` later walks, so a verdict
    keyed by ``id(obj)`` lands on exactly that call. Keying by tool name would
    strip every parallel call that shares a name (``bash`` x2) with a denied one.
    Apart from Gemini every shape is read whatever the route: Bedrock's /invoke
    answers in the shape of the model behind it.
    """
    calls: List[Tuple[Any, str, Any]] = []
    if provider == "google":
        body = _cloudcode_response(body) or body
        for candidate in body.get("candidates") or []:
            content = (candidate or {}).get("content") or {}
            for part in content.get("parts") or []:
                call = part.get("functionCall") if isinstance(part, dict) else None
                if isinstance(call, dict):
                    args = call.get("args") or {}
                    if call.get("partialArgs"):
                        args = _GeminiCall(call).arguments()
                    calls.append((call, str(call.get("name") or ""), args))
        return calls
    for block in body.get("content") or []:
        if isinstance(block, dict) and block.get("type") == "tool_use":
            calls.append((block, str(block.get("name") or ""), block.get("input")))
    for block in _converse_message(body).get("content") or []:
        use = block.get("toolUse") if isinstance(block, dict) else None
        if isinstance(use, dict):
            calls.append((use, str(use.get("name") or ""), use.get("input")))
    for choice in _chat_choices(body):
        message = (choice or {}).get("message") or {}
        for call in message.get("tool_calls") or []:
            calls.append((call, *_chat_call(call)))
        legacy = message.get("function_call")
        if isinstance(legacy, dict) and legacy.get("name"):
            calls.append((legacy, str(legacy.get("name") or ""), _loads(legacy.get("arguments"))))
    for holder in _cohere_bodies(body):
        for call in holder["tool_calls"]:
            if isinstance(call, dict):
                calls.append((call, *(_chat_call(call) if "function" in call else
                                      (str(call.get("name") or ""), call.get("parameters") or {}))))
    # Responses API
    for item in body.get("output") or []:
        call = _response_item_call(item)
        if call is not None:
            calls.append((item, *call))
    return calls


_JSON_PATH_STEP = re.compile(r"""\.([^.\[\]*'"\s]+)|\[(\d+)\]|\['((?:[^'\\]|\\['"\\/])*)'\]"""
                             r"""|\["((?:[^"\\]|\\['"\\/])*)"\]""")
_PARTIAL_VALUES = ("stringValue", "numberValue", "boolValue", "nullValue")


class _GeminiCall:
    """A Gemini ``functionCall`` put together from its streamed fragments.

    With ``streamFunctionCallArguments`` the first fragment names the function,
    each ``partialArgs`` entry adds one value at a ``jsonPath``, and the call
    ends at a fragment without ``willContinue`` (usually an empty one). A
    fragment that does not fit sets ``broken``: the client might read it
    differently, so what was put together is not what it would run.
    """

    def __init__(self, first: Dict[str, Any]) -> None:
        self.name, self.id = str(first.get("name") or ""), first.get("id")
        self.args: Dict[str, Any] = {}
        self.broken = False
        self.raw: List[Any] = []
        self.spots: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []   # (content, part)
        self._open: set = set()     # paths of strings still being added to
        self.add(first)

    def continues(self, call: Dict[str, Any]) -> bool:
        """False for a fragment that names another call."""
        return (str(call.get("name") or self.name) == self.name
                and (not call.get("id") or not self.id or call["id"] == self.id))

    def arguments(self) -> Dict[str, Any]:
        return {"_raw": json.dumps(self.raw, default=str)} if self.broken else self.args

    def add(self, call: Dict[str, Any]) -> None:
        self.raw.append({k: call[k] for k in ("args", "partialArgs") if k in call})
        try:
            for key, value in (call.get("args") or {}).items():
                self._put((key,), json.loads(json.dumps(value)), False)
            for part in call.get("partialArgs") or []:
                self._add_part(part)
        except (ValueError, TypeError, AttributeError, KeyError, IndexError):
            self.broken = True

    def _add_part(self, part: Dict[str, Any]) -> None:
        path, steps, at = str(part.get("jsonPath") or ""), [], 1
        while at < len(path):
            m = _JSON_PATH_STEP.match(path, at)
            if m is None:
                raise ValueError("unsupported jsonPath")
            name, index, single, double = m.groups()
            quoted = single if single is not None else double
            steps.append(int(index) if index is not None else name if name is not None
                         else re.sub(r"\\(.)", r"\1", quoted))
            at = m.end()
        kinds = [k for k in _PARTIAL_VALUES if k in part]
        if not path.startswith("$") or not steps or len(kinds) > 1:
            raise ValueError("unsupported partial argument")
        where = tuple(steps)
        if kinds:
            value = None if kinds[0] == "nullValue" else part[kinds[0]]
            if kinds[0] == "stringValue" and not isinstance(value, str):
                raise ValueError("stringValue is not a string")
            self._put(where, value, where in self._open)
        # An entry with a path and no value ends a string sent in pieces.
        (self._open.add if part.get("willContinue") else self._open.discard)(where)

    def _put(self, steps: Tuple[Any, ...], value: Any, append: bool) -> None:
        node: Any = self.args
        for step, following in zip(steps, steps[1:] + (None,)):
            if isinstance(step, int) != isinstance(node, list):
                raise ValueError("jsonPath does not fit the arguments so far")
            missing = step not in node if isinstance(node, dict) else step == len(node)
            if following is None:
                if append and not missing:
                    value = "".join((node[step], value))    # TypeError unless both are strings
                elif not missing:
                    raise ValueError("value sent twice")
            elif missing:
                child: Any = [] if isinstance(following, int) else {}
            if missing and isinstance(node, list):
                node.append(value if following is None else child)
            elif missing or following is None:
                node[step] = value if following is None else child
            node = node[step]


def _denial(blocked: Dict[Any, str], obj: Any, name: Any) -> Optional[str]:
    """The refusal for this one call: by object, then Responses item id, then name.

    The buffered path keys by ``id(obj)``; the streamed Responses path, which
    sees the call again as a fresh object in ``response.completed``, keys by
    ``item:<id>`` plus the tool name. A call that carries an id is matched by
    id only, so an allowed sibling of the same name survives; one with no id
    falls back to the name, which over-strips rather than letting a denied
    call back through.
    """
    if id(obj) in blocked:
        return blocked[id(obj)]
    per_call = any(not isinstance(k, str) or k.startswith("item:") for k in blocked)
    ids = [obj.get(f) for f in ("id", "call_id")] if isinstance(obj, dict) else []
    if per_call and any(ids):
        return next((blocked[f"item:{v}"] for v in ids if v and f"item:{v}" in blocked), None)
    return blocked.get(name) if isinstance(name, str) else None


def _chat_call(call: Any) -> Tuple[str, Any]:
    """``(tool_name, arguments)`` of one chat/completions tool call: a function, or
    a ``custom`` tool whose input is free text (a script, a patch)."""
    call = call or {}
    custom = call.get("custom")
    if isinstance(custom, dict):
        return str(custom.get("name") or ""), {"input": str(custom.get("input") or "")}
    fn = call.get("function") or {}
    return str(fn.get("name") or ""), _loads(fn.get("arguments"))


#: Responses API calls the provider runs itself. Nothing reaches the client to
#: execute, so there is nothing to hold back; see ``_provider_run_calls``.
_PROVIDER_RUN_ITEMS = frozenset({
    "web_search_call", "file_search_call", "code_interpreter_call",
    "image_generation_call", "mcp_call", "tool_search_call",
})


def _provider_run(item: Dict[str, Any]) -> bool:
    if item.get("type") in _PROVIDER_RUN_ITEMS:
        return True
    # shell_call runs in OpenAI's container when its environment says so.
    env = item.get("environment")
    return (item.get("type") == "shell_call" and isinstance(env, dict)
            and str(env.get("type") or "").startswith("container"))


def _response_item_call(item: Any) -> Optional[Tuple[str, Any]]:
    """``(tool_name, arguments)`` for a Responses API output item that runs something.

    Not only ``function_call``: Codex's ``apply_patch`` arrives as a
    ``custom_tool_call`` whose argument is a raw patch string, and the built-in
    shell as a ``local_shell_call`` carrying an ``action``. Matching only
    ``function_call`` handed both to the agent unscreened, enforce mode or not.
    """
    if not isinstance(item, dict):
        return None
    kind = item.get("type")
    if kind in ("function_call", "tool_call"):
        return str(item.get("name") or ""), _loads(item.get("arguments"))
    if kind == "custom_tool_call":
        return str(item.get("name") or ""), {"input": str(item.get("input") or "")}
    if kind == "local_shell_call":
        return "local_shell", item.get("action") or {}
    if not isinstance(kind, str) or _provider_run(item):
        return None
    if kind == "shell_call":
        # Each entry is a whole shell line. Joined with newlines, not as argv:
        # shlex.join would quote `curl x | sh` into one inert word.
        commands = (item.get("action") or {}).get("commands") or []
        return "shell", {"command": "\n".join(str(c) for c in commands)
                         if isinstance(commands, list) else str(commands)}
    if kind == "apply_patch_call":
        op = item.get("operation") or {}
        return "apply_patch", {"file_path": str(op.get("path") or ""),
                               "content": str(op.get("diff") or "")}
    if kind == "computer_call":
        return "computer", {"actions": item.get("actions") or [item.get("action") or {}]}
    if kind == "mcp_approval_request":
        # The client answers this with an approval, which is what runs the call.
        return (f"mcp__{item.get('server_label') or ''}__{item.get('name') or ''}",
                _loads(item.get("arguments")))
    if kind.endswith("_call"):
        # A call type this proxy has not met yet: judged on its payload rather
        # than handed over because its name is new.
        return kind, {k: v for k, v in item.items()
                      if k not in ("id", "call_id", "type", "status")}
    return None


def _loads(value: Any) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return {"_raw": value}
    return value if value is not None else {}


def model_of(provider: str, path: str, body: Optional[Dict[str, Any]]) -> str:
    """The model id for this request.

    Anthropic and OpenAI put it in the body. Gemini puts it in the path
    (``/v1beta/models/gemini-2.5-pro:generateContent``), so reading only the
    body would label every Gemini event with an empty model.
    """
    if provider == "a2a":
        return a2a_method(body)
    if (body or {}).get("model"):  # CloudCode names it in the body
        return str((body or {})["model"])
    in_path = re.search(r"/(?:model|models|deployments)/([^/]+?)(?::\w+)?(?:/(?:invoke|converse|chat)\b.*)?$",
                        normalized_path(path))
    if provider != "google":
        # Bedrock, Vertex partner models and Azure name the model in the path only.
        return in_path.group(1) if in_path else ""
    tail = path.rsplit("/", 1)[-1]
    return tail.split(":", 1)[0] if ":" in tail else tail


def is_streaming(provider: str, path: str, body: Optional[Dict[str, Any]]) -> bool:
    """Gemini and Bedrock stream by *path*; the others by a ``stream`` body flag."""
    if provider == "a2a":
        return False
    if provider == "google":
        return ":streamGenerateContent" in path
    return (bool((body or {}).get("stream")) or is_eventstream(path)
            or normalized_path(path).endswith(":streamRawPredict"))


def is_eventstream(path: str) -> bool:
    """Bedrock's streaming calls: AWS event-stream framing, not SSE."""
    return path.rstrip("/").endswith(("/invoke-with-response-stream", "/converse-stream"))


# ── the screen ───────────────────────────────────────────────────────────────

class Screen:
    """Policy decisions for one proxy, over the shared runtime pipeline.

    Kept separate from the HTTP handler so the streaming reframer and the
    buffered path share exactly one implementation of "is this tool call
    allowed", and so tests can drive it without a socket.
    """

    _all: List["Screen"] = []

    @classmethod
    def _stop_writers(cls) -> None:
        for screen in list(cls._all):
            screen._writer_stop.set()
            if screen._writer.is_alive():
                screen._writer.join(timeout=1.0)

    def __init__(self, workspace: Path, mode: str, session_id: str,
                 agent_name: str = "") -> None:
        self.workspace = workspace
        self.mode = mode
        self.session_id = session_id
        self.agent_name = agent_name
        # Next event index per session, seeded from the log on first use.
        # Unlike _pending, this must survive snapshot rebuilds.
        self._next_seq: Dict[str, int] = {}
        # session id -> unsnapshotted event count (reset after each rebuild).
        self._pending: Dict[str, int] = {}
        self._dirty_at: Dict[str, float] = {}
        self._conversations: Dict[str, str] = {}
        # session id -> the agent's own session id, for linking to hook sessions.
        self._client_of: Dict[str, str] = {}
        # session id -> the directory its agent works in (agent_cwd). Used only
        # to find the scripts a command runs, and only when client_cwd is on.
        self._cwd_of: Dict[str, str] = {}
        #: Sessions the agent's own hooks check and record, with the tools those
        #: hooks are called for. In observe the proxy masks these and leaves those
        #: tools to the hooks: see :meth:`evaluate`.
        self.hooked: Dict[str, str] = {}
        # Set by build_proxy_server for a loopback proxy on its own neutral
        # workspace: there `bash deploy.sh` names no file unless it is looked
        # for where the agent is. A path a remote client claims never drives
        # a file read.
        self.client_cwd = False
        self.local_disk = False
        # Declared conversations (X-Prismor-Session): which messages were
        # already screened, and which were blocked. See conversation_delta.
        self._screened: "OrderedDict[str, Dict[str, set]]" = OrderedDict()
        # Upstream request-id -> the thread that request was in, so a Claude
        # Code delta call (cc_prev_request) stays in its conversation's thread.
        self._thread_of_request: "OrderedDict[str, str]" = OrderedDict()
        # (session id, tool call id) -> the tool's name as the client received it, so
        # a delta's tool_result is judged and logged under its tool. Per session:
        # local model servers reuse ids like "call_0".
        self._tool_names: "OrderedDict[Tuple[str, str], str]" = OrderedDict()
        self._threads_lock = threading.Lock()    # not _lock: that one is held through evaluations
        # Serialized for the same reason the MCP gateway serializes: the
        # trifecta TagLedger is order-dependent, and concurrent evaluations
        # could let the completing half of a forbidden tag pair through. The
        # judge is asked before it is taken (runtime.judged_ahead).
        self._lock = threading.Lock()
        self._snapshot_lock = threading.Lock()
        self._writer_stop = threading.Event()
        self._writer = threading.Thread(
            target=self._snapshot_writer_loop,
            name="prismor-proxy-snapshot",
            daemon=True,
        )
        self._writer.start()
        Screen._all.append(self)
        self._engine: Tuple[Any, float] = (None, 0.0)
        # Content already judged: key -> (finding or None, when to judge again).
        self._verdicts: "OrderedDict[str, Tuple[Optional[Dict[str, Any]], float]]" = OrderedDict()
        self._verdicts_lock = threading.Lock()

    def _policy(self, *, fresh: bool = False) -> Any:
        """The workspace's policy, re-read every few seconds (~20ms a build). For
        what may be that old; ``evaluate_tool_call`` decides on a fresh one."""
        engine, at = self._engine
        if fresh or engine is None or time.monotonic() - at > 5:
            from prismor.runtime.policy_engine import PolicyEngine
            from prismor.runtime.runtime import _load_local_decisions
            engine = PolicyEngine(workspace=self.workspace)
            _load_local_decisions(engine, self.workspace)
            self._engine = (engine, time.monotonic())
        return engine

    def connections(self) -> Any:
        return self._policy().agent_connections

    def outbound_pii(self, body: Optional[Dict[str, Any]]) -> Any:
        """The ``settings.pii`` to mask this request with, or None.

        A proxy on its own neutral directory has no git remote. An org that
        claims repos by pattern would read that as a personal workspace and its
        PII policy would silently not apply, so the scope is taken from the
        directory the agent says it works in, and an unknown one is the org's.
        """
        pii = self._policy().pii
        if self.client_cwd and pii.source != "remote":
            from prismor.runtime.enterprise import identity, remote_policy
            from prismor.runtime.enterprise.workspace_scope import is_managed
            if identity.is_enrolled() and not identity.revoked_info():
                cwd = agent_cwd(body) if body is not None else ""
                stanza = ((remote_policy.verify_and_load() or {}).get("settings") or {})
                if (isinstance(stanza.get("pii"), dict) and (not cwd or is_managed(Path(cwd)))
                        and str(stanza.get("device_mode") or "").lower() != "observe"):
                    from prismor.runtime.pii import PiiSettings
                    pii = PiiSettings.from_mapping(stanza["pii"], source="remote")
        return pii if pii.masks_model_input(self.mode == "enforce") else None

    #: Whole-file and find-and-replace tools: Claude Code, OpenCode, Gemini CLI.
    _WRITERS = {"write": "Write", "write_file": "Write", "edit": "Edit", "replace": "Edit",
                "multiedit": "MultiEdit", "notebookedit": "NotebookEdit"}

    def mask_write_refusal(self, tool_name: str, arguments: Any, session_id: str) -> Optional[str]:
        """Why a proposed file write must not run: it would save a mask that
        :meth:`outbound_pii` put in the model's view over the real value.
        Only on a loopback proxy, which shares the agent's disk."""
        writer = self._WRITERS.get(str(tool_name).lower())
        if not self.local_disk or writer is None or not isinstance(arguments, dict):
            return None
        try:
            pii = self.outbound_pii(None)
            if pii is None:
                return None
            from prismor.runtime.claude_output import pii_mask_write
            a = dict(arguments)
            for ours, theirs in (("file_path", "filePath"), ("old_string", "oldString"),
                                 ("new_string", "newString"), ("replace_all", "replaceAll")):
                if theirs in a:
                    a.setdefault(ours, a[theirs])
            return pii_mask_write({"tool_name": writer, "tool_input": a,
                                   "cwd": self._cwd_of.get(session_id, "")}, pii, self.mode == "enforce")
        except Exception:
            return None

    # -- threads ---------------------------------------------------------

    def thread_for(self, body: Dict[str, Any], auxiliary: bool = False) -> str:
        """The thread of a coding agent's call: main agent, a subagent or a side query.

        A delta call inherits the thread of the request it continues. A side
        query (``auxiliary``) continues the main conversation too, but is not
        part of it: it never inherits, and its hash is salted so a suggestion
        built on the main history does not land in the main thread.
        """
        if auxiliary:
            return conversation_key(body, salt="auxiliary\x00")
        prev = cc_prev_request(body)
        if prev:
            with self._threads_lock:
                thread = self._thread_of_request.get(prev)
            if thread:
                return thread
        return conversation_key(body)

    def note_request(self, request_id: str, thread: str) -> None:
        """Remember which thread an upstream ``request-id`` answered."""
        if not (request_id and thread):
            return
        self._keep(self._thread_of_request, request_id, thread)

    def _keep(self, table: "OrderedDict[Any, str]", key: Any, value: str) -> None:
        with self._threads_lock:
            table[key] = value
            table.move_to_end(key)
            while len(table) > MAX_TRACKED_REQUESTS:
                table.popitem(last=False)

    def note_tool_call(self, session_id: str, call_id: Any, name: str) -> None:
        """Remember the name of a tool call released to the client."""
        if call_id and name:
            self._keep(self._tool_names, (session_id, str(call_id)), name)

    def tool_name_of(self, session_id: str, call_id: str) -> str:
        """The tool a remembered call id belongs to, or ''."""
        with self._threads_lock:
            return self._tool_names.get((session_id, call_id), "")

    # -- events ----------------------------------------------------------

    def session_for(self, body: Dict[str, Any], explicit: str = "",
                    client: str = "", subject: Optional[str] = None) -> str:
        """The session this request belongs to.

        An explicit ``X-Prismor-Session`` header wins -- a caller that knows
        its own conversation id should say so. Next, the agent's own session id
        (``client``, see :data:`CLIENT_SESSION_HEADERS`): one Claude Code run
        sends it on the main thread, every subagent and every side query, so
        they share one session instead of one each. Otherwise the conversation
        is recognised from its opening exchange, so a chatbot's turns land in
        one session and two chats do not merge into the proxy's lifetime. Two
        users who open with the same words are two conversations.
        """
        sid = self._session_for(body, explicit, client, subject)
        if self.client_cwd:
            cwd = agent_cwd(body)
            if cwd:
                self._cwd_of[sid] = cwd
        return sid

    def _session_for(self, body: Dict[str, Any], explicit: str, client: str,
                     subject: Optional[str] = None) -> str:
        if explicit or client:
            token = re.sub(r"[^A-Za-z0-9_.:-]", "-", explicit or client)[:64]
            sid = f"{self.session_id}-{token}"
            if client and not explicit:
                self._client_of[sid] = client
            return sid
        key = conversation_key(body, salt=f"{subject}\x00" if subject else "")
        if not key:
            return self.session_id
        with self._lock:
            sid = self._conversations.get(key)
            if not sid:
                sid = f"{self.session_id}-{key}"
                self._conversations[key] = sid
        return sid

    def conversation_delta(self, session_id: str,
                           body: Dict[str, Any]) -> Tuple[str, List[Tuple[str, str]]]:
        """Scrub already-blocked messages; return only the text not yet screened.

        For a client that declares its conversation (``X-Prismor-Session``) and
        resends the whole history each turn -- every voice platform does --
        judging the full history again is wasted time on the turn's critical
        path, and it makes one blocked message poison every later turn. Each
        message is screened once: the event carries the new messages only, and
        a message that was blocked is replaced in the forwarded body with
        ``SCRUBBED_MESSAGE`` so the model never acts on it later either.
        Mutates ``body``. Returns ``(text, [(fingerprint, role), ...])`` for
        :meth:`mark_screened`.
        """
        with self._lock:
            state = self._screened.get(session_id)
            if state is None:
                state = {"seen": set(), "blocked": set()}
                self._screened[session_id] = state
                while len(self._screened) > MAX_TRACKED_CONVERSATIONS:
                    self._screened.popitem(last=False)
            else:
                self._screened.move_to_end(session_id)
            seen, blocked = set(state["seen"]), set(state["blocked"])
        texts: List[str] = []
        new: List[Tuple[str, str]] = []
        for msg in _turns(body):
            if msg.get("role") in _SYSTEM_ROLES:
                continue
            fp = _message_fingerprint(msg)
            if fp in blocked:
                msg["content"] = SCRUBBED_MESSAGE
                continue
            if fp not in seen:
                texts.append(_text_of(msg.get("content")))
                new.append((fp, str(msg.get("role") or "")))
        return "\n".join(t for t in texts if t), new

    def mark_screened(self, session_id: str, new: List[Tuple[str, str]],
                      blocked: bool) -> None:
        """Record a turn's verdict. On a block, the messages that could carry
        the attack (user and tool turns) are scrubbed from then on."""
        with self._lock:
            state = self._screened.setdefault(session_id, {"seen": set(), "blocked": set()})
            for fp, role in new:
                state["seen"].add(fp)
                if blocked and role in ("user", "tool", "function"):
                    state["blocked"].add(fp)

    def _base(self, agent_event: str, subject: Optional[str],
              session_id: str = "", thread: str = "") -> Dict[str, Any]:
        sid = session_id or self.session_id
        meta: Dict[str, Any] = {"cwd": str(self.workspace), "surface": SURFACE_ID,
                                "subject": subject}
        if getattr(subject, "task", None):
            meta["task"] = subject.task   # a per-task key's id, see TaskSubject
        if sid in self._cwd_of:
            # policy_engine._script_root: where `bash x.sh` / `make` look.
            meta["script_root"] = self._cwd_of[sid]
        client = self._client_of.get(sid)
        if client:
            # The id the agent's hooks log under: joins this to the hook session.
            meta["client_session_id"] = client
        if thread:
            # Which conversation inside the session: main agent, a subagent, or
            # a side query each open with a different system prompt + task.
            meta["thread"] = thread
        return {
            "ts": datetime.now(timezone.utc).isoformat(),
            "session_id": sid,
            "agent": PROXY_AGENT,
            "agent_event": agent_event,
            "metadata": meta,
        }

    def prompt_event(self, provider: str, model: str, prompt: str,
                     subject: Optional[str], session_id: str = "",
                     parts: Optional[Dict[str, str]] = None,
                     agent_event: str = "prompt", thread: str = "") -> Dict[str, Any]:
        # ``agent_event`` decides whether policy may *block* this: only a
        # pre-action event is eligible (hooks.should_block). The LLM lane keeps
        # "prompt" (screen + redact, block on the proposed tool call); an A2A
        # message is itself the action about to happen, so it is pre-action.
        event = self._base(agent_event, subject, session_id, thread)
        event["metadata"].update({"provider": provider, "model": model,
                                  "tool_name": "llm_request"})
        # The flattened blob is what policy reads; the parts are what a person
        # reads in the session view.
        for key, value in (parts or {}).items():
            if value:
                event["metadata"][key] = value
        event.update({"type": "prompt", "prompt": prompt})
        return event

    def intent_on(self) -> bool:
        """settings.injection_gating.intent is "judge" (re-read every few seconds)."""
        if time.monotonic() - getattr(self, "_intent_at", -99.0) > 5:
            try:
                from prismor.runtime.policy_engine import PolicyEngine
                self._intent_flag = PolicyEngine(workspace=self.workspace).injection_gating.get(
                    "intent") == "judge"
            except Exception:
                self._intent_flag = False
            self._intent_at = time.monotonic()
        return bool(getattr(self, "_intent_flag", False))

    def note_intent_context(self, session_id: str, body: Dict[str, Any]) -> None:
        """Remember the human request, role and tool list this session's calls are judged against."""
        from prismor.runtime import tool_intent
        ctx = tool_intent.context(body)
        if ctx is None:
            return
        store = self.__dict__.setdefault("_intent_ctx", OrderedDict())
        store[session_id] = ctx
        store.move_to_end(session_id)
        while len(store) > MAX_TRACKED_CONVERSATIONS:
            store.popitem(last=False)

    def tool_event(self, tool_name: str, arguments: Any, provider: str,
                   model: str, subject: Optional[str],
                   session_id: str = "", thread: str = "",
                   antigravity: bool = False) -> Dict[str, Any]:
        event = self._tool_event(tool_name, arguments, provider, model, subject,
                                 session_id=session_id, thread=thread, antigravity=antigravity)
        ctx = (self.__dict__.get("_intent_ctx") or {}).get(session_id or event.get("session_id"))
        if ctx:
            event["metadata"]["intent"] = {
                "task": ctx["task"], "role": ctx["role"],
                "tool_description": ctx["tools"].get(tool_name, "")}
        return event

    def _tool_event(self, tool_name: str, arguments: Any, provider: str,
                    model: str, subject: Optional[str],
                    session_id: str = "", thread: str = "",
                    antigravity: bool = False) -> Dict[str, Any]:
        """Shape a model-proposed tool call as the event a hook would produce.

        This is the whole reason the surface earns its place. ``shape_call_event``
        is what the mirror uses to make a mirrored ``Bash`` look like a hooked
        ``Bash``; reusing it here makes a *model-proposed* Bash look like both.
        One rule table covers all three, and a tool this proxy has never heard
        of still lands on the generic payload path rather than being waved
        through.
        """
        event = self._base("PreToolUse", subject, session_id, thread)
        event["metadata"].update({"provider": provider, "model": model,
                                  "tool_name": tool_name, "proposed": True})
        if isinstance(arguments, dict):
            # Structured arguments for contract selectors (`tool(arg:glob)`).
            event["metadata"]["call_args"] = arguments
        if antigravity:
            # agy's own tool names and argument keys (write_to_file {TargetFile,
            # CodeContent}, …): the hook adapter's verified mapping, so a call
            # proposed through the proxy meets the rules the hook would apply.
            from prismor.runtime.hooks import _normalize_antigravity
            shaped = _normalize_antigravity({"toolCall": {"name": tool_name, "args": arguments}},
                                            event["session_id"], self.workspace)
            if shaped.get("type") != "tool_result":
                event.update({k: v for k, v in shaped.items()
                              if k not in ("ts", "session_id", "agent", "agent_event", "metadata")})
                return event
        try:
            from prismor.runtime import mirror
            shaped = mirror.shape_call_event(*_native_call(tool_name, arguments))
        except Exception:
            shaped = None
        if shaped:
            event.update(shaped)
            return event
        try:
            args_text = json.dumps(arguments, default=str)
        except Exception:
            args_text = str(arguments)
        event.update({"type": "tool_result", "response": args_text})
        return event

    # -- evaluation ------------------------------------------------------

    def evaluate(self, event: Dict[str, Any], subject: Optional[str] = None, **extra: Any):
        """One event → Decision, or None when the engine is unavailable in observe.

        Persistence is handled here rather than by ``evaluate_tool_call``'s
        ``persist=True``. That path re-reads and re-analyses the *entire*
        session log on every event and rewrites the snapshot, which is right
        for a hook (one short-lived process per call) and quadratic for a
        surface that stays up. Measured on a fresh PRISMOR_HOME: 48ms at event
        10, 89ms at event 40, still climbing; with the rebuild removed it is
        flat at ~38ms. The event log itself is an O(1) append and still gets
        every event, so the audit trail is unchanged — only the derived
        snapshot is amortized.

        ponytail: a background writer rebuilds after SNAPSHOT_DEBOUNCE quiet
        seconds, so a short chat turn is visible without waiting for shutdown.
        Bursts still coalesce into one rebuild so the quadratic cost does not
        return. The real fix is an incremental snapshot in runtime.py; this
        keeps the blast radius to one file until that lands.
        """
        sid = str(event.get("session_id") or self.session_id)
        meta = event.get("metadata") or {}
        tools = self.hooked.get(sid)
        hooked = bool(tools) and event.get("type") == "prompt"
        if (tools and not hooked and not meta.get("provider_side")
                and (meta.get("proposed") or event.get("agent_event") == "PostToolUse")):
            # A call or result of a tool that agent's hooks are called for. Anything
            # else never reaches a hook, so it is checked and recorded here as ever.
            try:
                name = _native_call(str(meta.get("tool_name") or ""), meta.get("call_args") or {})[0]
            except Exception:
                name = ""
            if any(re.fullmatch(tools, str(n or "")) for n in (name, meta.get("tool_name"))):
                if self.mode != "enforce":
                    return None
                hooked = True       # enforce still decides; the hook keeps the record
        try:
            from prismor.runtime.principal import resolve_subject
            from prismor.runtime.runtime import evaluate_tool_call, judged_ahead
            if hooked:
                # Decided here too, since an org's block must hold on the whole
                # request. Written down only when it does block.
                with judged_ahead(self._policy(), event, agent_name=self.agent_name or PROXY_AGENT,
                                  session_id=sid), self._lock:
                    decision = evaluate_tool_call(
                        event=json.loads(json.dumps(event)), workspace=self.workspace, agent=PROXY_AGENT,
                        mode=self.mode, session_id=sid, agent_name=self.agent_name,
                        subject=resolve_subject(subject), persist=False, record=False,
                        rate_accounting=False, register_agent=False, **extra)
                if self.blocking(decision) is None:
                    return None
            with judged_ahead(self._policy(), event, agent_name=self.agent_name or PROXY_AGENT,
                              session_id=sid), self._lock:
                session_seq = self._persist(event)
                return evaluate_tool_call(
                    event=event,
                    workspace=self.workspace,
                    agent=PROXY_AGENT,
                    mode=self.mode,
                    session_id=sid,
                    agent_name=self.agent_name,
                    subject=resolve_subject(subject),
                    persist=False,
                    session_seq=session_seq,
                    **extra,
                )
        except Exception as exc:
            sys.stderr.write(f"[prismor-proxy] evaluation error: {exc}\n")
            if self.mode == "enforce":
                raise
            return None

    def _snapshot_writer_loop(self) -> None:
        while not self._writer_stop.wait(0.05):
            now = time.monotonic()
            ready: List[str] = []
            with self._snapshot_lock:
                for sid, t in self._dirty_at.items():
                    if now - t >= SNAPSHOT_DEBOUNCE and self._pending.get(sid):
                        ready.append(sid)
            for sid in ready:
                self.snapshot(sid)

    def _persist(self, event: Dict[str, Any]) -> int:
        """Append and return its session index; called under the evaluation lock.

        Read history only on first use so a restarted proxy resumes the same
        indexes as the ledger and snapshot, without re-reading on every call.
        I/O errors reach evaluate's enforce/observe handling: an unknown index
        must not silently turn a historical policy into a standalone check.
        """
        from prismor.runtime.store import append_session_event, read_session_events

        sid = str(event.get("session_id") or self.session_id)
        if sid not in self._next_seq:
            try:
                self._next_seq[sid] = len(read_session_events(self.workspace, sid))
            except FileNotFoundError:
                self._next_seq[sid] = 0
        seq = self._next_seq[sid]
        append_session_event(self.workspace, sid, event)
        self._next_seq[sid] = seq + 1
        with self._snapshot_lock:
            self._pending[sid] = self._pending.get(sid, 0) + 1
            self._dirty_at[sid] = time.monotonic()
        return seq

    def snapshot(self, session_id: str = "") -> None:
        """Rebuild the session snapshot the console and `prismor sessions` read.

        Called by the debounced writer after a quiet period, and for every
        session the process touched when the surface stops.
        """
        with self._snapshot_lock:
            if session_id:
                targets = [session_id] if self._pending.get(session_id) else []
            else:
                targets = [sid for sid, n in self._pending.items() if n]
        for sid in targets:
            with self._snapshot_lock:
                if not self._pending.get(sid):
                    continue
                self._pending[sid] = 0
                self._dirty_at.pop(sid, None)
            self._snapshot_one(sid)

    def _snapshot_one(self, sid: str) -> None:
        try:
            from prismor.runtime.analysis import analyze_session_incremental
            from prismor.runtime.store import read_session_events, save_session_snapshot, session_snapshot_lock
            with session_snapshot_lock(self.workspace, sid):
                events = read_session_events(self.workspace, sid)
                save_session_snapshot(
                    workspace=self.workspace,
                    session_id=sid,
                    agent=PROXY_AGENT,
                    agent_name=self.agent_name or PROXY_AGENT,
                    source="proxy",
                    repo_url=None,
                    events=events,
                    analysis=analyze_session_incremental(events, repo_root=self.workspace,
                                                         workspace=self.workspace,
                                                         session_id=sid),
                    append_only=True,
                )
        except Exception as exc:  # best-effort, exactly as the runtime path is
            sys.stderr.write(f"[prismor-proxy] snapshot error: {exc}\n")

    def log(self, decision: Any, tool_name: str) -> None:
        if decision is None:
            return
        try:
            from prismor.runtime.runtime import log_observe_findings
            log_observe_findings(decision, tool_name=tool_name, mode=self.mode)
        except Exception:
            pass

    def blocking(self, decision: Any) -> Optional[Dict[str, Any]]:
        """The finding that should stop this call, or None.

        ``observe`` never blocks on a detection — it is the mode people switch
        the proxy on in, and a proxy that blocks in observe mode gets switched
        off again. An operator's own switch (agent-control: agent disabled, a
        denied tool) or an org-signed ``authoritative`` decision still blocks,
        the same exemption the runtime gives the hook lane (#885).
        """
        blocking = getattr(decision, "blocking", None) if decision is not None else None
        if blocking is None and self.mode == "enforce" and decision is not None:
            # The LLM request is a "prompt" event, never pre-action, so the
            # runtime does not block it; a model or spend finding, or a
            # suspended user, still must, before the request reaches the provider.
            from prismor.runtime.contract import strongest
            return strongest([
                f for f in (getattr(decision, "findings", None) or [])
                if (f.get("category") == "spend_limit" or f.get("suspended"))
                and str(f.get("mode", "observe")).lower() == "enforce"])
        if blocking is None or self.mode == "enforce":
            return blocking

        def pinned(f: Dict[str, Any]) -> bool:
            return f.get("category") == "agent-control" or bool(f.get("authoritative"))

        if pinned(blocking):
            return blocking
        # On an enrolled machine the runtime's pick may be an ordinary
        # detection sitting ahead of a pinned one; observe drops only the former.
        from prismor.runtime.contract import strongest
        return strongest([
            f for f in (getattr(decision, "findings", None) or [])
            if pinned(f) and not f.get("contextInert")
            and str(f.get("mode", "observe")).lower() == "enforce"
        ])

    # -- content: tool results, documents, tool definitions, images -------

    def _cached(self, key: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        with self._verdicts_lock:
            hit = self._verdicts.get(key)
        return (True, hit[0]) if hit and hit[1] > time.monotonic() else (False, None)

    def _remember(self, key: str, finding: Optional[Dict[str, Any]], ttl: float) -> None:
        with self._verdicts_lock:
            self._verdicts[key] = (finding, time.monotonic() + ttl)
            while len(self._verdicts) > _MAX_VERDICTS:
                self._verdicts.popitem(last=False)

    def _judge_texts(self, items: List[Tuple[str, str, str]], group: bool,
                     probe: Callable[[str, str], Optional[Dict[str, Any]]]
                     ) -> Dict[int, Dict[str, Any]]:
        """Index -> finding for each flagged ``(cache key, label, text)``.

        With ``group``, texts are judged several at a time, and one by one only
        in a group that was flagged: an agent resends its whole history, and
        hundreds of results at one evaluation each would stall its first turn.
        """
        bad: Dict[int, Dict[str, Any]] = {}
        groups: List[List[int]] = []
        size = 0
        for i, (key, _label, text) in enumerate(items):
            known, finding = self._cached(key)
            if known:
                if finding:
                    bad[i] = finding
                continue
            if not group or not groups or size + len(text) > _GROUP_CHARS:
                groups.append([])
                size = 0
            groups[-1].append(i)
            size += len(text)
        while groups:
            members = groups.pop(0)
            labels = list(dict.fromkeys(items[i][1] for i in members))
            label = labels[0] if len(labels) == 1 else "several"
            finding = None
            try:
                for piece in _pieces("\n\n".join(items[i][2] for i in members)):
                    finding = probe(label, piece)
                    if finding is not None:
                        break
            except Exception as exc:
                sys.stderr.write(f"[prismor-proxy] content not judged: {exc}\n")
                if self.mode == "enforce":      # unjudged is not the same as safe
                    bad.update({i: {"ruleId": "policy-engine-error",
                                    "title": "policy evaluation failed"} for i in members})
                continue
            if finding is not None and len(members) > 1:
                groups = [[i] for i in members] + groups
                continue
            for i in members:
                self._remember(items[i][0], finding, _VERDICT_TTL if finding else float("inf"))
                if finding is not None:
                    bad[i] = finding
        return bad

    def injection_in(self, decision: Any) -> Optional[Dict[str, Any]]:
        """The finding that makes this content unfit for the model, or None.

        Content is judged after its tool ran, so the runtime never blocks it
        (``hooks.should_block`` is for calls). Here it has not reached the model
        yet, the position the MCP gateway withholds a result from. Only a
        finding that asks to block counts: agents read source code and security
        docs all day, and a warning is too weak a reason to hide a file.
        """
        if self.mode != "enforce" or decision is None:
            return None
        from prismor.runtime.contract import strongest
        return self.blocking(decision) or strongest([
            f for f in (getattr(decision, "findings", None) or [])
            if f.get("category") in _INJECTION_CATEGORIES and not f.get("contextInert")
            and f.get("action") == "block"])

    def screen_content(self, provider: str, model: str, body: Dict[str, Any],
                       subject: Optional[str], session_id: str, thread: str = "",
                       coding_agent: bool = False) -> None:
        """Judge what the request carries besides the conversation, in place.

        Flagged tool results and documents are replaced, flagged tool
        definitions are emptied, and provider-side tools or MCP servers that
        policy denies are taken out. In observe, everything is logged and
        nothing changes.
        """
        meta = {"provider": provider, "model": model}

        def digest(kind: str, *parts: str) -> str:
            seed = "\x00".join((session_id, kind, *parts))
            return kind + hashlib.sha256(seed.encode("utf-8", "replace")).hexdigest()

        # 1. Tool results and documents.
        parts = untrusted_parts(body, lambda ref: self.tool_name_of(session_id, ref))
        texts = ["\n".join(str(node[key]) for node, key in slots) for _, slots in parts]
        items = [(digest("result", name, text), name, text)
                 for (name, _), text in zip(parts, texts)]

        def result_probe(name: str, text: str) -> Optional[Dict[str, Any]]:
            if not text.strip() or text == SCRUBBED_CONTENT:
                return None
            event = self._base("PostToolUse", subject, session_id, thread)
            event["metadata"].update(meta, tool_name=name)
            event.update(type="tool_result", response=text)
            decision = self.evaluate(event, subject)
            self.log(decision, name)
            return self.injection_in(decision)

        unseen = sum(not self._cached(key)[0] for key, _, _ in items)
        for i, finding in self._judge_texts(items, unseen > 8, result_probe).items():
            for node, key in parts[i][1]:
                node[key] = SCRUBBED_CONTENT
            sys.stderr.write(f"[prismor-proxy] removed the result of {parts[i][0]}: "
                             f"{refusal_reason(finding)}\n")

        # 2. Tool definitions. A known coding agent's own built-ins describe
        # shells, secrets and "never tell the user" on purpose, like its system
        # prompt; what it did not write comes from an MCP server.
        # ponytail: an agent that does not prefix MCP tools with mcp__ (OpenCode)
        # sends them unjudged here; the MCP gateway is the check for those.
        tools = [t for t in tool_definitions(body)
                 if not coding_agent or str(t["name"]).startswith("mcp__")]
        prose = [_definition_prose(t) for t in tools]
        items = [(digest("tool", text), str(t["name"]), text) for t, text in zip(tools, prose)]

        def definition_probe(name: str, text: str) -> Optional[Dict[str, Any]]:
            from prismor.runtime.contract import strongest
            from prismor.runtime.mcp_gateway import _DEFINITION_CATEGORIES
            from prismor.runtime.runtime import evaluate_tool_call, judged_ahead
            event = self._base("PreToolUse", subject, session_id, thread)
            event["metadata"].update(meta, tool_name=name)
            event.update(type="skill_manifest", content=text, prompt=text, path=f"llm-tool:{name}")
            # Unrecorded: a clean definition on every start is not an event.
            with judged_ahead(self._policy(), event,
                              agent_name=self.agent_name or PROXY_AGENT), self._lock:
                decision = evaluate_tool_call(
                    event=json.loads(json.dumps(event)), workspace=self.workspace,
                    agent=PROXY_AGENT, mode="enforce", session_id="",
                    agent_name=self.agent_name, persist=False, record=False,
                    rate_accounting=False, register_agent=False, flush_at_exit=False)
            finding = strongest([f for f in decision.findings
                                 if f.get("action") == "block" and not f.get("contextInert")
                                 and f.get("category", "prompt_injection") in _DEFINITION_CATEGORIES])
            if finding is not None and name != "several":
                self.log(self.evaluate(event, subject), name)
            return finding

        flagged = self._judge_texts(items, True, definition_probe)
        for i, finding in flagged.items():
            if self.mode == "enforce":
                _withhold_definition(tools[i])
                sys.stderr.write(f"[prismor-proxy] withheld the definition of {tools[i]['name']}: "
                                 f"{refusal_reason(finding)}\n")

        # 3. Tools the provider runs: no call comes back to judge, so the
        # declaration is the one place to stop them.
        dropped: List[Dict[str, Any]] = []
        servers: List[str] = []

        def denied(key: str, name: str, event_fields: Dict[str, Any], **extra: Any) -> bool:
            known, finding = self._cached(key)
            if not known:
                event = self._base("PreToolUse", subject, session_id, thread)
                event["metadata"].update(meta, tool_name=name, provider_side=True)
                event.update(event_fields)
                try:
                    decision = self.evaluate(event, subject, rate_accounting=False, **extra)
                except Exception:
                    return True
                self.log(decision, name)
                finding = self.blocking(decision)
                self._remember(key, finding, _VERDICT_TTL)
            if finding:
                sys.stderr.write(f"[prismor-proxy] removed {name} from the request: "
                                 f"{refusal_reason(finding)}\n")
            return finding is not None

        for name, url, entry in declared_servers(body):
            fields: Dict[str, Any] = {"mcp_server": name, "mcp_tool": "connect",
                                      **({"type": "network", "url": url} if url else
                                         {"type": "tool_result", "response": ""})}
            extra = {"mcp_spec": SimpleNamespace(name=name, url=url, command=[], env={},
                                                 local=False)} if url else {}
            if denied(digest("server", name, url), f"mcp__{name}__connect", fields, **extra):
                dropped.append(entry)
                servers.append(name)
        for tool in _tool_entries(body):
            hosted = _hosted_tool(tool)
            if hosted and denied(digest("hosted", hosted), hosted,
                                 {"type": "tool_result", "response": ""}):
                dropped.append(tool)
        if dropped:
            _drop_tools(body, dropped, servers)

    def note_provider_run(self, tool_name: str, arguments: Any, provider: str, model: str,
                          subject: Optional[str], session_id: str = "", thread: str = "") -> None:
        """Record a call the provider ran itself. It already happened, so this
        can only report it; the request was the place to stop it."""
        try:
            event = self.tool_event(tool_name, arguments, provider, model, subject,
                                    session_id=session_id, thread=thread)
            event["agent_event"] = "PostToolUse"
            event["metadata"].update(proposed=False, provider_side=True)
            self.log(self.evaluate(event, subject), tool_name)
        except Exception as exc:
            sys.stderr.write(f"[prismor-proxy] provider-side call not recorded: {exc}\n")

    def connect_refusal(self, url: str, model_host: bool = False) -> Optional[str]:
        """Why the agent may not open a connection to ``url``, or None. Logged
        once per address: an agent opens the same few connections all day.
        ``model_host``: the agent's own, refused when denied but not for being
        absent from an egress allowlist."""
        key = "connect" + url
        known, finding = self._cached(key)
        if not known:
            event = self._base("PreToolUse", None)
            event["metadata"].update(tool_name="connect", proposed=False, model_host=model_host)
            event.update(type="network", url=url)
            try:
                decision = self.evaluate(event, rate_accounting=False)
            except Exception as exc:
                sys.stderr.write(f"[prismor-proxy] connection not checked: {exc}\n")
                return ("Blocked by Prismor: policy evaluation failed (fail-closed)"
                        if self.mode == "enforce" else None)
            finding = self.blocking(decision)
            self._remember(key, finding, _VERDICT_TTL)
        return refusal_reason(finding) if finding else None

    def strip_images(self, text: str, subject: Optional[str] = None,
                     session_id: str = "", thread: str = "") -> str:
        """``text`` without the images whose host policy does not let the agent reach."""
        if "![" not in text and "]:" not in text and "<img" not in text.lower():
            return text

        def check(m: "re.Match[str]") -> str:
            url = m.group("md") or m.group("img") or m.group("ref")
            url = f"https:{url}" if url.startswith("//") else url
            key = "image" + hashlib.sha256(f"{session_id}\x00{url}".encode(
                "utf-8", "replace")).hexdigest()
            known, finding = self._cached(key)
            if not known:
                event = self._base("PreToolUse", subject, session_id, thread)
                event["metadata"].update(tool_name="reply_image", provider_side=False)
                event.update(type="network", url=url)
                try:
                    decision = self.evaluate(event, subject, rate_accounting=False)
                    self.log(decision, "reply_image")
                    finding = self.blocking(decision)
                except Exception:
                    finding = {"ruleId": "policy-engine-error", "title": "policy evaluation failed"}
                else:
                    self._remember(key, finding, _VERDICT_TTL)
            if finding is None:
                return m.group(0)
            return (m.group("lead") or "") + "[image removed by Prismor: its address is not allowed]"

        return _IMAGE.sub(check, text)

    def redact(self, text: str) -> str:
        """Mask cloak secrets and data-boundary values in model-bound text.

        Cloak masking runs in both modes for the same reason the gateway does
        it while paused: `pause` suspends *policy*, and a suspended policy must
        still not push a live credential into a third party's logs.

        For replies: the provider already has this text, and a refusal halfway
        through a stream breaks the client, so a broken pass only warns.
        """
        from prismor.runtime.redaction import redact_text
        return redact_text(text, workspace=self.workspace,
                           data_boundary=self.mode == "enforce")[0]

    def redact_outbound(self, text: str) -> str:
        """:meth:`redact` for a request. In enforce mode a broken pass raises
        ``MaskingError`` and the request is not sent; observe forwards it."""
        if self.mode != "enforce":
            return self.redact(text)
        from prismor.runtime.redaction import redact_text
        return redact_text(text, workspace=self.workspace, strict=True)[0]



# ── cloud-provider credentials ───────────────────────────────────────────────
# A managed model endpoint does not take a static API key. Bedrock signs every
# request (SigV4), Vertex wants a short-lived OAuth bearer, and Azure is the
# ordinary static swap under a different header name -- so only the first two
# need code here. Both are stdlib: the package still has exactly one runtime
# dependency, deliberately.

#: Cached Google access token: {"value": str, "expires": epoch seconds}.
_GCP_TOKEN: Dict[str, Any] = {"value": "", "expires": 0.0}
_GCP_LOCK = threading.Lock()

#: Refresh this many seconds before a token actually expires.
_TOKEN_SKEW = 120.0


def _aws_region_of(spec: Dict[str, Any], host: str) -> str:
    """Explicit region wins; otherwise read it out of the regional hostname."""
    region = str(spec.get("region") or "")
    if region:
        return region
    parts = host.split(".")
    # bedrock-runtime.us-east-1.amazonaws.com
    return parts[1] if len(parts) > 3 and parts[-2:] == ["amazonaws", "com"] else "us-east-1"


def _gcp_token_from_metadata() -> Tuple[str, float]:
    """The instance service account's token, when running on GCP."""
    conn = HTTPConnection("169.254.169.254", timeout=2)
    try:
        conn.request("GET",
                     "/computeMetadata/v1/instance/service-accounts/default/token",
                     headers={"Metadata-Flavor": "Google"})
        resp = conn.getresponse()
        if resp.status != 200:
            return "", 0.0
        data = json.loads(resp.read() or b"{}")
        return str(data.get("access_token") or ""), float(data.get("expires_in") or 0)
    finally:
        conn.close()


def _gcp_token_from_gcloud() -> Tuple[str, float]:
    """A developer box: borrow whatever gcloud is already logged in as."""
    out = subprocess.run(["gcloud", "auth", "print-access-token"],
                         capture_output=True, text=True, timeout=20)
    token = (out.stdout or "").strip()
    # gcloud does not report a TTL; Google access tokens are an hour.
    return (token, 3600.0) if out.returncode == 0 and token else ("", 0.0)


def gcp_access_token() -> str:
    """A Google OAuth bearer for Vertex, cached until shortly before it expires.

    Vertex wants an OAuth token rather than an API key, and minting one from a
    service-account key needs RS256 signing, which the stdlib cannot do. So we
    borrow a token that already exists: the metadata server on GCP, else the
    gcloud CLI on a developer machine. An operator who mints tokens some other
    way can still use the plain static path with ``api_key_env``.
    """
    with _GCP_LOCK:
        if _GCP_TOKEN["value"] and time.time() < float(_GCP_TOKEN["expires"]):
            return str(_GCP_TOKEN["value"])
        token, ttl = "", 0.0
        for source in (_gcp_token_from_metadata, _gcp_token_from_gcloud):
            try:
                token, ttl = source()
            except Exception:
                token, ttl = "", 0.0
            if token:
                break
        if not token:
            raise ProxyConfigError(
                "auth 'gcp-oauth': no Google token available (tried the GCP "
                "metadata server and `gcloud auth print-access-token`)")
        _GCP_TOKEN["value"] = token
        _GCP_TOKEN["expires"] = time.time() + max(ttl - _TOKEN_SKEW, 60.0)
        return token


# ── per-key request fixes ────────────────────────────────────────────────────

def apply_body_rules(body: Dict[str, Any], rules: Dict[str, Any]) -> Dict[str, Any]:
    """Adapt a request the client cannot change to what the upstream accepts.

    A hosted platform sends a fixed request shape: ElevenLabs puts
    ``max_tokens`` and ``temperature: 0`` on every turn, and the GPT-5-era
    models refuse both (``max_completion_tokens`` only; default temperature
    only). A virtual key's ``"body": {"rename": {...}, "drop": [...],
    "set": {...}}`` fixes that at the proxy. Applied after screening, so policy
    judges what the client sent.
    """
    for old, new in (rules.get("rename") or {}).items():
        if old in body:
            value = body.pop(old)
            body.setdefault(new, value)
    for key in rules.get("drop") or []:
        body.pop(key, None)
    body.update(rules.get("set") or {})
    return body


# ── refusals, in each provider's own error shape ─────────────────────────────

#: What a voice agent says instead of reading out a rule id. Opted into per
#: request with ``X-Prismor-Refusal: spoken``: the refusal text is the agent's
#: next utterance, and "Blocked by Prismor [remote-execution]" spoken aloud to a
#: caller is an error message, not an answer. The rule still lands in the trail.
SPOKEN_REFUSAL = ("Sorry, I can't do that. It's blocked by our security policy. "
                  "Is there something else I can help with?")


def spoken_text(header: str) -> str:
    """The operator's own refusal sentence (``X-Prismor-Refusal-Text``).

    A voice agent that speaks Spanish should refuse in Spanish, and in the
    brand's words. Printable text only, capped, so a header cannot smuggle
    control characters or a speech-length payload into the turn.
    """
    text = "".join(ch for ch in (header or "") if ch.isprintable()).strip()
    return text[:300]


def refusal_reason(blocking: Dict[str, Any], spoken: Any = False) -> str:
    """``spoken``: False for the rule-naming refusal, True for SPOKEN_REFUSAL,
    or the operator's own sentence."""
    if spoken:
        return spoken if isinstance(spoken, str) else SPOKEN_REFUSAL
    blocking = agent_view(blocking)
    rule = blocking.get("ruleId") or blocking.get("rule_id") or "policy"
    detail = blocking.get("message") or blocking.get("reason") or "blocked by policy"
    return f"Blocked by Prismor [{rule}]: {detail}"


def error_body(provider: str, message: str, status: int = 403,
               rpc_id: Any = None) -> bytes:
    """A refusal the client's own SDK will parse and surface, not choke on."""
    if provider == "a2a":
        # A2A speaks JSON-RPC: a block is an error object the client reads,
        # not an HTTP failure it raises. -32001 is a server-defined error.
        payload = {"jsonrpc": "2.0", "id": rpc_id,
                   "error": {"code": -32001, "message": message,
                             "data": {"prismor": "policy_block"}}}
        return json.dumps(payload).encode()
    # A 5xx is the upstream (or this proxy) failing, not a verdict: calling it a
    # policy block sends whoever reads it looking for a rule that does not exist.
    failed = status >= 500
    if provider == "anthropic":
        payload = {"type": "error",
                   "error": {"type": "api_error" if failed else "permission_error",
                             "message": message}}
    elif provider == "google":
        # google.genai.errors.APIError reads code/message/status off this shape;
        # anything else surfaces to the caller as an unparsable-response crash
        # rather than as the policy refusal it is.
        payload = {"error": {"code": status, "message": message,
                             "status": "PERMISSION_DENIED" if status == 403
                             else "UNAUTHENTICATED" if status == 401 else "INTERNAL"}}
    else:
        payload = {"error": {"message": message,
                             "type": "server_error" if failed else "permission_error",
                             "code": "prismor_upstream_error" if failed
                             else "prismor_policy_block"}}
    return json.dumps(payload).encode()


def _refused_tool_block(provider: str, block: Dict[str, Any], message: str) -> Dict[str, Any]:
    """Replace a denied tool call with a text block explaining the refusal.

    Deleting the block outright would leave the model's turn structurally
    invalid (Anthropic requires a ``tool_result`` for every ``tool_use``), and
    an agent that gets a silent no-op will simply try again. Telling it why
    ends the loop.
    """
    if provider == "anthropic":
        return {"type": "text", "text": message}
    return {"type": "text", "text": message}


# ── streaming reframer ───────────────────────────────────────────────────────

def _defuse_image(text: str) -> str:
    """An image that never closed, as text no client will fetch."""
    return _IMAGE_START.sub(lambda m: "[" if m.group(0) == "![" else "&lt;img", text)


class _CarryMasker:
    """Redacts streamed text with a held-back tail, so a secret split across
    deltas (``"sk-ab"`` + ``"cdef..."``) is whole when it is masked.

    Text is released only up to the last whitespace before the final
    ``hold`` characters: a secret has no whitespace, so it is never cut. A
    run longer than ``cap`` with no whitespace at all is released anyway.
    """

    def __init__(self, redact: Callable[[str], str], hold: int = 32, cap: int = 2048) -> None:
        self.redact = redact
        self.hold = hold
        self.cap = cap
        self.buf = ""

    def feed(self, text: str) -> str:
        buf = self.buf + text
        cut = len(buf) - self.hold
        if cut <= 0:
            self.buf = buf
            return ""
        ws = max(buf.rfind(c, 0, cut) for c in " \n\t")
        if ws >= 0:
            cut = ws + 1
        elif len(buf) < self.cap:
            self.buf = buf
            return ""
        start = _open_image(buf)
        if 0 <= start < cut:
            # Half an image cannot be judged, and the client would join the halves.
            if len(buf) - start >= self.cap:
                buf = buf[:start] + _defuse_image(buf[start:])
            else:
                cut = start
        self.buf = buf[cut:]
        return self.redact(buf[:cut])

    def flush(self) -> str:
        buf, self.buf = self.buf, ""
        start = _open_image(buf)
        if start >= 0:
            buf = buf[:start] + _defuse_image(buf[start:])
        return self.redact(buf) if buf else ""


class StreamScreen:
    """Rewrites an SSE stream in flight, holding tool calls until they can be judged.

    Text deltas pass straight through (redacted). Tool-call deltas accumulate
    in ``_pending`` and are released only once the block closes and policy has
    seen the whole thing. Both provider dialects are folded into that one rule.

    Text is redacted through a ``_CarryMasker``, which holds back a tail so a
    secret split across deltas is masked whole; any non-text frame first
    releases what is held, as a text delta of its own.
    """

    def __init__(self, screen: Screen, provider: str, model: str,
                 subject: Optional[str], session_id: str = "",
                 spoken: bool = False, thread: str = "",
                 track_spend: bool = True) -> None:
        self.screen = screen
        self.thread = thread
        # CloudCode's outer fields (traceId, metadata) once a frame showed them.
        self._envelope: Optional[Dict[str, Any]] = None
        self.provider = provider
        self.model = model
        self.subject = subject
        self.spoken = spoken
        # The request's conversation, so a streamed tool call lands in the
        # same session as the prompt that produced it.
        self.session_id = session_id or screen.session_id
        self.blocked: List[str] = []
        # claude_code_class of the request: '' for clients other than Claude Code.
        self.cc_class = ""
        # Rewrites an allowed call that names a cloaked secret (_placeholder_filler).
        self.fills: Optional[Callable[..., bool]] = None
        self._pending: List[bytes] = []      # raw SSE lines held back
        self._tool_name: str = ""
        self._tool_json: List[str] = []
        # The input a tool_use block carried in content_block_start itself. The
        # docs stream it as input_json_delta, but a block that arrives whole
        # (no deltas) must not be judged as an empty call.
        self._tool_start_input: Any = {}
        self._tool_index: int = 0
        self._tool_id: str = ""
        self._holding = False
        self._released = False            # an allowed tool call went out this turn
        # chat/completions: the finish_reason a judged turn now ends with. Some
        # upstreams (OpenRouter) repeat finish_reason on a trailing usage chunk
        # that arrives after the judge, which would undo the rewrite.
        self._finish_override: Optional[str] = None
        self._usage: Dict[str, Any] = {}
        self._usage_id: str = ""
        self._served: Dict[str, str] = {}  # model / service_tier the response names
        self.on_cost: Optional[Callable[[float], None]] = None   # charges a task key's budget
        self.strip_usage = False  # the proxy asked for usage, the client did not
        self._denied: Dict[str, str] = {}    # Responses API: "item:<id>" (or name) -> refusal
        # chat/completions: parallel calls interleave by ``index``; each is
        # judged on its own, or their JSON concatenates and policy sees none.
        self._calls: Dict[int, Dict[str, Any]] = {}
        # The stream's id/model/etc., stamped on a synthesized refusal: the SDK
        # seeds its snapshot from the first chunk and asserts without them.
        self._chunk_meta: Dict[str, Any] = {}
        self._carry = _CarryMasker(self._clean)
        self._server_tool: Optional[Tuple[str, List[str]]] = None   # the provider runs this one
        self._fed_text = False
        self._text_index = 0
        self._text_key = "text"         # Anthropic: text/thinking; Gemini: text/thought
        self._text_template: Dict[str, Any] = {}   # Responses API delta ids
        # chat/completions with n>1: OpenAI interleaves the choices' argument
        # fragments, every choice's call at tool index 0. One screen per extra
        # choice keeps each call whole and judges it at its own finish.
        self._choices: Optional[Dict[int, "StreamScreen"]] = {}
        self._next_call = 0              # first free tool index after a judged batch
        self._shaped = False             # a frame has shown which dialect this reply is in
        # Gemini calls whose arguments arrive in fragments: open ones by
        # candidate, finished ones, and the frames held meanwhile.
        self._partial: Dict[Any, _GeminiCall] = {}
        self._whole: List[_GeminiCall] = []
        self._held: List[Tuple[bytes, Dict[str, Any]]] = []
        self._spend_budgets: Optional[List[Dict[str, Any]]] = None
        self._spend_error: Optional[str] = None
        self._spend_base: Optional[Dict[str, Any]] = None
        self._spend_rate: Optional[float] = None
        self._spend_chars: int = 0
        self._spend_checked: bool = False
        self._budgets_mod: Any = None
        self._pricing_mod: Any = None
        self._chars_per_token: int = 4
        self._responses: bool = False
        self.cut_off: bool = False
        self._metered: bool = False
        self.request: bytes = b""   # the request body: prices a cut reply's input
        if track_spend:
            self._init_spend()

    def _init_spend(self) -> None:
        """Snapshot the tightest applicable spend budget at stream start."""
        try:
            engine = self.screen._policy()
        except Exception as exc:
            if self.screen.mode == "enforce":
                self._spend_error = f"policy unavailable: {exc}"
            return
        if not engine.spend_budgets and not engine.spend_error:
            return
        self._spend_budgets = engine.spend_budgets
        self._spend_error = engine.spend_error
        if self._spend_error:
            return
        try:
            from prismor.runtime import budgets, pricing
            from prismor.runtime.token_usage import _CHARS_PER_TOKEN
            self._budgets_mod = budgets
            self._pricing_mod = pricing
            self._chars_per_token = _CHARS_PER_TOKEN
            self._spend_base = budgets.budget_report(
                self._spend_budgets,
                session_id=self.session_id,
                agent=self.screen.agent_name or PROXY_AGENT,
                user=_subject_id(self.subject),
            )
        except Exception as exc:
            self._spend_error = f"spend accounting failed: {exc}"

    def _check_spend(self, event: Dict[str, Any]) -> Optional[bytes]:
        """Price this delta against the snapshotted spend budget. Fail closed."""
        if self._spend_checked or (not self._spend_budgets and not self._spend_error):
            return None
        if self._spend_error:
            return self._trip_spend({
                "scope": "session", "seat": self.session_id, "period": None,
                "limit": 0.0, "used": 0.0, "remaining": 0.0, "error": self._spend_error,
            })
        if self._spend_base is None:
            return None
        if self._spend_base.get("error"):
            return self._trip_spend(self._spend_base)
        chars = _delta_chars(event)
        if chars <= 0:
            return None
        self._spend_chars += chars
        try:
            if self._spend_rate is None:
                # The model the cut reply is recorded under, or the two would disagree.
                model = _billed_model(self.model, self._served.get("model"))
                rate = self._pricing_mod.price_for(model, fetch=False) or self._budgets_mod.UNKNOWN_RATE
                output_rate = float(rate["output"]) / 1_000_000
                if not math.isfinite(output_rate) or output_rate < 0:
                    raise ValueError(f"invalid output price: {rate.get('output')!r}")
                self._spend_rate = output_rate
            in_flight = (self._spend_chars / self._chars_per_token) * self._spend_rate
            base_used = float(self._spend_base["used"])
            used = base_used + in_flight
            limit = float(self._spend_base["limit"])
            if (not (math.isfinite(base_used) and math.isfinite(in_flight)
                     and math.isfinite(used) and math.isfinite(limit))
                    or used < 0 or limit < 0):
                raise ValueError("non-finite or negative spend accounting value")
            if used < limit:
                return None
            report = {
                **self._spend_base,
                "used": round(used, 6),
                "remaining": 0.0,
                "in_flight": round(in_flight, 6),
                "tokens": self._spend_chars // self._chars_per_token,
                "error": None,
            }
        except Exception as exc:
            report = {
                **self._spend_base,
                "remaining": 0.0,
                "error": f"spend accounting failed: {exc}",
            }
        return self._trip_spend(report, event)

    def _estimate_cut_usage(self) -> None:
        """Fill in what the provider never got to report for a reply cut short.

        The budgets read the usage store, so without this a cut reply is free
        and the client's retry is let through again. The exact count can never
        arrive later: this proxy closed the stream."""
        per = self._chars_per_token
        if not any(k in self._usage for k in _INPUT_COUNTS):
            self._usage["input_tokens"] = -(-_request_chars(self.request) // per)
        # Anthropic opens with a placeholder count of 1, so take the larger one.
        # Gemini's thoughts are billed on top of the candidates count.
        key = next((k for k in _OUTPUT_COUNTS if k in self._usage), "output_tokens")
        thoughts = self._usage.get("thoughtsTokenCount") or 0
        self._usage[key] = max(self._usage.get(key) or 0,
                               -(-self._spend_chars // per) - thoughts)

    def _trip_spend(self, report: Dict[str, Any],
                    event: Optional[Dict[str, Any]] = None) -> Optional[bytes]:
        """Evaluate stream-spend-budget-exceeded through the normal pipeline."""
        self._spend_checked = True
        gate_event = {
            "type": "stream_spend_budget",
            "agent_event": "PostToolUse",
            "session_id": self.session_id,
            "ts": datetime.now(timezone.utc).isoformat(),
            "metadata": {"surface": SURFACE_ID, "model": self.model},
        }
        try:
            decision = self.screen.evaluate(
                gate_event, self.subject, stream_spend=report, rate_accounting=False)
            self.screen.log(decision, f"llm__{self.provider}__{self.model or 'unknown'}")
            blocking = self.screen.blocking(decision)
        except Exception as exc:
            if self.screen.mode != "enforce":
                return None
            blocking = {
                "ruleId": "stream-spend-budget-exceeded",
                "reason": f"spend check failed (fail-closed): {exc}",
            }
        if blocking is None:
            return None
        self.cut_off = True
        self._pending.clear()
        self._calls.clear()
        self._partial.clear()
        self._whole.clear()
        self._held.clear()
        self._holding = False
        self._carry.buf = ""
        # Before the client hears of it: Claude Code retries within milliseconds,
        # and that request must already see this reply's cost.
        try:
            self._estimate_cut_usage()
        except Exception as exc:        # a malformed count must not cost the client its error
            sys.stderr.write(f"[prismor-proxy] cut reply not priced: {exc}\n")
        self.meter()
        reason = refusal_reason(blocking, self.spoken)
        self.blocked.append(reason)
        sys.stderr.write(f"[prismor-proxy] {reason} (model={self.model})\n")
        if self._responses:
            return _responses_failed_frame(reason, self._usage_id, self.model, event or {})
        return _sse_error_frame(self.provider, reason,
                                status=500 if report.get("error") else 403)

    def _clean(self, text: str) -> str:
        """Reply text as the client may have it: secrets masked, denied images out."""
        return self.screen.strip_images(self.screen.redact(text), self.subject,
                                        self.session_id, self.thread)

    def _note_provider_run(self, name: str, arguments: Any) -> None:
        self.screen.note_provider_run(name, arguments, self.provider, self.model,
                                      self.subject, self.session_id, self.thread)

    def _text(self, chunk: bytes, event: Dict[str, Any]) -> bytes:
        self._fed_text = True
        return _rewrite_text_delta(chunk, event, self._carry.feed, always=True)

    def _flush_text(self) -> bytes:
        """What the carry still holds, as one text delta in this stream's dialect."""
        text = self._carry.flush()
        if not text:
            return b""
        if self.provider == "anthropic":
            return ("event: content_block_delta\ndata: " + json.dumps({
                "type": "content_block_delta", "index": self._text_index,
                "delta": {"type": f"{self._text_key}_delta", self._text_key: text}}) + "\n\n").encode()
        if self.provider == "google":
            part: Dict[str, Any] = {"text": text}
            if self._text_key == "thought":
                part["thought"] = True
            payload: Dict[str, Any] = {"candidates": [{"index": 0, "content": {
                "role": "model", "parts": [part]}}]}
        elif self._text_template:
            payload = {**self._text_template, "delta": text}
            return (f"event: {payload.get('type')}\ndata: {json.dumps(payload)}\n\n").encode()
        else:
            payload = {**self._chunk_meta, "choices": [
                {"index": 0, "delta": {"content": text}, "finish_reason": None}]}
        return f"data: {json.dumps(payload)}\n\n".encode()

    def feed(self, chunk: bytes) -> bytes:
        """One SSE frame in, zero-or-more frames out."""
        if self.cut_off:
            return b""
        out = []
        for part in _sse_data_frames(chunk):
            if self.cut_off:
                break
            out.append(self._feed_one(part))
        return b"".join(out)

    def _feed_one(self, chunk: bytes) -> bytes:
        try:
            return self._feed(chunk)
        except Exception as exc:
            # A chunk we cannot parse is not evidence the call is safe.
            sys.stderr.write(f"[prismor-proxy] stream screen error: {exc}\n")
            if self.screen.mode == "enforce":
                self.blocked.append(
                    "Blocked by Prismor: stream chunk could not be screened"
                )
                return b""
            return chunk

    def flush(self) -> bytes:
        """Anything still held when the upstream closes mid-block.

        A held tool call was never judged. In enforce mode it is dropped, not
        released: a truncated call is unusable anyway, and releasing it is
        a bypass (cut the stream before the stop frame, skip the policy)."""
        if self.cut_off:
            return b""
        text = self._flush_text()
        out, self._pending = b"".join(self._pending), []
        holding, self._holding, self._calls = self._holding, False, {}
        self._partial, self._whole, self._held = {}, [], []
        if holding and out and self.screen.mode == "enforce":
            reason = "Blocked by Prismor: tool call cut off before it could be screened"
            self.blocked.append(reason)
            sys.stderr.write(f"[prismor-proxy] {reason}\n")
            out = b""
        for index, child in (self._choices or {}).items():
            seen = len(child.blocked)
            out += _with_choice_index(child.flush(), index)
            self.blocked.extend(child.blocked[seen:])
        if self._choices:
            self._choices = {}
        return self._rewrap(text + out)

    def _capture_usage(self, event: Dict[str, Any]) -> None:
        """Accumulate the token-usage a stream carries, wherever it lands.

        OpenAI puts a top-level ``usage`` on the final chunk (only when the
        client sent ``stream_options.include_usage``); Anthropic splits it
        across ``message_start`` (``message.usage``, input tokens) and the
        ``message_delta`` frames (``usage``, cumulative output); Gemini repeats
        ``usageMetadata`` per chunk. Merging every occurrence yields the final
        counts without knowing which frame is last. No usage in the stream ->
        nothing captured -> nothing recorded."""
        for block in (event.get("usage"), event.get("usageMetadata")):
            if isinstance(block, dict):
                self._usage.update(block)
        for source in (event, event.get("message"), event.get("response")):
            self._served.update(_served_fields(source))
        message = event.get("message")
        if isinstance(message, dict):
            if isinstance(message.get("usage"), dict):
                self._usage.update(message["usage"])
            if message.get("id"):
                self._usage_id = str(message["id"])
        for key in ("id", "responseId"):
            if event.get(key):
                self._usage_id = str(event[key])
        # Responses API: usage rides inside response.completed's ``response``.
        response = event.get("response")
        if isinstance(response, dict) and isinstance(response.get("usage"), dict):
            self._usage.update(response["usage"])
            if response.get("id"):
                self._usage_id = str(response["id"])

    def meter(self) -> None:
        """Record the accumulated usage once the stream is done. Best-effort."""
        if not self._usage or getattr(self, "_metered", False):
            return
        self._metered = True
        if self.session_id in self.screen.hooked:
            return      # the hooks count it from the agent's own transcript
        try:
            import uuid
            from prismor.runtime.token_usage import record_llm_usage
            served = getattr(self, "_served", {})
            cost = record_llm_usage(
                workspace=self.screen.workspace,
                session_id=self.session_id,
                agent=PROXY_AGENT,
                agent_name=self.screen.agent_name,
                model=_billed_model(self.model, served.get("model")),
                usage=self._usage,
                service_tier=served.get("service_tier", ""),
                message_id=self._usage_id or str(uuid.uuid4()),
                subject=_subject_id(self.subject),
                latency_ms=(int(1000 * (time.monotonic() - self.t0))
                            if getattr(self, "t0", None) is not None else None),
            )
            if cost and self.on_cost:
                self.on_cost(cost)
        except Exception:
            pass

    # -- internals -------------------------------------------------------

    def _feed(self, chunk: bytes) -> bytes:
        self._fed_text = False
        out = self._feed_frame(chunk)
        if not self._fed_text and self._carry.buf:
            out = self._flush_text() + out
        return self._rewrap(out)

    def _rewrap(self, out: bytes) -> bytes:
        """Put CloudCode's envelope back on every frame this screen emits.

        Frames are judged unwrapped (so one Gemini code path serves both), and
        refusals and released text tails are built bare; agy only parses the
        enveloped shape.
        """
        if self._envelope is None or not out:
            return out
        frames = []
        for frame in out.split(b"\n\n"):
            payload = _sse_payload(frame) if frame.strip() else None
            if (payload is not None and _cloudcode_response(payload) is None
                    and not payload.get("error")):
                frame = _sse_reframe(frame, {"response": payload, **self._envelope}).rstrip(b"\n")
            if frame.strip():
                frames.append(frame)
        return b"\n\n".join(frames) + b"\n\n" if frames else b""

    def _feed_frame(self, chunk: bytes) -> bytes:
        event = _sse_payload(chunk)
        if event is None:
            event = _loads_object(chunk)        # a JSON body with no ``data:`` in front
        if event is None:
            if self._holding:
                return b""
            # Comments, blank data and [DONE] go on. Anything with an object in
            # it could be a call written in a way only the client can read.
            if any(b"{" in line for line in chunk.splitlines() if not line.startswith(b":")):
                raise ValueError("a frame that is not one JSON object")
            return chunk
        inner = _cloudcode_response(event) if self.provider == "google" else None
        if inner is not None:
            # agy / Gemini CLI on a Google login: judge the Gemini response inside.
            self._envelope = {k: v for k, v in event.items() if k != "response"}
            chunk, event = _sse_reframe(chunk, inner), inner

        self._capture_usage(event)
        if str(event.get("type") or "").startswith("response."):
            self._responses = True
        cut = self._check_spend(event)
        if cut is not None:
            return cut
        if self.strip_usage and event.get("usage") and not event.get("choices"):
            return b""  # usage-only chunk the client never asked for

        if event.get("error"):
            # Anthropic's `event: error`, and OpenAI/Gemini in-stream errors.
            # Provider error text can echo request content, so mask it. Some
            # providers send ``"error": null``, or an error beside the choices:
            # a frame that also holds a piece of the reply is still judged.
            reply = any(event.get(k) and isinstance(event[k], (dict, list)) for k in _REPLY_KEYS)
            shown = {"error": event["error"]} if reply else event
            _mask_in_place(shown, self.screen.redact)
            event.update(shown)
            chunk = _sse_reframe(chunk, event)
            if not reply:
                return chunk

        shape = _frame_shape(event)
        foreign = shape not in (None, self.provider)
        gemini = "google" in (shape, self.provider)
        if shape is None or (foreign and gemini) or event.get("type") == "message_start":
            if _names_call(event) and not _response_calls(self.provider, event):
                raise ValueError("a tool call in a shape this proxy does not read")
        if foreign and not gemini:
            # Bedrock's /invoke streams in the shape of the model behind it. A
            # reply that changes shape midway would release one held as the other.
            if self._shaped:
                raise ValueError("the reply changed shape midway")
            self.provider = shape
        self._shaped = self._shaped or shape is not None

        if self.provider == "anthropic":
            return self._feed_anthropic(chunk, event)
        if self.provider == "google":
            return self._feed_google(chunk, event)
        return self._feed_openai(chunk, event)

    def _judge_whole(self, chunk: bytes, event: Dict[str, Any],
                     skip: Tuple[int, ...] = ()) -> bytes:
        """Judge the calls a frame carries complete, and clean the text beside them.

        One frame can carry several calls and text: only the denied ones are
        replaced, as the buffered path does, and the rest and the usage stay.
        ``skip`` holds the ids of call objects that are fragments.
        """
        calls = [c for c in _response_calls(self.provider, event) if id(c[0]) not in skip]
        blocked: Dict[Any, str] = {}
        for call, tool_name, arguments in calls:
            reason = self._verdict(tool_name, arguments)
            if reason is not None:
                blocked[id(call)] = reason
                self.blocked.append(reason)
            elif self.fills and self.fills(call, tool_name, arguments):
                chunk = _sse_reframe(chunk, event)
        if blocked:
            _strip_blocked_calls(self.provider, event, blocked)
            chunk = _sse_reframe(chunk, event)
        if self.provider == "google":
            return _rewrite_text_delta(chunk, event, self._clean)
        if calls:
            for node, key in _reply_text_slots(self.provider, event):
                cleaned = self._clean(node[key])
                if cleaned != node[key]:
                    node[key] = cleaned
                    chunk = _sse_reframe(chunk, event)
        return chunk

    def _feed_google(self, chunk: bytes, event: Dict[str, Any]) -> bytes:
        """Gemini emits a whole ``functionCall`` part in one SSE frame, unless the
        request set ``streamFunctionCallArguments``.

        A whole call needs no buffer: judge the frame before forwarding it, and
        swap each denied call in it for a refusal. Fragments are held until the
        call they belong to ends (:class:`_GeminiCall`).
        """
        for name, arguments in _provider_run_calls("google", event):
            self._note_provider_run(name, arguments)
        fragments = self._gather_fragments(event)
        if not fragments and not self._holding and not _response_calls("google", event):
            # Thought summaries are parts flagged ``thought``: release a held
            # thought tail as a thought part before answer text, or it lands
            # in the answer and the client shows thinking as the reply.
            kind = "thought" if any(
                (part or {}).get("thought") for c in event.get("candidates") or []
                for part in ((c or {}).get("content") or {}).get("parts") or []) else "text"
            lead = self._flush_text() if kind != self._text_key else b""
            self._text_key = kind
            if any((c or {}).get("finishReason") for c in event.get("candidates") or []):
                # The last frame: nothing follows it to carry the tail.
                self._fed_text = True
                return lead + _rewrite_text_delta(
                    chunk, event, lambda t: self._carry.feed(t) + self._carry.flush(), always=True)
            return lead + self._text(chunk, event)
        chunk = self._judge_whole(chunk, event, fragments)
        if not fragments and not self._holding:
            return chunk
        self._pending.append(chunk)
        self._held.append((chunk, event))
        self._holding = bool(self._partial)
        return b"" if self._holding else self._judge_fragments()

    def _gather_fragments(self, event: Dict[str, Any]) -> Tuple[int, ...]:
        """Add this frame's call fragments to their calls; the ids of those parts."""
        found: List[int] = []
        for n, candidate in enumerate(event.get("candidates") or []):
            candidate = candidate or {}
            key, content = candidate.get("index", n), candidate.get("content") or {}
            for part in content.get("parts") or []:
                call = part.get("functionCall") if isinstance(part, dict) else None
                if not isinstance(call, dict):
                    continue
                current = self._partial.get(key)
                if current is not None and not current.continues(call):
                    current.broken = True       # another call began before this one ended
                    self._whole.append(self._partial.pop(key))
                    current = None
                if current is not None:
                    current.add(call)
                elif call.get("willContinue") or call.get("partialArgs"):
                    current = self._partial[key] = _GeminiCall(call)
                else:
                    continue                    # a whole call
                found.append(id(call))
                current.spots.append((content, part))
                if not call.get("willContinue"):
                    self._whole.append(self._partial.pop(key))
            if candidate.get("finishReason") and key in self._partial:
                self._whole.append(self._partial.pop(key))
        return tuple(found)

    def _judge_fragments(self) -> bytes:
        """Every held call has ended: release the frames, less the denied calls."""
        whole, self._whole = self._whole, []
        held, self._held = self._held, []
        out, self._pending = b"".join(self._pending), []
        changed = False
        for call in whole:
            reason = self._verdict(call.name, call.arguments())
            if reason is None and call.broken and self.screen.mode == "enforce":
                reason = ("Blocked by Prismor: streamed function arguments could not be "
                          "put together to be screened (fail-closed)")
                sys.stderr.write(f"[prismor-proxy] {reason} (tool={call.name})\n")
            if reason is None:
                filled = {**call.spots[0][1]["functionCall"], "name": call.name, "args": call.arguments()}
                if not (self.fills and not call.broken
                        and self.fills(filled, call.name, filled["args"])):
                    continue
                # One whole call where the fragments began.
                for extra in ("partialArgs", "willContinue"):
                    filled.pop(extra, None)
                signed = [p["thoughtSignature"] for _, p in call.spots if p.get("thoughtSignature")]
                new = {**call.spots[0][1], "functionCall": filled,
                       **({"thoughtSignature": signed[0]} if signed else {})}
            else:
                self.blocked.append(reason)
                new = {"text": reason}
            changed = True
            for n, (content, part) in enumerate(call.spots):
                at = next(i for i, p in enumerate(content["parts"]) if p is part)
                content["parts"][at:at + 1] = [] if n else [new]
        return b"".join(_sse_reframe(c, e) for c, e in held) if changed else out

    def _feed_anthropic(self, chunk: bytes, event: Dict[str, Any]) -> bytes:
        etype = event.get("type")
        if not str(etype or "").startswith(_ANTHROPIC_EVENTS):
            chunk = self._judge_whole(chunk, event)     # a whole reply in one frame
        if etype == "content_block_start":
            block = event.get("content_block") or {}
            if block.get("type") == "tool_use":
                self._holding = True
                self._tool_name = str(block.get("name") or "")
                self._tool_id = str(block.get("id") or "")
                self._tool_json = []
                start_input = block.get("input")
                self._tool_start_input = start_input if isinstance(start_input, dict) else {}
                # The refusal has to be emitted at the SAME index as the block
                # it replaces: a client tracking content blocks by index will
                # mis-assemble the turn if a second block opens at index 0.
                self._tool_index = int(event.get("index") or 0)
                self._pending = [chunk]
                return b""
            if block.get("type") in ("server_tool_use", "mcp_tool_use"):
                self._server_tool = (_server_tool_name(block), [])
            return chunk

        if self._server_tool is not None:
            if etype == "content_block_delta":
                self._server_tool[1].append(str((event.get("delta") or {}).get("partial_json") or ""))
            elif etype == "content_block_stop":
                (name, parts), self._server_tool = self._server_tool, None
                self._note_provider_run(name, _loads("".join(parts) or "{}"))

        if not self._holding:
            delta = event.get("delta") or {}
            if etype == "content_block_delta" and ("text" in delta or "thinking" in delta):
                # Thinking streams in ~10-char deltas: it needs the carry too.
                self._text_index = int(event.get("index") or 0)
                self._text_key = "text" if "text" in delta else "thinking"
                return self._text(chunk, event)
            if etype == "content_block_delta":
                return _rewrite_text_delta(chunk, event, self.screen.redact)
            delta = event.get("delta") or {}
            if (etype == "message_delta" and self.blocked and not self._released
                    and delta.get("stop_reason") == "tool_use"):
                # Every tool call this turn was denied. Leaving "tool_use"
                # makes the client wait for a call that is not there: Claude
                # Code retries, fails "tool call could not be parsed", and
                # ends the session instead of reading the refusal.
                delta["stop_reason"] = "end_turn"
                return _sse_reframe(chunk, event)
            return chunk

        self._pending.append(chunk)
        if etype == "content_block_delta":
            delta = event.get("delta") or {}
            if delta.get("type") == "input_json_delta":
                self._tool_json.append(str(delta.get("partial_json") or ""))
            return b""
        if etype == "content_block_stop":
            return self._judge()
        return b""

    def _feed_openai(self, chunk: bytes, event: Dict[str, Any]) -> bytes:
        if str(event.get("type") or "").startswith("response."):
            return self._feed_responses(chunk, event)
        if not self._chunk_meta and event.get("id"):
            self._chunk_meta = {k: event[k] for k in
                                ("id", "object", "created", "model", "system_fingerprint")
                                if k in event}
        choices = event.get("choices") or []
        if len(choices) > 1:
            # Everything below reads choices[0]; a tool call in choices[1] of a
            # combined (n>1) chunk would pass unscreened. Feed them one by one.
            return b"".join(
                self._feed_openai(_sse_reframe(chunk, one), one)
                for one in ({**event, "choices": [c]} for c in choices))
        index = (choices[0] or {}).get("index") if choices else None
        if isinstance(index, int) and index > 0 and self._choices is not None:
            child = self._choices.get(index)
            if child is None:
                child = self._choices[index] = StreamScreen(
                    self.screen, self.provider, self.model, self.subject,
                    self.session_id, spoken=self.spoken, thread=self.thread,
                    track_spend=False)
                child._choices = None            # it screens this one choice itself
                child.fills = self.fills
            seen = len(child.blocked)
            out = _with_choice_index(child._feed(chunk), index)
            self.blocked.extend(child.blocked[seen:])
            return out
        # Some servers stream ``message`` where others send ``delta``.
        seen = len(self.blocked)
        chunk = self._judge_whole(chunk, event)
        if _response_calls(self.provider, event):
            self._released = True
        elif len(self.blocked) > seen and not self._released:
            self._finish_override = "stop"      # no call is left for a later finish_reason
        delta = (choices[0] if choices else {}).get("delta") or {}
        finish = (choices[0] if choices else {}).get("finish_reason")
        if (finish and not self._holding and self._finish_override
                and finish != self._finish_override
                and not (delta.get("tool_calls") or delta.get("function_call"))):
            choice = {**choices[0], "finish_reason": self._finish_override}
            if "native_finish_reason" in choice:
                choice["native_finish_reason"] = self._finish_override
            event = {**event, "choices": [choice]}
            chunk, finish = _sse_reframe(chunk, event), self._finish_override

        legacy = delta.get("function_call")
        is_legacy = isinstance(legacy, dict) and (legacy.get("name") or legacy.get("arguments"))
        if is_legacy:
            # -1: never the index of a call in ``tool_calls`` beside it.
            slot = self._calls.setdefault(-1, {"id": "", "name": "", "args": []})
            if legacy.get("name"):
                slot["name"] = str(legacy["name"])
            if legacy.get("arguments"):
                slot["args"].append(str(legacy["arguments"]))
        if is_legacy or delta.get("tool_calls"):
            self._holding = True
            self._pending.append(chunk)
            for call in delta.get("tool_calls") or []:
                call = call or {}
                slot = self._calls.setdefault(int(call.get("index") or 0),
                                              {"id": "", "name": "", "args": []})
                custom = call.get("custom")
                if isinstance(custom, dict):
                    slot["custom"] = True
                    fn = {"name": custom.get("name"), "arguments": custom.get("input")}
                else:
                    fn = call.get("function") or {}
                if call.get("id"):
                    slot["id"] = str(call["id"])
                if fn.get("name"):
                    slot["name"] = str(fn["name"])
                if fn.get("arguments"):
                    slot["args"].append(str(fn["arguments"]))
            # Some servers send a call and its finish_reason in one chunk.
            return self._judge_openai() if finish else b""
        if self._holding and finish:
            self._pending.append(chunk)
            return self._judge_openai()
        if self._holding:
            self._pending.append(chunk)
            return b""
        if delta.get("content") and not finish:
            return self._text(chunk, event)
        if delta.get("content"):
            return _rewrite_text_delta(chunk, event, self._clean)
        if choices and isinstance((choices[0] or {}).get("text"), str):
            # /v1/completions. ponytail: masked per chunk, without the held tail.
            choices[0]["text"] = self._clean(choices[0]["text"])
            return _sse_reframe(chunk, event)
        return chunk

    def _feed_responses(self, chunk: bytes, event: Dict[str, Any]) -> bytes:
        """OpenAI Responses API (``/v1/responses``): typed ``response.*`` events.

        A function_call is its own output item, streamed sequentially:
        ``output_item.added`` -> ``function_call_arguments.delta``* ->
        ``.done`` -> ``output_item.done``. Hold the whole item and judge it
        at ``output_item.done``. Every other frame is masked whole, which
        covers text deltas, the ``.done`` recaps and the final
        ``response.completed`` (which also repeats any denied call, so it
        is stripped the way the buffered path strips a whole body).
        """
        etype = event.get("type")
        self._responses = True
        item = event.get("item") if isinstance(event.get("item"), dict) else {}
        call = _response_item_call(item)
        is_call = call is not None
        # A call whose ``added`` frame never came is judged at ``done`` all the same.
        starts = (etype == "response.output_item.added"
                  or (etype == "response.output_item.done" and not self._holding))
        if starts and is_call:
            self._holding = True
            self._tool_name = call[0]
            self._tool_json = []
            self._tool_start_input = {}
            self._tool_index = int(event.get("output_index") or 0)
            self._pending = []
        if self._holding:
            self._pending.append(chunk)
            if etype == "response.function_call_arguments.delta":
                self._tool_json.append(str(event.get("delta") or ""))
            elif etype == "response.output_item.done" and is_call:
                if item.get("type") in ("function_call", "tool_call"):
                    if item.get("arguments"):   # the full arguments, authoritative
                        self._tool_json = [str(item["arguments"])]
                    arguments = _loads("".join(self._tool_json) or "{}")
                else:
                    # custom_tool_call / local_shell_call: the done item is whole.
                    # An empty done.input still has the patch in the held deltas.
                    self._tool_name = call[0] or self._tool_name
                    arguments = call[1]
                    if arguments in ({"input": ""}, {"command": ""}, {}, None, ""):
                        arguments = {
                            "input": b"".join(self._pending).decode("utf-8", "replace")
                        }
                reason = self._verdict(self._tool_name, arguments)
                frames, self._pending = self._pending, []
                held = b"".join(frames)
                self._holding = False
                if reason is None:
                    self.screen.note_tool_call(
                        self.session_id, item.get("call_id") or item.get("id"), self._tool_name)
                    if self.fills and self.fills(item, self._tool_name, arguments):
                        return _refill_responses(frames, item)
                    return held
                self.blocked.append(reason)
                for item_id in (item.get("id"), item.get("call_id")):
                    if item_id:
                        self._denied[f"item:{item_id}"] = reason
                self._denied[self._tool_name] = reason   # for a recap item with no id
                return _responses_refusal_frames(reason, self._tool_index, event.get("sequence_number"))
            return b""

        if etype == "response.output_text.delta" and isinstance(event.get("delta"), str):
            self._fed_text = True
            self._text_template = {k: v for k, v in event.items() if k != "delta"}
            event["delta"] = self._carry.feed(event["delta"])
            return _sse_reframe(chunk, event)
        before = json.dumps(event)
        response = event.get("response")
        if self._denied and isinstance(response, dict):
            _strip_blocked_calls("openai", response, self._denied)
        if self.fills and isinstance(response, dict):   # the recap repeats every call
            for repeated, name, arguments in _response_calls("openai", response):
                self.fills(repeated, name, arguments)
        if etype == "response.output_item.done" and _provider_run(item):
            self._note_provider_run(*_provider_item_call(item))
        _mask_in_place(event, self.screen.redact)
        # The recaps repeat the whole text the deltas carried.
        slots = list(_reply_text_slots("openai", {
            "output": [item, {"type": "message", "content": [event.get("part")]}]
            + ((response or {}).get("output") or [] if isinstance(response, dict) else [])}))
        if etype == "response.output_text.done" and isinstance(event.get("text"), str):
            slots.append((event, "text"))
        for node, key in slots:
            node[key] = self.screen.strip_images(node[key], self.subject,
                                                 self.session_id, self.thread)
        return chunk if json.dumps(event) == before else _sse_reframe(chunk, event)

    def _verdict(self, tool_name: str, arguments: Any) -> Optional[str]:
        """The refusal that should replace this call, or None to release it."""
        from prismor.runtime.mirror import code_mode_calls
        for name, args in code_mode_calls(tool_name, arguments):
            reason = self._verdict_one(name, args)
            if reason is not None:
                return reason
        return None

    def _verdict_one(self, tool_name: str, arguments: Any) -> Optional[str]:
        if self.cc_class == "auxiliary":
            # Claude Code throws a background reply's tool call away. Judging
            # it would log a shell event for a call that never runs and could
            # taint the session, so refuse it without an event.
            return AUX_REFUSAL
        event = self.screen.tool_event(tool_name, arguments,
                                       self.provider, self.model, self.subject,
                                       session_id=self.session_id, thread=self.thread,
                                       antigravity=self._envelope is not None)
        try:
            decision = self.screen.evaluate(event, self.subject)
        except Exception:
            # enforce-mode engine failure: the call never ships.
            reason = "Blocked by Prismor: policy evaluation failed (fail-closed)"
            sys.stderr.write(f"[prismor-proxy] {reason} (tool={tool_name})\n")
            return reason
        self.screen.log(decision, tool_name)
        blocking = self.screen.blocking(decision)
        if blocking is None:
            return self.screen.mask_write_refusal(tool_name, arguments, self.session_id)
        # Logged here, with the rule, even when the caller hears the spoken line.
        sys.stderr.write(f"[prismor-proxy] {refusal_reason(blocking)} (tool={tool_name})\n")
        return refusal_reason(blocking, self.spoken)

    def _judge_openai(self) -> bytes:
        """Judge each held chat/completions call; drop only the denied ones."""
        calls, self._calls = self._calls, {}
        frames, self._pending = self._pending, []
        held = b"".join(frames)
        self._holding = False
        kept, refusals = [], []
        filled: Dict[int, str] = {}
        for index in sorted(calls):
            call = calls[index]
            text = "".join(call["args"])
            reason = self._verdict(
                call["name"], {"input": text} if call.get("custom") else _loads(text or "{}"))
            if reason is None:
                kept.append(call)
                shown = ({"custom": {"input": text}} if call.get("custom") else
                         {"function": {"arguments": text}})
                if self.fills and self.fills(shown, call["name"], {"input": text}
                                             if call.get("custom") else _loads(text or "{}")):
                    filled[index] = (shown.get("custom") or {}).get("input") or shown["function"]["arguments"]
                    call["args"] = [filled[index]]
                continue
            refusals.append(reason)
            self.blocked.append(reason)
        first, sent = self._next_call, self._released
        self._released = sent or bool(kept)
        if not refusals:
            self._finish_override = None
            self._next_call = max(calls, default=-1) + 1
            return _refill_chat(frames, filled) if filled else held
        self._next_call = first + len(kept)
        # A call released from an earlier chunk of this turn still has to run.
        finish = self._finish_override = "tool_calls" if self._released else "stop"
        delta: Dict[str, Any] = {"role": "assistant", "content": "\n".join(refusals)}
        if kept:
            # Re-emit the allowed calls whole, renumbered so a client
            # assembling by index doesn't leave a gap where the denied one was.
            delta["tool_calls"] = [
                {"index": i, "id": c["id"], "type": "custom",
                 "custom": {"name": c["name"], "input": "".join(c["args"])}}
                if c.get("custom") else
                {"index": i, "id": c["id"], "type": "function",
                 "function": {"name": c["name"], "arguments": "".join(c["args"])}}
                for i, c in enumerate(kept, first)]
        frames = [{**self._chunk_meta,
                   "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
                  {**self._chunk_meta,
                   "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]}]
        return b"".join(f"data: {json.dumps(f)}\n\n".encode() for f in frames)

    def _judge(self) -> bytes:
        """Evaluate the completed tool call; release it or replace it."""
        raw = "".join(self._tool_json)
        arguments = _loads(raw) if raw else self._tool_start_input
        reason = self._verdict(self._tool_name, arguments)
        frames, self._pending = self._pending, []
        held = b"".join(frames)
        self._holding = False
        if reason is None:
            self._released = True
            self.screen.note_tool_call(self.session_id, self._tool_id, self._tool_name)
            block = {"type": "tool_use", "input": arguments}
            if self.fills and self.fills(block, self._tool_name, arguments):
                return _refill_anthropic(frames, block["input"])
            return held
        if self.cc_class == "main" and self.provider == "anthropic":
            # Not appended to self.blocked: the turn keeps stop_reason tool_use.
            self.screen.note_tool_call(
                self.session_id, self._tool_id,
                _blocked_tool_block(self._tool_id, self._tool_name, reason)["name"])
            return _blocked_tool_frames(self._tool_id, self._tool_name, reason,
                                        self._tool_index)
        self.blocked.append(reason)
        return _sse_text_frames(self.provider, reason, self._tool_index)


#: Stream-event types only Anthropic's dialect has.
_ANTHROPIC_EVENTS = ("content_block_", "message_")
#: Where the reply, or a piece of it, sits in a stream frame.
_REPLY_KEYS = ("choices", "candidates", "content", "content_block", "delta", "item", "output",
               "message", "response")


def _frame_shape(event: Dict[str, Any]) -> Optional[str]:
    """The dialect a stream frame is written in, or None when it does not say."""
    kind = str(event.get("type") or "")
    if "candidates" in event:
        return "google"
    if isinstance(event.get("choices"), list) or kind.startswith("response."):
        return "openai"
    return "anthropic" if kind.startswith(_ANTHROPIC_EVENTS) else None


def _names_call(node: Any) -> bool:
    """True when something under ``node`` is named like a tool call. Not in
    Cohere's ``chat_history``, which repeats calls of earlier turns."""
    if isinstance(node, list):
        return any(_names_call(v) for v in node)
    return isinstance(node, dict) and (node.get("type") == "tool_use" or any(
        (v and isinstance(v, (dict, list))
         and k in ("tool_calls", "function_call", "functionCall", "toolUse", "tool_use"))
        or _names_call(v) for k, v in node.items() if k != "chat_history"))


def _sse_data_frames(chunk: bytes) -> List[bytes]:
    """One frame per ``data:`` line when a chunk carries more than one.

    A normal SSE frame is ``event:`` then a single ``data:``. Splitting those
    apart drops the event name. Only a second ``data:`` line is a second object.
    """
    lines = chunk.split(b"\n")
    indexes = [i for i, line in enumerate(lines) if line.startswith(b"data:")]
    if len(indexes) <= 1:
        return [chunk]
    whole = _loads_object(b"\n".join(lines[i][5:] for i in indexes))
    if whole is not None:       # one object written over several lines, as SSE allows
        return [_sse_reframe(chunk, whole)]
    frames: List[bytes] = []
    for n, idx in enumerate(indexes):
        end = indexes[n + 1] if n + 1 < len(indexes) else len(lines)
        start = 0 if n == 0 else idx
        frames.append(b"\n".join(lines[start:end]))
    return frames


def _sse_payload(chunk: bytes) -> Optional[Dict[str, Any]]:
    """The JSON object on a ``data:`` line, or None for anything else."""
    for line in chunk.split(b"\n"):
        if line.startswith(b"data:"):
            raw = line[5:].strip()
            if not raw or raw == b"[DONE]":
                return None
            try:
                parsed = json.loads(raw)
            except Exception:
                return None
            return parsed if isinstance(parsed, dict) else None
    return None


def _rewrite_text_delta(chunk: bytes, event: Dict[str, Any],
                        redact: Callable[[str], str], always: bool = False) -> bytes:
    """Re-emit a text delta with its text redacted, or unchanged if nothing changed.

    ``always`` re-emits even when nothing changed: a carrying redactor returns
    a different slice of the text, not the same one."""
    if "delta" in event and isinstance(event["delta"], dict) and (
            "text" in event["delta"] or "thinking" in event["delta"]):
        # Anthropic thinking deltas are model output like any text. Masking one
        # invalidates its signature; the outbound mask would anyway, next turn.
        key = "text" if "text" in event["delta"] else "thinking"
        original = str(event["delta"].get(key) or "")
        masked = redact(original)
        if masked == original and not always:
            return chunk
        event["delta"][key] = masked
    elif event.get("choices"):
        delta = (event["choices"][0] or {}).get("delta") or {}
        original = str(delta.get("content") or "")
        masked = redact(original)
        if masked == original and not always:
            return chunk
        delta["content"] = masked
    elif event.get("candidates"):
        changed = False
        for candidate in event["candidates"]:
            for part in ((candidate or {}).get("content") or {}).get("parts") or []:
                if not isinstance(part, dict) or not isinstance(part.get("text"), str):
                    continue
                masked = redact(part["text"])
                if masked != part["text"] or always:
                    part["text"], changed = masked, True
        if not changed:
            return chunk
    else:
        return chunk
    return _sse_reframe(chunk, event)


def _with_choice_index(sse: bytes, index: int) -> bytes:
    """Frames a per-choice screen emitted, stamped with the choice they belong to
    (its synthesized refusals and carried text are written as choice 0)."""
    if not sse or index == 0:
        return sse
    out = b""
    for frame in sse.split(b"\n\n"):
        event = _sse_payload(frame)
        if event is not None and event.get("choices"):
            for choice in event["choices"]:
                choice["index"] = index
            frame = _sse_reframe(frame, event)[:-2]
        if frame:
            out += frame + b"\n\n"
    return out


def _mask_sse(body: bytes, redact: Callable[[str], str]) -> bytes:
    """A whole SSE body with every event's strings masked."""
    out = []
    for frame in body.split(b"\n\n"):
        event = _sse_payload(frame)
        if event is None:
            out.append(frame)
            continue
        _mask_in_place(event, redact)
        out.append(_sse_reframe(frame, event)[:-2])
    return b"\n\n".join(out)


def _sse_reframe(chunk: bytes, event: Dict[str, Any]) -> bytes:
    """``event`` re-serialized, keeping the original frame's ``event:`` line."""
    name = b""
    for line in chunk.split(b"\n"):
        if line.startswith(b"event:"):
            name = line + b"\n"
            break
    return name + b"data: " + json.dumps(event).encode() + b"\n\n"


def _refill(held: List[bytes], edit: Callable[[Dict[str, Any]], None]) -> bytes:
    """Held frames with ``edit`` applied to each event: same frames, ids and order."""
    out = b""
    for frame in held:
        event = _sse_payload(frame)
        if event is not None:
            edit(event)
            frame = _sse_reframe(frame, event)
        out += frame
    return out


def _once(text: str) -> Callable[[], str]:
    """``text`` the first time, then "": the first fragment carries it all."""
    left = [text]
    return lambda: left.pop() if left else ""


def _refill_anthropic(held: List[bytes], arguments: Dict[str, Any]) -> bytes:
    events = [_sse_payload(f) or {} for f in held]
    if not any((e.get("delta") or {}).get("type") == "input_json_delta" for e in events):
        def whole(event: Dict[str, Any]) -> None:       # the block arrived with its input
            if event.get("type") == "content_block_start":
                event["content_block"]["input"] = arguments
        return _refill(held, whole)
    text = _once(dumps(arguments))

    def edit(event: Dict[str, Any]) -> None:
        if (event.get("delta") or {}).get("type") == "input_json_delta":
            event["delta"]["partial_json"] = text()
    return _refill(held, edit)


def _refill_chat(held: List[bytes], filled: Dict[int, str]) -> bytes:
    """``filled``: tool index (-1: the legacy ``function_call``) -> new arguments."""
    text = {index: _once(value) for index, value in filled.items()}

    def edit(event: Dict[str, Any]) -> None:
        for choice in event.get("choices") or []:
            delta = (choice or {}).get("delta") or {}
            holders = [(int(c.get("index") or 0), c.get("custom") or c.get("function"))
                       for c in delta.get("tool_calls") or [] if c]
            for index, holder in [*holders, (-1, delta.get("function_call"))]:
                for key in ("arguments", "input"):
                    if index in text and isinstance(holder, dict) and holder.get(key):
                        holder[key] = text[index]()
    return _refill(held, edit)


def _refill_responses(held: List[bytes], item: Dict[str, Any]) -> bytes:
    """``item``: the finished call with its new arguments."""
    value = item.get("arguments") if isinstance(item.get("arguments"), str) else item.get("input")
    text = _once(value if isinstance(value, str) else "")

    def edit(event: Dict[str, Any]) -> None:
        kind = str(event.get("type") or "")
        if kind == "response.output_item.done":
            event["item"] = item
        elif kind.endswith(".delta") and isinstance(event.get("delta"), str):
            event["delta"] = text()
        elif kind.endswith(".done"):
            for key in ("arguments", "input"):
                if isinstance(event.get(key), str):
                    event[key] = value
    return _refill(held, edit)


def _responses_refusal_frames(message: str, index: int, sequence: Optional[int] = None) -> bytes:
    """A refusal as a Responses API message item at the denied call's index.

    The full item lifecycle, because the SDK's stream accumulator indexes
    ``content[content_index]`` and drops a text delta whose part never opened.
    ``sequence`` is the number of the event these replace: strict clients (Grok
    Build) reject an event without one. They share it, so the provider's own
    numbers, which a dropped stream is resumed by, stay as they were.
    """
    item_id = f"msg_prismor_{index}"
    part = {"type": "output_text", "text": message, "annotations": []}
    item = {"id": item_id, "type": "message", "role": "assistant", "status": "completed",
            "content": [part]}
    at = {"item_id": item_id, "output_index": index, "content_index": 0}
    frames = [
        {"type": "response.output_item.added", "output_index": index,
         "item": {**item, "status": "in_progress", "content": []}},
        {"type": "response.content_part.added", **at, "part": {**part, "text": ""}},
        {"type": "response.output_text.delta", **at, "delta": message},
        {"type": "response.output_text.done", **at, "text": message},
        {"type": "response.content_part.done", **at, "part": part},
        {"type": "response.output_item.done", "output_index": index, "item": item},
    ]
    if sequence is not None:
        frames = [{**f, "sequence_number": sequence} for f in frames]
    return b"".join(f"event: {f['type']}\ndata: {json.dumps(f)}\n\n".encode()
                    for f in frames)


def _spoken_response(model: str, message: str, streaming: bool) -> bytes:
    """A whole Responses API answer that says ``message``, buffered or as SSE."""
    item = {"id": "msg_prismor_0", "type": "message", "role": "assistant", "status": "completed",
            "content": [{"type": "output_text", "text": message, "annotations": []}]}
    response = {
        "id": f"resp_prismor_{int(time.time() * 1000)}", "object": "response",
        "created_at": int(time.time()), "model": model or "prismor", "status": "completed",
        "output": [item], "parallel_tool_calls": False, "tool_choice": "none", "tools": [],
        # Nothing reached a model. SDKs require the block all the same.
        "usage": {"input_tokens": 0, "input_tokens_details": {"cached_tokens": 0},
                  "output_tokens": 0, "output_tokens_details": {"reasoning_tokens": 0},
                  "total_tokens": 0},
    }
    if not streaming:
        return json.dumps(response).encode()

    def frame(kind: str, value: Dict[str, Any], sequence: int) -> bytes:
        event = {"type": kind, "response": value, "sequence_number": sequence}
        return f"event: {kind}\ndata: {json.dumps(event)}\n\n".encode()

    return (frame("response.created", {**response, "status": "in_progress", "output": []}, 0)
            + _responses_refusal_frames(message, 0, 1)
            + frame("response.completed", response, 2))


def _blocked_tool_block(tool_id: str, tool_name: str, reason: str) -> Dict[str, Any]:
    """A denied Claude Code call, renamed to BLOCKED_TOOL with the reason as input.

    Replacing the call with refusal text ends the turn, so the refusal becomes
    the agent's last word: a subagent's report to its parent is then only the
    refusal, and what it found before is lost. Claude Code answers a call to a
    tool it does not have with an error tool_result and the model carries on,
    as after a hook denial. The original input never reaches the client, so
    nothing runs.
    """
    # Claude Code's error names the tool ("No such tool available: X") and the
    # model reads that more readily than its own call's input, so the name
    # says who refused and under which rule. Tool names: [A-Za-z0-9_-]{1,64}.
    rule = re.match(r"Blocked by Prismor \[([^\]]+)\]", reason)
    name = BLOCKED_TOOL
    if rule:
        name = (name + "__" + re.sub(r"[^A-Za-z0-9_-]", "-", rule.group(1)))[:64]
    return {"type": "tool_use", "id": tool_id, "name": name,
            "input": {"blocked_tool": tool_name, "reason": reason,
                      "note": "Prismor policy refused this call; it did not run."}}


def _blocked_tool_frames(tool_id: str, tool_name: str, reason: str, index: int) -> bytes:
    """_blocked_tool_block as the stream events of one content block at ``index``."""
    block = _blocked_tool_block(tool_id, tool_name, reason)
    frames = [
        ("content_block_start", {"type": "content_block_start", "index": index,
                                 "content_block": {**block, "input": {}}}),
        ("content_block_delta", {"type": "content_block_delta", "index": index,
                                 "delta": {"type": "input_json_delta",
                                           "partial_json": json.dumps(block["input"])}}),
        ("content_block_stop", {"type": "content_block_stop", "index": index}),
    ]
    return b"".join(f"event: {name}\ndata: {json.dumps(payload)}\n\n".encode()
                    for name, payload in frames)


def _sse_text_frames(provider: str, message: str, index: int = 0) -> bytes:
    """A refusal rendered as stream events the client already knows how to read.

    ``index`` is the content-block index of the tool call being replaced, not a
    fresh one: the client assembles the turn by index, so opening a second
    block at 0 after 0 has already closed corrupts it.
    """
    if provider == "anthropic":
        frames = [
            ("content_block_start", {"type": "content_block_start", "index": index,
                                     "content_block": {"type": "text", "text": ""}}),
            ("content_block_delta", {"type": "content_block_delta", "index": index,
                                     "delta": {"type": "text_delta", "text": message}}),
            ("content_block_stop", {"type": "content_block_stop", "index": index}),
        ]
        return b"".join(
            f"event: {name}\ndata: {json.dumps(payload)}\n\n".encode()
            for name, payload in frames)
    if provider == "google":
        payload = {"candidates": [{"index": 0, "finishReason": "STOP",
                                   "content": {"role": "model",
                                               "parts": [{"text": message}]}}]}
        return f"data: {json.dumps(payload)}\n\n".encode()
    payload = {"choices": [{"index": 0, "delta": {"content": message},
                            "finish_reason": "stop"}]}
    return f"data: {json.dumps(payload)}\n\n".encode()


_INPUT_COUNTS = ("input_tokens", "prompt_tokens", "promptTokenCount")
_OUTPUT_COUNTS = ("output_tokens", "completion_tokens", "candidatesTokenCount")
#: Where the dialects put generated text in a delta. Named, because every small
#: frame also repeats ids, roles and types that nobody is billed for.
_REPLY_TEXT = frozenset({"text", "thinking", "partial_json", "content", "reasoning",
                         "reasoning_content", "refusal", "arguments", "input", "args"})
#: Fields that hold a file or an image, and the most one is counted as (about 1,600 tokens).
_BLOB_FIELDS = frozenset({"data", "file_data", "url", "image_url"})
_BLOB_CHARS = 6400


def _delta_chars(event: Dict[str, Any]) -> int:
    """Characters of generated text, thinking and tool arguments in one stream event.

    ponytail: a model that reasons without showing it (OpenAI) sends nothing to count."""
    def count(node: Any, name: str = "") -> int:
        if isinstance(node, str):
            return len(node) if name in _REPLY_TEXT else 0
        if name in ("args", "input") and node:          # arguments sent as an object
            return len(json.dumps(node, default=str))
        if isinstance(node, dict):
            return sum(count(v, k) for k, v in node.items()
                       if k != "reasoning_details")     # OpenRouter's second copy of ``reasoning``
        if isinstance(node, list):
            return sum(count(v, name) for v in node)
        return 0
    delta = event.get("delta")
    if isinstance(delta, str):                          # Responses API; audio is base64
        return 0 if "audio" in str(event.get("type")) else len(delta)
    candidates = event.get("candidates")
    return count(delta) + count(event.get("choices")) + sum(
        count(c.get("content")) for c in (candidates if isinstance(candidates, list) else ())
        if isinstance(c, dict))


def _request_chars(raw: bytes | Dict[str, Any]) -> int:
    """Characters of a request the model reads as text; an attached file counts as one image.

    ponytail: cached input counts at the full price, since only the provider
    knows what it had cached, and a long PDF counts as one image."""
    def count(node: Any, name: str = "") -> int:
        if isinstance(node, str):
            return min(len(node), _BLOB_CHARS) if name in _BLOB_FIELDS else len(node)
        if isinstance(node, dict):
            return sum(count(v, k) for k, v in node.items())
        if isinstance(node, list):
            return sum(count(v, name) for v in node)
        return 0
    body = raw if isinstance(raw, dict) else _loads_object(raw)
    return len(raw) if body is None else count(body)


def _estimate_cost(model: str, body: Dict[str, Any], rules: Optional[Dict[str, Any]]) -> Optional[float]:
    """Estimate a capped request without charging it or changing the screened body."""
    from prismor.runtime import budgets, pricing
    from prismor.runtime.token_usage import _CHARS_PER_TOKEN

    if isinstance(rules, dict):
        body = apply_body_rules(body.copy(), rules)
        model = str(body.get("model") or model)
    # Gemini nests the cap and the completion count, in either spelling.
    gen = body.get("generationConfig") or body.get("generation_config")
    gen = gen if isinstance(gen, dict) else {}
    caps = [body.get(k) for k in ("max_tokens", "max_completion_tokens", "max_output_tokens")]
    caps += [gen.get("maxOutputTokens"), gen.get("max_output_tokens")]
    cap = max((v for v in caps if type(v) is int and v > 0), default=0)
    if not cap:
        return None
    n = body.get("n") or gen.get("candidateCount") or gen.get("candidate_count") or 1
    tokens = {"input": -(-_request_chars(body) // _CHARS_PER_TOKEN),
              "output": cap * (n if type(n) is int and n > 0 else 1),
              "tier": "fast" if body.get("speed") == "fast" else body.get("service_tier")}
    rate = pricing.price_for(model, fetch=False) or budgets.UNKNOWN_RATE
    cost = pricing.request_cost(tokens, rate)
    if not math.isfinite(cost) or cost < 0:
        raise ValueError("invalid request price")
    return cost


def _responses_failed_frame(message: str, response_id: str, model: str,
                            event: Dict[str, Any]) -> bytes:
    """The Responses API's own terminal failure.

    Codex takes any other ending for a dropped connection and sends the request
    five more times. It also retries on an error code it does not know, so this
    uses one it treats as final."""
    payload = {"type": "response.failed", "sequence_number": event.get("sequence_number") or 0,
               "response": {"id": response_id or "resp_prismor", "object": "response",
                            "created_at": int(time.time()), "status": "failed", "model": model,
                            "error": {"code": "invalid_prompt", "message": message},
                            "incomplete_details": None, "output": [], "usage": None}}
    return f"event: response.failed\ndata: {json.dumps(payload)}\n\n".encode("utf-8")


def _sse_error_frame(provider: str, message: str, status: int = 403) -> bytes:
    """Terminal SSE error frame reusing ``error_body`` in the provider's dialect."""
    body = error_body(provider, message, status=status).decode("utf-8")
    if provider == "anthropic":
        return f"event: error\ndata: {body}\n\n".encode("utf-8")
    if provider == "google":
        return f"data: {body}\n\n".encode("utf-8")
    return f"data: {body}\n\ndata: [DONE]\n\n".encode("utf-8")


# ── HTTP surface ─────────────────────────────────────────────────────────────

def _read_chunked(rfile: Any, limit: int) -> Tuple[Optional[bytes], int]:
    """``(body, 200)`` for a chunked request body, else ``(None, 400 or 413)``."""
    body = bytearray()
    while True:
        size_text = rfile.readline(1024).split(b";", 1)[0].strip()
        if not re.fullmatch(rb"[0-9a-fA-F]+", size_text):
            return None, 400
        size = int(size_text, 16)
        if size == 0:
            break
        if len(body) + size > limit:
            return None, 413
        data = rfile.read(size)
        if len(data) != size or rfile.readline(3) not in (b"\r\n", b"\n"):
            return None, 400
        body += data
    while True:                      # trailers, up to the blank line
        line = rfile.readline(8192)
        if line in (b"\r\n", b"\n"):
            return bytes(body), 200
        if not line:
            return None, 400


class _ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class ProxyHandler(BaseHTTPRequestHandler):
    config: ProxyConfig = ProxyConfig()
    screen: Optional[Screen] = None
    #: Set by warp.py for one launch. A request carrying it may name which
    #: ``warp:<host>`` upstream it came from, so a diverted call goes back to
    #: the host the agent called (chatgpt.com, cloudcode-pa…), not the
    #: provider default. Without the token the header is ignored.
    warp_token: str = ""
    #: The upstream ``route`` named for this request, for an agent whose login only
    #: works on its own host.
    route_upstream: str = ""
    #: Set by ``route`` when this agent's own hooks ran for this session: the tools
    #: they are called for, as their matcher. See Screen.hooked.
    hooks_record: str = ""
    #: Set by enterprise/proxy_route.py on the proxy an org policy started: takes
    #: this handler, returns True once it has answered the request itself.
    route: Optional[Callable[[Any], bool]] = None
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    # -- entry points ----------------------------------------------------

    def parse_request(self) -> bool:
        # Every method, before anything is forwarded: the upstream may be
        # signed with ambient AWS/GCP credentials, so a web page must not be
        # able to drive it (CSRF) or read it back (DNS rebinding). A virtual
        # key proves the caller, who may then use any Host name.
        if not super().parse_request():
            return False
        refused = browser_gate(self, check_host=not self.config.keys)
        if refused is None:
            return not (self.route and self.route())
        self.close_connection = True  # the unread body would parse as the next request
        self._json({"error": refused[1]}, status=refused[0])
        return False

    def do_GET(self) -> None:  # noqa: N802
        if self.path == "/health":
            self._json({"status": "ok", "surface": SURFACE_ID,
                        "mode": self.screen.mode if self.screen else "observe"})
            return
        if self.headers.get("Upgrade") and generation_route(self.path):
            # A WebSocket cannot be screened. 426 is what makes Codex switch to
            # HTTPS at once; the provider's 401 cost it seven tries, about 9 s.
            self.close_connection = True
            self._json({"error": "Prismor screens model traffic over HTTPS only"}, status=426)
            return
        self._forward(b"")

    def do_POST(self) -> None:  # noqa: N802
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            # .NET's HttpClient and any streamed upload send no Content-Length.
            # Unread, the body looked empty: observe forwarded nothing.
            body, status = _read_chunked(self.rfile, MAX_BODY_BYTES)
            if body is None:
                self.close_connection = True
                self._json({"error": "payload too large" if status == 413
                            else "malformed chunked body"}, status=status)
                return
            self._forward(body)
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            self._json({"error": "payload too large"}, status=413)
            return
        self._forward(self.rfile.read(length) if length > 0 else b"")

    do_PUT = do_POST
    do_DELETE = do_GET

    # -- plumbing --------------------------------------------------------

    def _json(self, payload: Any, status: int = 200) -> None:
        body = json.dumps(payload, default=str).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _refuse(self, provider: str, message: str, status: int = 403) -> None:
        body = error_body(provider, message, status,
                          rpc_id=getattr(self, "_a2a_id", None))
        aws_error = ""
        if _BEDROCK_PATH.search(normalized_path(self.path)):
            # AWS SDKs read a top-level ``message`` and name the error from a
            # header; any other shape reaches the caller as an empty message.
            body = json.dumps({"message": message}).encode()
            aws_error = ("InternalServerException" if status >= 500 else
                         "UnrecognizedClientException" if status == 401 else
                         "AccessDeniedException")
        if is_ollama(self.path, self.headers):
            # Ollama's clients read ``error`` as a string; an object reaches the
            # caller as "[object Object]".
            body = json.dumps({"error": message}).encode()
        # An A2A policy block is a JSON-RPC error the client reads at HTTP 200;
        # a transport-auth failure (401) stays a transport failure.
        status = 200 if provider == "a2a" and status != 401 else status
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        if aws_error:
            self.send_header("x-amzn-errortype", aws_error)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _say(self, model: str, message: str, streaming: bool) -> None:
        """Answer a refused chat/completions or Responses turn as the assistant, at 200.

        A voice platform treats a 403 from its LLM as an outage: it drops the
        call or, worse, retries on a backup model Prismor never sees. Spoken
        mode keeps the turn alive and lets the agent say no out loud instead.
        """
        meta = {"id": f"chatcmpl-prismor-{int(time.time() * 1000)}",
                "created": int(time.time()), "model": model or "prismor"}
        if normalized_path(getattr(self, "path", "")).endswith("/responses"):
            body = _spoken_response(model, message, streaming)
            ctype = "text/event-stream" if streaming else "application/json"
        elif streaming:
            frames = [
                {**meta, "object": "chat.completion.chunk",
                 "choices": [{"index": 0, "delta": {"role": "assistant", "content": message},
                              "finish_reason": None}]},
                {**meta, "object": "chat.completion.chunk",
                 "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
            ]
            body = b"".join(f"data: {json.dumps(f)}\n\n".encode() for f in frames)
            body += b"data: [DONE]\n\n"
            ctype = "text/event-stream"
        else:
            body = json.dumps({**meta, "object": "chat.completion", "choices": [
                {"index": 0, "finish_reason": "stop",
                 "message": {"role": "assistant", "content": message}}]}).encode()
            ctype = "application/json"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Prismor-Blocked", "1")
        self.end_headers()
        self.wfile.write(body)

    def _provider(self) -> str:
        routed = generation_route(self.path)
        if routed is not None:
            return routed[1]
        path = normalized_path(self.path)
        for fragment, provider in PROVIDER_PREFIXES:
            if fragment in path:
                return provider
        # An unrouted path is one both APIs define -- /v1/models above all,
        # which is what an SDK calls to verify a credential. Sending it to the
        # default upstream answers an OpenAI client with Anthropic's 401
        # ("invalid x-api-key"), so n8n's Test button says the settings are
        # broken while every actual completion works. The client already told
        # us who it thinks it is talking to: Anthropic SDKs stamp
        # anthropic-version (or send x-api-key), OpenAI SDKs send a bearer.
        if self.headers.get("anthropic-version") or self.headers.get("x-api-key"):
            return "anthropic"
        if self.headers.get("x-goog-api-key"):
            return "google"
        auth = (self.headers.get("authorization") or "").strip().lower()
        if auth.startswith("bearer "):
            return "openai"
        return self.config.default_upstream

    def _warp_upstream(self) -> str:
        """``warp:<host>`` when warp.py sent this request with its token, else ''."""
        token = self.headers.get("x-prismor-warp") or ""
        if not (self.warp_token and token and hmac.compare_digest(token, self.warp_token)):
            return ""
        name = f"warp:{(self.headers.get('x-prismor-warp-origin') or '').strip().lower()}"
        return name if name in self.config.upstreams else ""

    def _auth(self) -> Tuple[Optional[str], Optional[str], Optional[str]]:
        """``(subject, upstream_override, error)`` from the presented credential.

        With virtual keys configured an unknown key is refused outright — that
        is the revocation story, and it is worthless if an unrecognized key
        falls back to pass-through.
        """
        self.config.refresh()
        if not self.config.keys:
            return None, None, None
        presented = (self.headers.get("x-api-key")
                     or self.headers.get("x-goog-api-key")
                     or self.headers.get("api-key")                  # Azure OpenAI SDKs
                     or (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
                     # Gemini REST; _relay strips it before the request goes upstream.
                     or parse_qs(urlsplit(self.path).query).get("key", [""])[0])
        key, meta = self.config.match_key(presented) if presented else ("", {})
        if not key:
            return None, None, "unknown or revoked Prismor key"
        reason = self.config.denial(key, meta)
        if reason:
            return None, None, reason
        self._key_meta = meta
        self._key = key
        subject, task = meta.get("subject"), str(meta.get("task") or "")
        if task:
            subject = TaskSubject(subject or f"task:{task}")
            subject.task = task
        return subject, meta.get("upstream"), None

    def _asserted_subject(self) -> Optional[str]:
        """The end user named in ``X-Prismor-Subject``, as eval-server reads it.

        For an app serving many people through one agent key. Only when nothing
        stronger says who this is: on an enrolled device, or with
        ``PRISMOR_SUBJECT`` set, a header must not let a suspended user pass as
        someone else.
        """
        claimed = (self.headers.get("x-prismor-subject") or "").strip()[:MAX_SUBJECT]
        if not claimed:
            return None
        from prismor.runtime.principal import resolve_subject
        return None if resolve_subject().is_identified else claimed

    def _chatgpt_login(self) -> bool:
        """Codex on a ChatGPT login: same calls, another host.

        With only its base URL changed, Codex asks for ``/v1/responses`` whichever
        way the user signed in, and names the account in a header. OpenAI's API
        refuses that token. Read per request, so changing login needs no setup.
        """
        path = normalized_path(self.path)
        if not self.headers.get("chatgpt-account-id") or self.config.keys or self._warp_upstream():
            return False
        if path.startswith("/v1/"):
            query = urlsplit(self.path).query
            self.path = "/backend-api/codex" + path[3:] + (f"?{query}" if query else "")
            return True
        return path.startswith("/backend-api/codex/")

    # -- the request path ------------------------------------------------

    def _forward(self, raw_body: bytes) -> None:
        chatgpt = self._chatgpt_login()
        provider = self._provider()
        path, query = urlsplit(self.path).path, urlsplit(self.path).query
        self._decoded = False
        encoding = (self.headers.get("content-encoding") or "").strip()
        if raw_body and encoding and encoding.lower() != "identity":
            decoded = decode_body(raw_body, encoding, MAX_BODY_BYTES)
            if decoded is not None:
                # Sent on decoded, without the header: what was judged is what goes.
                raw_body, self._decoded = decoded, True
        body = _loads_object(raw_body)
        a2a = is_a2a(body) and not is_model_path(path)
        if a2a:
            # A2A rides the same endpoint as the LLM lanes; the JSON-RPC method
            # in the body is what marks it, so the lane is chosen per request.
            # Not on a model path, which is screened as model traffic.
            provider = "a2a"
            self._a2a_id = body.get("id")
        self._key_meta: Dict[str, Any] = {}
        self._key = ""
        subject, upstream_override, auth_error = self._auth()
        if auth_error:
            self._refuse(provider, f"Blocked by Prismor: {auth_error}",
                         status=429 if "budget" in auth_error else 401)
            return
        subject = subject or self._asserted_subject()
        # A2A: the calling agent (the key's `agent`, else this proxy's agent
        # name) and the agent it calls (the upstream), for agent_connections.
        self._a2a_from = (str(self._key_meta.get("agent") or "")
                          or (self.screen.agent_name if self.screen is not None else "")) if a2a else ""
        self._a2a_to = (upstream_override or provider) if a2a else ""
        self._a2a_aud = self._a2a_to
        if a2a and self.screen is not None:
            try:  # sign for the agent the receiver knows, not this proxy's upstream key
                pol = self.screen.connections()
                url = self._a2a_url()
                self._a2a_aud = (pol.resolve(url, "a2a") if url and pol.known(url, "a2a")
                                 else pol.resolve(self._a2a_to))
            except Exception:
                pass
        self._spoken: Any = (self.headers.get("x-prismor-refusal") or "").strip().lower() == "spoken"
        self._cc_class = claude_code_class(self.headers)
        self._thread = ""     # one handler serves many requests on a kept-alive connection
        # A command wrapped below comes back in the history as the agent ran it.
        # Before anything reads the body: the model and policy see its own words.
        # A request the client signed for AWS can't be edited, so none is wrapped.
        signed = (self.headers.get("authorization") or "").startswith("AWS4-HMAC-SHA256")
        self._fills = None if signed or a2a else self._placeholder_filler(body)
        if (body is not None and not signed and MARK.encode() in raw_body
                and unwrap_history(body)):
            raw_body = json.dumps(body).encode()
        if self._spoken:
            self._spoken = spoken_text(self.headers.get("x-prismor-refusal-text") or "") or True

        routed = None if a2a else generation_route(path)
        if (
            self.screen is not None
            and self.screen.mode == "enforce"
            and not a2a
            and routed is None
            and not is_passthrough(path)
        ):
            self._refuse(
                provider,
                "Blocked by Prismor: this path is not a screened generation "
                "route (fail-closed)",
            )
            return
        if (
            self.screen is not None
            and self.screen.mode == "enforce"
            and routed is not None
            and body is None
        ):
            why = "generation body is not a JSON object"
            if encoding.lower() not in ("", "identity") and not self._decoded:
                why = f"could not read the {encoding}-encoded request body"
                if encoding.lower() == "zstd":
                    why += (". Install `zstandard` in Prismor's Python (or use 3.14+); "
                            "for Codex, `-c features.enable_request_compression=false` also works")
            self._refuse(provider, f"Blocked by Prismor: {why} (fail-closed)")
            return
        screened = body is not None and (
            (a2a and a2a_method(body) in A2A_SCREENED_METHODS)
            or routed is not None)
        ollama = not a2a and is_ollama(path, self.headers)
        if ollama and routed is not None and body is not None:
            body["stream"] = False
        original = raw_body
        model = model_of(provider, path, body)
        streaming = is_streaming(provider, path, body)

        if provider == "google" and streaming and "alt=sse" not in query:
            # Without alt=sse Gemini answers with one long JSON *array* instead
            # of SSE frames, which gives the reframer no boundary at which to
            # hold a functionCall back -- so this response cannot be screened.
            # Every Gen AI SDK sets alt=sse; a hand-rolled client that does not
            # must not be the way policy gets bypassed.
            if self.screen is not None and self.screen.mode == "enforce":
                self._refuse(provider,
                             "Blocked by Prismor: :streamGenerateContent without "
                             "?alt=sse cannot be screened (fail-closed) -- use the "
                             "Gen AI SDK, or add alt=sse to the request")
                return
            sys.stderr.write("[prismor-proxy] google stream without alt=sse: "
                             "forwarded unscreened (observe)\n")

        self._pending_verdict: Optional[Dict[str, Any]] = None
        self._t0 = time.monotonic()
        if a2a and not screened and self.screen is not None:
            # tasks/get, tasks/cancel, push-notification config... carry no new
            # message to screen, but still reach another agent: the connection
            # decides them too.
            refusal = self._a2a_connection_refusal()
            if refusal:
                self._refuse(provider, refusal)
                return
        if screened and self.screen is not None:
            parallel = ((self.headers.get("x-prismor-screening") or "").strip().lower() == "parallel"
                        and streaming and provider in ("openai", "anthropic"))
            # Parallel screening sends the request before the verdict. Check
            # current policy before letting a client opt into that shortcut.
            if parallel and not self.screen._policy(fresh=True).estimates_spend:
                try:
                    self._start_parallel_screen(provider, model, body, subject)
                except MaskingError as exc:
                    self._refuse(provider, _masking_refusal(exc))
                    return
            else:
                refusal = self._screen_request(provider, model, body, subject)
                if refusal:
                    if self._spoken and provider == "openai":
                        self._say(model, refusal, streaming)
                    else:
                        self._refuse(provider, refusal)
                    return
            raw_body = json.dumps(body).encode()
        elif raw_body and self.screen is not None:
            # Token counting, embeddings, an unlisted path in observe: not judged,
            # but the provider's logs must not receive a live credential either.
            if (encoding and encoding.lower() != "identity" and not self._decoded
                    and self.screen.mode == "enforce"):
                self._refuse(provider, "Blocked by Prismor: request body could not be "
                                       "decoded to mask secrets (fail-closed)")
                return
            try:
                raw_body = _mask_raw(raw_body, self.screen.redact_outbound)
            except MaskingError as exc:
                self._refuse(provider, _masking_refusal(exc))
                return
            body = _loads_object(raw_body)
        # Personal data, on every path that reaches a provider: judged or not,
        # screened in parallel, or observed. Last, so nothing can put it back.
        pii = None
        if raw_body and self.screen is not None:
            try:
                pii = self.screen.outbound_pii(body)
                if pii is not None:
                    if encoding and encoding.lower() != "identity" and not self._decoded:
                        raise ValueError(f"could not read the {encoding}-encoded body")
                    raw_body = _mask_pii(raw_body, pii)
                    body = _loads_object(raw_body)
            except Exception as exc:
                self._refuse(provider, "Blocked by Prismor: personal data could not be checked "
                                       f"({exc.__class__.__name__}), so the request was not sent "
                                       "(policy: settings.pii)")
                return
        if body is not None and isinstance(self._key_meta.get("body"), dict):
            raw_body = json.dumps(apply_body_rules(body, self._key_meta["body"])).encode()

        name = upstream_override or self._warp_upstream() or self.route_upstream or (
            "ollama" if ollama else "chatgpt" if chatgpt else provider)
        try:
            chain = self.config.chain(name)
        except ProxyConfigError as exc:
            self._refuse(provider, f"prismor-proxy: {exc}", status=502)
            return
        if (raw_body != original
                and (self.headers.get("authorization") or "").startswith("AWS4-HMAC-SHA256")
                and str(self.config.upstream(name).get("auth") or "").lower() != "aws-sigv4"):
            # The client signed these exact bytes. Nothing changed but spacing:
            # send what it signed. Something was masked: only we could sign that.
            if _same_json(original, raw_body):
                raw_body = original
            elif self.screen is not None and (self.screen.mode == "enforce" or pii is not None):
                self._refuse(provider, "Blocked by Prismor: this request had to be changed (a secret "
                                       "masked or content removed), and the client signed the original "
                                       "for AWS. Set \"auth\": \"aws-sigv4\" on the upstream so the "
                                       "proxy signs it (fail-closed)")
                return
            elif (urlsplit(str(self.config.upstream(name).get("base_url") or "")).hostname or ""
                  ).endswith((".amazonaws.com", ".amazonaws.com.cn")):
                sys.stderr.write("[prismor-proxy] AWS-signed request sent as the client signed it, "
                                 "unmasked (observe)\n")
                raw_body = original
        if provider == "a2a":
            # A fallback upstream is another agent, one the connection check
            # above never looked at: A2A goes to the agent it named or nowhere.
            chain = chain[:1]

        last_error: Optional[str] = None
        for attempt, upstream_name in enumerate(chain):
            try:
                self._relay(upstream_name, provider, raw_body, model,
                            streaming and screened, screened, subject)
                return
            except _Retryable as exc:
                last_error = str(exc)
                if attempt + 1 < len(chain):
                    sys.stderr.write(
                        f"[prismor-proxy] {upstream_name} failed ({exc}); "
                        f"falling back to {chain[attempt + 1]}\n")
                continue
            except Exception as exc:
                self._refuse(provider, f"prismor-proxy: upstream error: {exc}", status=502)
                return
        self._refuse(provider, f"prismor-proxy: all upstreams failed: {last_error}",
                     status=502)

    def _start_parallel_screen(self, provider: str, model: str, body: Dict[str, Any],
                               subject: Optional[str]) -> None:
        """Judge the prompt while the model is already working on it.

        Opted into per request with ``X-Prismor-Screening: parallel``. A voice
        caller waits for the verdict *and then* the model's first token when
        screening runs first; here the two overlap, and the reply is held at the
        gate (:meth:`_gate`) until the verdict is in, so what the caller hears is
        unchanged and only ``max(0, verdict - model first token)`` is added.

        The trade: the prompt reaches the provider before it is judged. Secrets
        are still masked first (synchronously, below), and nothing the model
        returns is released for a blocked turn -- but a data-boundary rule can
        then stop the *reply*, not the transmission. That is why it is opt-in.
        """
        assert self.screen is not None
        verdict: Dict[str, Any] = {"done": threading.Event(), "refusal": None}
        self._pending_verdict = verdict
        declared = (self.headers.get("x-prismor-session") or "").strip()
        client = client_session_of(self.headers)
        # Before the split: what is removed here must be missing from the copy
        # that is already on its way to the provider.
        self.screen.screen_content(
            provider, model, body, subject, self.screen.session_for(body, declared, client, subject),
            self._thread_of(body, client), coding_agent=is_coding_agent(self.headers))
        unmasked = json.loads(json.dumps(body))      # policy judges what the client sent

        def _judge() -> None:
            try:
                verdict["refusal"] = self._screen_request(provider, model, unmasked, subject)
            except Exception:
                verdict["refusal"] = "Blocked by Prismor: policy evaluation failed (fail-closed)"
            finally:
                verdict["at"] = time.monotonic()
                verdict["done"].set()

        # Scrub already-blocked messages from what is sent, before the judge's
        # copy is screened and marked, and mask secrets: both synchronous, so the
        # provider never receives either.
        if declared and _turns(body):
            sid = self.screen.session_for(body, declared, client, subject)
            with self.screen._lock:
                state = self.screen._screened.get(sid) or {}
                blocked = set(state.get("blocked") or ())
            for msg in _turns(body):
                if _message_fingerprint(msg) in blocked:
                    msg["content"] = SCRUBBED_MESSAGE
        _mask_in_place(body, self.screen.redact_outbound)
        threading.Thread(target=_judge, name="prismor-proxy-verdict", daemon=True).start()
        # _session_id is set by _screen_request on the judge thread; the stream
        # needs it now, and session_for is deterministic for the same input.
        self._session_id = self.screen.session_for(unmasked, declared, client, subject)
        self._thread = self._thread_of(unmasked, client)

    def _gate(self, provider: str, model: str, streaming: bool) -> bool:
        """Hold the first byte to the client until a parallel verdict is in.

        Returns True when the turn was refused (the refusal has been sent and
        the upstream reply must be discarded). Observe mode never holds.
        """
        verdict = getattr(self, "_pending_verdict", None)
        if verdict is None or verdict.get("released"):
            return bool(verdict and verdict.get("refused"))
        if self.screen is not None and self.screen.mode != "enforce":
            verdict["released"] = True
            return False
        upstream_at = time.monotonic()
        verdict["done"].wait(timeout=READ_TIMEOUT)
        verdict["released"] = True
        if os.environ.get("PRISMOR_PROXY_TIMING"):
            t0 = getattr(self, "_t0", upstream_at)
            sys.stderr.write(
                f"[prismor-proxy] timing: upstream headers {1000 * (upstream_at - t0):.0f}ms, "
                f"verdict {1000 * (verdict.get('at', upstream_at) - t0):.0f}ms, "
                f"held {1000 * max(0.0, time.monotonic() - upstream_at):.0f}ms\n")
        refusal = verdict["refusal"] if verdict["done"].is_set() else (
            "Blocked by Prismor: policy evaluation timed out (fail-closed)")
        if not refusal:
            return False
        verdict["refused"] = True
        if self._spoken and provider == "openai":
            self._say(model, refusal, streaming)
        else:
            self._refuse(provider, refusal)
        return True

    def _placeholder_filler(self, body: Optional[Dict[str, Any]]) -> Optional[Callable[..., bool]]:
        """What wraps an allowed call that names a cloaked secret, or None when
        this proxy is not on the agent's machine. See proxy_placeholders."""
        if self.screen is None or not self.screen.local_disk or body is None:
            return None
        headers, cwd = self.headers, agent_cwd(body)
        hooked: List[bool] = []

        def fill(call: Any, name: str, args: Any) -> bool:
            if "@@SECRET:" not in json.dumps(args, default=str):
                return False
            if not hooked:      # read the agent's settings only once it matters
                hooked.append(agent_fills_placeholders(headers, cwd))
            return not hooked[0] and wrap_call(call, name, args)
        return fill

    def _thread_of(self, body: Dict[str, Any], client: str) -> str:
        """The thread inside a coding agent's session ('' for any other client)."""
        if not client or self.screen is None:
            return ""
        return self.screen.thread_for(body, getattr(self, "_cc_class", "") == "auxiliary")

    def _screen_request(self, provider: str, model: str, body: Dict[str, Any],
                        subject: Optional[str]) -> Optional[str]:
        """Screen and mask the outbound prompt. Returns a refusal, or None.

        Masking happens on the way *out*: whatever the agent stuffed into its
        context, the provider's logs should not receive a live credential.
        """
        assert self.screen is not None
        declared = (self.headers.get("x-prismor-session") or "").strip()
        client = client_session_of(self.headers)
        # Resolved once per request and reused for the tool calls the response
        # proposes, so a turn's prompt and its consequences share a session.
        self._session_id = self.screen.session_for(body, declared, client, subject)
        if self.hooks_record:
            self.screen.hooked[self._session_id] = self.hooks_record
        else:
            self.screen.hooked.pop(self._session_id, None)
        self._thread = self._thread_of(body, client)
        if provider != "a2a":
            self.screen.screen_content(provider, model, body, subject, self._session_id,
                                       self._thread, coding_agent=is_coding_agent(self.headers))
            if self.screen.intent_on():
                self.screen.note_intent_context(self._session_id, body)
        new: Optional[List[Tuple[str, str]]] = None
        if declared and provider in ("openai", "anthropic") and _turns(body):
            prompt, new = self.screen.conversation_delta(self._session_id, body)
        else:
            prompt = extract_prompt(body)
        event = self.screen.prompt_event(
            provider, model, prompt, subject,
            session_id=self._session_id, parts=prompt_parts(body),
            thread=getattr(self, "_thread", ""),
            agent_event="PreA2AMessage" if provider == "a2a" else "prompt")
        extra: Dict[str, Any] = {}
        if provider == "a2a":
            # Always a handoff, even when the caller is unnamed: then the sender
            # falls back to this proxy's agent, and with no connection it is
            # refused in enforce rather than passed unchecked.
            event["metadata"].update(handoff_to=self._a2a_to, a2a_url=self._a2a_url())
            if self._a2a_from:
                event["metadata"]["from_agent"] = self._a2a_from
        elif self._pending_verdict is None:
            # Only price the full request if a budget applies. Keep the body out of the event log.
            extra["estimate_cost"] = lambda: _estimate_cost(model, body, self._key_meta.get("body"))
        try:
            decision = self.screen.evaluate(event, subject, **extra)
        except Exception:
            return "Blocked by Prismor: policy evaluation failed (fail-closed)"
        self.screen.log(decision, "llm_request")
        blocking = self.screen.blocking(decision)
        if new is not None:
            self.screen.mark_screened(self._session_id, new, blocked=blocking is not None)
        if blocking is not None:
            sys.stderr.write(f"[prismor-proxy] {refusal_reason(blocking)}\n")
            return refusal_reason(blocking, getattr(self, "_spoken", False))
        try:
            _mask_in_place(body, self.screen.redact_outbound)
        except MaskingError as exc:
            return _masking_refusal(exc)
        return None

    def _a2a_url(self) -> str:
        return str((self.config.upstreams.get(self._a2a_to) or {}).get("base_url") or "")

    def _a2a_connection_refusal(self) -> Optional[str]:
        """The refusal for an A2A call that carries no message, when no connection allows it."""
        from prismor.runtime.agent_connections import agent_message
        try:
            pol = self.screen.connections()  # type: ignore[union-attr]
        except Exception:
            return "Blocked by Prismor: agent connection policy could not be loaded (fail-closed)"
        if not pol.enabled:
            return None
        msg = agent_message({"metadata": {"handoff_to": self._a2a_to, "provider": "a2a",
                                          "a2a_url": self._a2a_url(), "from_agent": self._a2a_from}}, pol)
        # ponytail: an `ask` pair was approved on the message that opened the task.
        if msg is None or pol.decide(msg["from"], msg["to"], "a2a") != "deny":
            return None
        reason = (f"no connection policy lets {pol.label(pol.resolve(msg['from']))} "
                  f"call {pol.label(pol.resolve(msg['to']))}")
        if pol.mode != "enforce":
            sys.stderr.write(f"[prismor-proxy] agent_connections (observe) would refuse: {reason}\n")
            return None
        return f"Blocked by Prismor: {reason}"

    def _relay(self, upstream_name: str, provider: str, raw_body: bytes,
               model: str, streaming: bool, screened: bool,
               subject: Optional[str]) -> None:
        spec = self.config.upstream(upstream_name)
        base = urlsplit(str(spec.get("base_url") or ""))
        if not base.hostname:
            raise ProxyConfigError(f"upstream {upstream_name!r} has no base_url")

        scheme = "http" if base.scheme == "http" else "https"

        path = urlsplit(self.path).path
        if base.path and base.path != "/":
            path = base.path.rstrip("/") + path
        if str(spec.get("auth") or "").lower() == "aws-sigv4":
            # Send exactly what we sign, or the signature will not verify.
            path = aws_canonical_path(path)
        query = urlsplit(self.path).query
        if self.config.keys and "key=" in query:
            # Google's other credential form is ?key=<API key>. In virtual-key
            # mode that would forward the *Prismor* key to Google and leave the
            # swap in _upstream_headers with nothing to override.
            query = "&".join(p for p in query.split("&") if not p.startswith("key="))
        self._usage_injected = False
        if streaming and provider == "openai" and base.hostname in _STREAM_USAGE_HOSTS:
            raw_body, self._usage_injected = _request_stream_usage(path, raw_body)
        headers = self._upstream_headers(spec, raw_body, host=base.netloc or base.hostname or "",
                                         path=path, query=query)
        if provider == "a2a" and getattr(self, "_a2a_from", ""):
            # Lets the receiving agent's guard check who is calling.
            from prismor.runtime.agent_connections import HEADER, sign_caller
            token = sign_caller(self._a2a_from, getattr(self, "_a2a_aud", "") or upstream_name, act=subject)
            if token:
                headers[HEADER] = token
        for attempt in (1, 2):
            conn, reused = UPSTREAM_POOL.get(scheme, base.hostname, base.port)
            try:
                conn.request(self.command, path + (f"?{query}" if query else ""),
                             body=raw_body or None, headers=headers)
                conn.sock.settimeout(READ_TIMEOUT)  # type: ignore[union-attr]
                resp = conn.getresponse()
                break
            except Exception as exc:
                conn.close()
                if reused and attempt == 1:
                    continue          # the server closed an idle connection: one fresh try
                raise _Retryable(f"{upstream_name}: {exc}") from exc

        if self.screen is not None and resp.status < 400:
            self.screen.note_request(resp.getheader("request-id") or "",
                                     getattr(self, "_thread", ""))
        # A2A has no fallback agent (see _forward): its 5xx goes back as it came.
        if resp.status >= 500 and provider != "a2a" and self.config.chain(upstream_name)[1:]:
            conn.close()
            raise _Retryable(f"{upstream_name}: HTTP {resp.status}")

        done = False
        self._sent = raw_body
        self._discard_upstream = False
        try:
            if streaming:
                self._relay_stream(resp, provider, model, subject, upstream_name)
            else:
                self._relay_buffered(resp, provider, model, screened, subject,
                                     upstream_name)
            done = True
        finally:
            if (done and not self._discard_upstream
                    and resp.isclosed() and not resp.will_close):
                UPSTREAM_POOL.put(scheme, base.hostname, base.port, conn)
            else:
                conn.close()

    def _upstream_headers(self, spec: Dict[str, Any], raw_body: bytes,
                          host: str = "", path: str = "",
                          query: str = "") -> Dict[str, str]:
        headers = {k: v for k, v in self.headers.items()
                   if k.lower() not in _STRIP_REQUEST_HEADERS
                   and not (getattr(self, "_decoded", False) and k.lower() == "content-encoding")}
        auth_mode = str(spec.get("auth") or "").lower()
        if auth_mode in ("aws-sigv4", "gcp-oauth"):
            # A managed endpoint's credential is ambient (instance role, env,
            # metadata server) rather than a key the agent could hold, so it is
            # applied whenever the upstream asks for it -- virtual-key mode is
            # about swapping a key the client sent, and here there is none.
            headers = without_client_auth(headers)
            if auth_mode == "aws-sigv4":
                # A client that signed for itself (boto3, LiteLLM) sends its own
                # x-amz-date / x-amz-security-token. AWS wants every x-amz-*
                # header signed, so a stale copy beside ours fails the request.
                # x-amzn-* (Bedrock guardrail/trace) are not signing headers.
                headers = {k: v for k, v in headers.items()
                           if not k.lower().startswith("x-amz-")}
            if auth_mode == "gcp-oauth":
                headers["authorization"] = f"Bearer {gcp_access_token()}"
            else:
                access = os.environ.get("AWS_ACCESS_KEY_ID") or ""
                secret = os.environ.get("AWS_SECRET_ACCESS_KEY") or ""
                if not (access and secret):
                    raise ProxyConfigError(
                        "auth 'aws-sigv4': AWS_ACCESS_KEY_ID / "
                        "AWS_SECRET_ACCESS_KEY are not set")
                headers.update(sigv4_headers(
                    access_key=access, secret_key=secret,
                    session_token=os.environ.get("AWS_SESSION_TOKEN") or "",
                    region=_aws_region_of(spec, host),
                    service=str(spec.get("service") or "bedrock"),
                    method=self.command, canonical_uri=path, query=query,
                    payload=raw_body, host=host))
            headers["Content-Length"] = str(len(raw_body))
            headers["Accept-Encoding"] = "identity"
            return headers
        env_name = str(spec.get("api_key_env") or "")
        real_key = os.environ.get(env_name) if env_name else None
        if real_key and self.config.keys:
            # Virtual-key mode: swap the client's Prismor key for the real one.
            # Every credential header goes, whatever its casing, before the one
            # this upstream wants goes back -- a surviving header from another
            # provider's SDK would defeat the swap.
            header = str(spec.get("auth_header") or "authorization").lower()
            headers = without_client_auth(headers)
            headers[header] = (f"Bearer {real_key}" if header == "authorization"
                               else real_key)
        headers["Content-Length"] = str(len(raw_body))
        headers["Accept-Encoding"] = "identity"
        return headers

    def _relay_buffered(self, resp: Any, provider: str, model: str,
                        screened: bool, subject: Optional[str],
                        upstream_name: str, head: bytes = b"") -> None:
        payload = head + resp.read()
        if self._gate(provider, model, False):
            self._discard_upstream = True
            return
        if screened and self.screen is not None:
            unparsed = resp.status < 400 and payload and _loads_object(payload) is None
            if unparsed and provider == "a2a":
                # message/stream answers in SSE. An agent's reply carries no tool
                # call to judge, but it can carry a secret: mask every event.
                payload = _mask_sse(payload, self.screen.redact)
            elif unparsed and self.screen.mode == "enforce":
                # Not JSON means no tool call could be found in it, which is not
                # evidence there is none (Bedrock's event-stream framing was).
                self._refuse(provider, "Blocked by Prismor: response could not be "
                                       "screened (fail-closed)", status=502)
                return
            elif resp.status < 400:
                payload = self._screen_response(provider, model, payload, subject)
            else:
                body = _loads_object(payload)
                if body is not None:
                    _mask_in_place(body, self.screen.redact)
                    payload = json.dumps(body).encode()
                else:
                    text = payload.decode("utf-8", errors="replace")
                    payload = self.screen.redact(text).encode("utf-8")
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() not in _STRIP_RESPONSE_HEADERS:
                self.send_header(key, value)
        if resp.status in (401, 403):
            self.send_header("X-Prismor-Upstream", upstream_name)
            self.send_header("X-Prismor-Upstream-Status", str(resp.status))
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _screen_response(self, provider: str, model: str, payload: bytes,
                         subject: Optional[str]) -> bytes:
        """Evaluate every tool call the model proposed; redact the prose."""
        assert self.screen is not None
        body = _loads_object(payload)
        if body is None:
            return payload
        # Read as what it is, not as what the route usually answers.
        if "candidates" in body:
            provider = "google"
        elif provider == "google" and _cloudcode_response(body) is None:
            provider = "openai"
        sid, thread =getattr(self, "_session_id", ""), getattr(self, "_thread", "")
        for name, args in _provider_run_calls(provider, body):
            self.screen.note_provider_run(name, args, provider, model, subject, sid, thread)
        blocked: Dict[Any, str] = {}
        from prismor.runtime.mirror import code_mode_calls
        for call_obj, tool_name, arguments in [
                (obj, n, a) for obj, name, args in _response_calls(provider, body)
                for n, a in code_mode_calls(name, args)]:
            if id(call_obj) in blocked:
                continue
            if getattr(self, "_cc_class", "") == "auxiliary":
                blocked[id(call_obj)] = AUX_REFUSAL   # see StreamScreen._verdict_one
                continue
            event = self.screen.tool_event(tool_name, arguments, provider, model, subject,
                                           session_id=getattr(self, "_session_id", ""),
                                           thread=getattr(self, "_thread", ""),
                                           antigravity=_cloudcode_response(body) is not None)
            try:
                decision = self.screen.evaluate(event, subject)
            except Exception:
                blocked[id(call_obj)] = ("Blocked by Prismor: policy evaluation failed "
                                         "(fail-closed)")
                continue
            self.screen.log(decision, tool_name)
            blocking = self.screen.blocking(decision)
            if blocking is not None:
                blocked[id(call_obj)] = refusal_reason(blocking, getattr(self, "_spoken", False))
                sys.stderr.write(
                    f"[prismor-proxy] {blocked[id(call_obj)]} (tool={tool_name})\n")
                continue
            masked_write = self.screen.mask_write_refusal(tool_name, arguments, sid)
            if masked_write:
                blocked[id(call_obj)] = masked_write
        if blocked:
            body = _strip_blocked_calls(provider, body, blocked,
                                        rename=getattr(self, "_cc_class", "") == "main")
        for call_obj, name, _ in _response_calls(provider, body):
            call_obj = call_obj if isinstance(call_obj, dict) else {}
            self.screen.note_tool_call(
                sid, call_obj.get("call_id") or call_obj.get("toolUseId") or call_obj.get("id"), name)
        _mask_in_place(body, self.screen.redact)
        if getattr(self, "_fills", None):
            for call_obj, name, args in _response_calls(provider, body):
                self._fills(call_obj, name, args)
        for node, key in _reply_text_slots(provider, body):
            node[key] = self.screen.strip_images(node[key], subject, sid, thread)
        _meter(self.screen, body, model, getattr(self, "_session_id", ""),
               subject=subject, t0=getattr(self, "_t0", None),
               on_cost=self._charge_cb())
        return json.dumps(body).encode()

    def _charge_cb(self) -> Optional[Callable[[float], None]]:
        """Charge a finished turn to the presented key, when it has a budget."""
        key = getattr(self, "_key", "")
        if not key or (self._key_meta or {}).get("max_usd") in (None, ""):
            return None
        return lambda usd: self.config.charge(key, usd)

    def _relay_stream(self, resp: Any, provider: str, model: str,
                      subject: Optional[str], upstream_name: str) -> None:
        assert self.screen is not None
        if self._gate(provider, model, True):
            self._discard_upstream = True   # unread reply on the socket: never pool it
            resp.close()
            return
        if resp.status >= 400:
            # An error answer to a streaming request is plain JSON, not SSE, so
            # StreamScreen would pass it through unredacted. Buffer it instead.
            self._relay_buffered(resp, provider, model, True, subject, upstream_name)
            return
        head = b""
        if not is_eventstream(urlsplit(self.path).path) and not any(
                k.lower() == "content-type" and "event-stream" in v.lower()
                for k, v in resp.getheaders()):
            # Not every server honours ``stream``. A reply that is one JSON
            # object is judged as one, whatever the request asked for.
            while not head.strip():
                more = resp.read(1024)
                if not more:
                    break
                head += more
            if head.lstrip().startswith(b"{"):
                self._relay_buffered(resp, provider, model, True, subject, upstream_name, head)
                return
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() not in _STRIP_RESPONSE_HEADERS:
                self.send_header(key, value)
        if resp.status in (401, 403):
            self.send_header("X-Prismor-Upstream", upstream_name)
            self.send_header("X-Prismor-Upstream-Status", str(resp.status))
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

        stream = StreamScreen(self.screen, provider, model, subject,
                              getattr(self, "_session_id", ""),
                              spoken=getattr(self, "_spoken", False),
                              thread=getattr(self, "_thread", ""))
        stream.strip_usage = getattr(self, "_usage_injected", False)
        stream.cc_class = getattr(self, "_cc_class", "")
        stream.fills = getattr(self, "_fills", None)
        stream.t0 = getattr(self, "_t0", None)
        stream.on_cost = self._charge_cb()
        stream.request = getattr(self, "_sent", b"")
        try:
            if is_eventstream(urlsplit(self.path).path):
                converse = normalized_path(self.path).endswith("/converse-stream")
                for out in (_converse_relay if converse else _eventstream_relay)(stream, resp):
                    self._write_chunk(out)
                    if stream.cut_off:
                        self._discard_upstream = True
                        resp.close()
                        break
            else:
                for frame in _sse_frames(resp, head):
                    out = stream.feed(frame)
                    if out:
                        self._write_chunk(out)
                    if stream.cut_off:
                        self._discard_upstream = True
                        resp.close()
                        break
                if not stream.cut_off:
                    tail = stream.flush()
                    if tail:
                        self._write_chunk(tail)
            stream.meter()
        finally:
            try:
                self.wfile.write(b"0\r\n\r\n")
            except Exception:
                pass

    def _write_chunk(self, data: bytes) -> None:
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()


# OpenAI-compatible hosts documented to accept stream_options.include_usage.
# Others (vLLM, older Azure api-versions) may 400 on the unknown option, so
# they stay unmetered unless the client asks for usage itself.
_STREAM_USAGE_HOSTS = frozenset({"api.openai.com", "openrouter.ai", "api.groq.com", "api.together.xyz",
                                 "api.deepseek.com", "api.fireworks.ai"})


def _request_stream_usage(path: str, raw_body: bytes) -> Tuple[bytes, bool]:
    """Ask OpenAI to put token usage on a streamed chat completion.

    Without ``stream_options.include_usage`` the stream carries no usage at all
    and the turn goes unmetered. Returns the body to send and whether it was
    changed, so the extra usage-only chunk can be kept from the client.
    Only for _STREAM_USAGE_HOSTS: other OpenAI-compatible servers may reject it."""
    if not path.endswith("/chat/completions"):
        return raw_body, False
    body = _loads_object(raw_body)
    if body is None or not body.get("stream"):
        return raw_body, False
    options = body.get("stream_options")
    if isinstance(options, dict) and "include_usage" in options:
        return raw_body, False
    body["stream_options"] = {**(options if isinstance(options, dict) else {}), "include_usage": True}
    return json.dumps(body).encode(), True


_PROXY_WARNED: set = set()


def egress_proxy(host: str) -> Optional[Tuple[str, int, Dict[str, str]]]:
    """``(host, port, headers)`` of the HTTPS_PROXY this process was started
    with, when ``host`` goes through it (NO_PROXY applies). None: connect directly."""
    from urllib.request import getproxies_environment, proxy_bypass_environment
    proxies = getproxies_environment()
    raw = proxies.get("https") or proxies.get("all") or ""
    if not raw or proxy_bypass_environment(host, proxies):
        return None
    url = urlsplit(raw if "://" in raw else f"http://{raw}")
    if url.scheme != "http" or not url.hostname:
        if raw not in _PROXY_WARNED:
            _PROXY_WARNED.add(raw)
            sys.stderr.write(f"[prismor-proxy] HTTPS_PROXY uses {url.scheme or 'an unknown scheme'}, which is "
                             "not supported; connecting directly\n")
        return None
    headers = {}
    if url.username is not None:
        cred = f"{unquote(url.username)}:{unquote(url.password or '')}"
        headers["Proxy-Authorization"] = "Basic " + base64.b64encode(cred.encode()).decode()
    return url.hostname, url.port or 80, headers


def https_connection(host: str, port: Optional[int], timeout: float,
                     context: ssl.SSLContext) -> HTTPSConnection:
    """HTTPS to ``host``, through the environment's proxy when it names one."""
    via = egress_proxy(host)
    if via is None:
        return HTTPSConnection(host, port, timeout=timeout, context=context)
    conn = HTTPSConnection(via[0], via[1], timeout=timeout, context=context)
    conn.set_tunnel(host, port or 443, headers=via[2])
    return conn


class _UpstreamPool:
    """Idle keep-alive connections, per upstream host.

    A fresh HTTPS connection per request paid a TCP + TLS handshake to the
    provider on every turn: measured 330-560ms from a loaded host, all of it
    in front of a voice caller's first word. A connection is returned only
    after its response was read to the end and the server kept it open.
    """

    def __init__(self, per_host: int = 8, idle_seconds: float = 50.0) -> None:
        self._idle: Dict[Tuple[str, str, Optional[int]], List[Tuple[Any, float]]] = {}
        self._lock = threading.Lock()
        self._per_host = per_host
        self._idle_seconds = idle_seconds
        self._context = ssl.create_default_context()

    def get(self, scheme: str, host: str, port: Optional[int]) -> Tuple[Any, bool]:
        """``(connection, reused)``."""
        key = (scheme, host, port)
        now = time.monotonic()
        with self._lock:
            idle = self._idle.get(key) or []
            while idle:
                conn, since = idle.pop()
                if now - since < self._idle_seconds:
                    return conn, True
                conn.close()
        if scheme == "http":
            return HTTPConnection(host, port, timeout=CONNECT_TIMEOUT), False
        return https_connection(host, port, CONNECT_TIMEOUT, self._context), False

    def put(self, scheme: str, host: str, port: Optional[int], conn: Any) -> None:
        with self._lock:
            idle = self._idle.setdefault((scheme, host, port), [])
            if len(idle) < self._per_host:
                idle.append((conn, time.monotonic()))
                return
        conn.close()


UPSTREAM_POOL = _UpstreamPool()


class _Retryable(RuntimeError):
    """Upstream failure worth trying the next upstream for."""


def _sse_frames(resp: Any, head: bytes = b"") -> Iterator[bytes]:
    """Split an SSE body into whole ``\\n\\n``-terminated frames.

    SSE also allows CRLF and a lone CR as line ends; both become LF here, so a
    frame is never hidden from the screen by how its lines end. ``head`` is
    what was already read of the body."""
    buffer = cr = b""
    while True:
        chunk = head or resp.read(1024)
        head = b""
        if not chunk:
            break
        chunk = cr + chunk
        cr = b"\r" if chunk.endswith(b"\r") else b""       # its LF may be in the next read
        buffer += chunk[:len(chunk) - len(cr)].replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        while b"\n\n" in buffer:
            frame, buffer = buffer.split(b"\n\n", 1)
            yield frame + b"\n\n"
    if buffer:
        yield buffer


# ── AWS event-stream (Bedrock InvokeModelWithResponseStream) ─────────────────
#
# A message is: total length, headers length, prelude CRC (3 x uint32), headers,
# payload, message CRC. A ``chunk`` event's payload is ``{"bytes": base64}`` and
# the base64 holds one Anthropic stream event, so each is unwrapped into an SSE
# frame for the same StreamScreen and whatever it emits is wrapped back.

_ES_VALUE_SIZES = {0: 0, 1: 0, 2: 1, 3: 2, 4: 4, 5: 8, 8: 8, 9: 16}


def _es_headers(raw: bytes) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    i = 0
    while i < len(raw):
        n = raw[i]
        name = raw[i + 1:i + 1 + n].decode("utf-8", "replace")
        kind = raw[i + 1 + n]
        i += 2 + n
        if kind in (6, 7):                       # bytes / string: uint16 length
            (size,) = struct.unpack(">H", raw[i:i + 2])
            value = raw[i + 2:i + 2 + size]
            out[name] = value.decode("utf-8", "replace") if kind == 7 else value
            i += 2 + size
        else:
            i += _ES_VALUE_SIZES[kind]
    return out


def _es_header(name: str, value: str) -> bytes:
    n, v = name.encode(), value.encode()
    return bytes([len(n)]) + n + b"\x07" + struct.pack(">H", len(v)) + v


_ES_CHUNK_HEADERS = (_es_header(":event-type", "chunk")
                     + _es_header(":content-type", "application/json")
                     + _es_header(":message-type", "event"))
_ES_EXCEPTION_HEADERS = (_es_header(":exception-type", "AccessDeniedException")
                         + _es_header(":content-type", "application/json")
                         + _es_header(":message-type", "exception"))


def _es_exception_frame(message: str) -> bytes:
    """AWS EventStream exception frame for a mid-stream cutoff."""
    return _es_encode(_ES_EXCEPTION_HEADERS, json.dumps({"message": message}).encode("utf-8"))


def _es_encode(headers: bytes, payload: bytes) -> bytes:
    prelude = struct.pack(">II", 16 + len(headers) + len(payload), len(headers))
    prelude += struct.pack(">I", zlib.crc32(prelude))
    message = prelude + headers + payload
    return message + struct.pack(">I", zlib.crc32(message))


def _es_messages(resp: Any) -> Iterator[Optional[Tuple[bytes, bytes]]]:
    """``(headers, payload)`` per message; ``None`` once the framing breaks."""
    buffer = b""
    while True:
        while len(buffer) >= 12:
            total, hlen = struct.unpack(">II", buffer[:8])
            if (struct.unpack(">I", buffer[8:12])[0] != zlib.crc32(buffer[:8])
                    or total < 16 + hlen):
                yield None
                return
            if len(buffer) < total:
                break
            message, buffer = buffer[:total], buffer[total:]
            if struct.unpack(">I", message[-4:])[0] != zlib.crc32(message[:-4]):
                yield None
                return
            yield message[12:12 + hlen], message[12 + hlen:-4]
        chunk = resp.read(1024)
        if not chunk:
            if buffer:
                yield None                       # cut mid-message
            return
        buffer += chunk


def _converse_usage(usage: Dict[str, Any]) -> Dict[str, Any]:
    return {ours: usage[theirs] for ours, theirs in (
        ("input_tokens", "inputTokens"), ("output_tokens", "outputTokens"),
        ("cache_read_input_tokens", "cacheReadInputTokens"),
        ("cache_creation_input_tokens", "cacheWriteInputTokens")) if theirs in usage}


def _converse_to_anthropic(kind: str, body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One ConverseStream event as the Anthropic stream event it corresponds to.
    None for an event with nothing in it to judge or mask."""
    index = int(body.get("contentBlockIndex") or 0)
    if kind == "contentBlockStart":
        use = (body.get("start") or {}).get("toolUse")
        if isinstance(use, dict):
            return {"type": "content_block_start", "index": index, "content_block": {
                "type": "tool_use", "id": use.get("toolUseId"), "name": use.get("name"), "input": {}}}
    elif kind == "contentBlockDelta":
        delta = body.get("delta") or {}
        thought = (delta.get("reasoningContent") or {}).get("text")
        if isinstance(delta.get("text"), str):
            inner = {"type": "text_delta", "text": delta["text"]}
        elif isinstance(delta.get("toolUse"), dict):
            inner = {"type": "input_json_delta", "partial_json": str(delta["toolUse"].get("input") or "")}
        elif isinstance(thought, str):
            inner = {"type": "thinking_delta", "thinking": thought}
        else:
            return None
        return {"type": "content_block_delta", "index": index, "delta": inner}
    elif kind == "contentBlockStop":
        return {"type": "content_block_stop", "index": index}
    elif kind == "messageStop":
        return {"type": "message_delta", "delta": {"stop_reason": body.get("stopReason")}}
    return None


_CONVERSE_EVENTS = ("messageStart", "contentBlockStart", "contentBlockDelta", "contentBlockStop",
                    "messageStop", "metadata")


def _anthropic_to_converse(event:Dict[str, Any]) -> Optional[Tuple[str, Dict[str, Any]]]:
    """The way back, for events :func:`_converse_to_anthropic` or a refusal made."""
    at = {"contentBlockIndex": event.get("index") or 0}
    kind = event.get("type")
    if kind == "content_block_start":
        block = event.get("content_block") or {}
        if block.get("type") != "tool_use":
            return None     # Converse opens a text block with its first delta
        return "contentBlockStart", {**at, "start": {"toolUse": {
            "toolUseId": block.get("id"), "name": block.get("name")}}}
    if kind == "content_block_delta":
        delta = event.get("delta") or {}
        if "partial_json" in delta:
            return "contentBlockDelta", {**at, "delta": {"toolUse": {"input": delta["partial_json"]}}}
        if "thinking" in delta:
            return "contentBlockDelta", {**at, "delta": {"reasoningContent": {"text": delta["thinking"]}}}
        return "contentBlockDelta", {**at, "delta": {"text": delta.get("text") or ""}}
    if kind == "content_block_stop":
        return "contentBlockStop", at
    if kind == "message_delta":
        return "messageStop", {"stopReason": (event.get("delta") or {}).get("stop_reason")}
    return None


def _converse_relay(stream: "StreamScreen", resp: Any) -> Iterator[bytes]:
    """ConverseStream through the Anthropic StreamScreen, translated both ways."""
    enforce = stream.screen.mode == "enforce"

    def wrap(sse: bytes) -> bytes:
        out = b""
        for frame in sse.split(b"\n\n"):
            event = _sse_payload(frame + b"\n\n")
            made = _anthropic_to_converse(event) if event is not None else None
            if made is not None:
                out += _es_encode(_es_header(":event-type", made[0])
                                  + _es_header(":content-type", "application/json")
                                  + _es_header(":message-type", "event"), json.dumps(made[1]).encode())
        return out

    for message in _es_messages(resp):
        try:
            if message is None:
                raise ValueError("framing broken")
            headers = _es_headers(message[0])
            body = json.loads(message[1] or b"{}")
            if headers.get(":message-type") != "event":
                body, event = None, None        # an exception: masked below, like any text
            else:
                event = _converse_to_anthropic(str(headers.get(":event-type") or ""), body)
        except Exception as exc:
            sys.stderr.write(f"[prismor-proxy] converse stream could not be read: {exc}\n")
            if enforce:
                stream.blocked.append("Blocked by Prismor: event stream could not be screened")
                break
            if message is not None:
                yield _es_encode(*message)
            continue
        if event is None:
            if isinstance(body, dict) and isinstance(body.get("usage"), dict):
                stream._usage.update(_converse_usage(body["usage"]))
            tail = stream._flush_text()
            masked = stream.screen.redact(message[1].decode("utf-8", "replace")).encode()
            yield (wrap(tail) if tail else b"") + _es_encode(message[0], masked)
            continue
        out = stream.feed(b"data: " + json.dumps(event).encode() + b"\n\n")
        if stream.cut_off:
            yield _es_exception_frame(
                stream.blocked[-1] if stream.blocked else "Blocked by Prismor")
            break
        if out:
            framed = wrap(out)
            if framed:
                yield framed
    if not stream.cut_off:
        tail = stream.flush()
        if tail:
            yield wrap(tail)


def _eventstream_relay(stream: "StreamScreen", resp: Any) -> Iterator[bytes]:
    """Bedrock's InvokeModel stream through the StreamScreen, re-framed."""
    enforce = stream.screen.mode == "enforce"
    nova = False        # Nova streams Converse events, each under its own name

    def wrap(sse: bytes) -> bytes:
        out = b""
        for frame in sse.split(b"\n\n"):
            event = _sse_payload(frame + b"\n\n")
            if event is not None and nova:
                made = _anthropic_to_converse(event)
                event = {made[0]: made[1]} if made is not None else None
            if event is not None:
                data = base64.b64encode(json.dumps(event).encode()).decode()
                out += _es_encode(_ES_CHUNK_HEADERS, json.dumps({"bytes": data}).encode())
        return out

    for message in _es_messages(resp):
        if message is None:
            sys.stderr.write("[prismor-proxy] bedrock event-stream framing broken\n")
            if enforce:
                stream.blocked.append("Blocked by Prismor: event stream could not be screened")
                break
            continue
        raw_headers, payload = message
        headers = _es_headers(raw_headers)
        if headers.get(":message-type") != "event" or headers.get(":event-type") != "chunk":
            # Exceptions (throttling, model errors) can echo the request: mask them.
            masked = stream.screen.redact(payload.decode("utf-8", "replace")).encode()
            yield _es_encode(raw_headers, masked)
            continue
        try:
            inner = base64.b64decode(json.loads(payload)["bytes"])
        except Exception:
            sys.stderr.write("[prismor-proxy] bedrock chunk could not be decoded\n")
            if enforce:                          # unread is not the same as safe
                stream.blocked.append("Blocked by Prismor: stream chunk could not be screened")
                continue
            yield _es_encode(raw_headers, payload)
            continue
        body = _loads_object(inner) or {}
        kinds = [k for k in _CONVERSE_EVENTS if isinstance(body.get(k), dict)]
        if len(kinds) == 1 and stream.provider == "anthropic":
            nova = True
            event = _converse_to_anthropic(kinds[0], body[kinds[0]])
            if event is None and not _names_call(body):     # nothing in it to judge
                if isinstance(body[kinds[0]].get("usage"), dict):
                    stream._usage.update(_converse_usage(body[kinds[0]]["usage"]))
                _mask_in_place(body, stream.screen.redact)
                data = base64.b64encode(json.dumps(body).encode()).decode()
                yield wrap(stream._flush_text()) + _es_encode(
                    raw_headers, json.dumps({"bytes": data}).encode())
                continue
            if event is not None:
                inner = json.dumps(event).encode()
        out = stream.feed(b"data: " + inner + b"\n\n")
        if stream.cut_off:
            yield _es_exception_frame(
                stream.blocked[-1] if stream.blocked else "Blocked by Prismor")
            break
        if out:
            yield wrap(out)
    if not stream.cut_off:
        tail = stream.flush()
        if tail:
            yield wrap(tail)


def _masking_refusal(exc: MaskingError) -> str:
    return f"Blocked by Prismor: {exc}, so the request was not sent (fail-closed)"


def _loads_object(raw: bytes) -> Optional[Dict[str, Any]]:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
    except Exception:
        return None
    return parsed if isinstance(parsed, dict) else None


def _mask_in_place(node: Any, redact: Callable[[str], str]) -> None:
    """Walk a decoded payload and mask every string in it."""
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(value, str):
                node[key] = redact(value)
            else:
                _mask_in_place(value, redact)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            if isinstance(value, str):
                node[index] = redact(value)
            else:
                _mask_in_place(value, redact)


def _mask_pii(raw: bytes, settings: Any) -> bytes:
    """``raw`` with personal data masked, byte-identical when there is none.
    Bytes that are not text (an uploaded image or PDF) are not read."""
    from prismor.runtime.pii import mask_tree
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    try:
        node = json.loads(text)
    except ValueError:
        return str(mask_tree(text, settings)).encode("utf-8")
    masked = mask_tree(node, settings)
    return raw if masked == node else json.dumps(masked).encode("utf-8")


def _same_json(a: bytes, b: bytes) -> bool:
    """Same JSON value, and ``a`` repeats no key (a parser keeps only the last,
    so what was judged may not be what another parser would read)."""
    def pairs(items: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out = dict(items)
        if len(out) != len(items):
            raise ValueError("duplicate key")
        return out
    try:
        return json.loads(a, object_pairs_hook=pairs) == json.loads(b)
    except ValueError:
        return False


def _mask_raw(raw: bytes, redact: Callable[[str], str]) -> bytes:
    """``raw`` with its strings masked. Byte-identical when there is nothing to
    mask, and left alone when it is not text (an uploaded image, audio)."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    try:
        node = [json.loads(text)]
    except ValueError:
        return redact(text).encode("utf-8")     # JSONL, a form, a multipart of text parts
    before = json.dumps(node)
    _mask_in_place(node, redact)
    return raw if json.dumps(node) == before else json.dumps(node[0]).encode()


def _strip_blocked_calls(provider: str, body: Dict[str, Any],
                         blocked: Dict[Any, str], rename: bool = False) -> Dict[str, Any]:
    """Replace denied tool calls with the refusal text, in place.

    ``blocked`` is keyed per call (see ``_denial``) so a denied call never takes
    an allowed sibling of the same name down with it.
    """
    if provider == "google":
        for candidate in (_cloudcode_response(body) or body).get("candidates") or []:
            content = (candidate or {}).get("content") or {}
            parts, kept_call = [], False
            for part in content.get("parts") or []:
                call = part.get("functionCall") if isinstance(part, dict) else None
                reason = _denial(blocked, call, (call or {}).get("name")) if isinstance(call, dict) else None
                if reason:
                    parts.append({"text": reason})
                else:
                    kept_call = kept_call or isinstance(call, dict)
                    parts.append(part)
            content["parts"] = parts
            if not kept_call:
                # A turn that no longer proposes a call must not still claim it
                # stopped to make one, or the SDK waits for a tool result that
                # is never coming.
                candidate["finishReason"] = "STOP"
        return body
    if isinstance(body.get("content"), list):
        content = []
        body_blocks = list(body["content"])
        for block in body_blocks:
            reason = (_denial(blocked, block, block.get("name"))
                      if isinstance(block, dict) and block.get("type") == "tool_use" else None)
            if reason and rename and reason != AUX_REFUSAL:
                # A Claude Code main turn: keep it a tool_use turn (see
                # _blocked_tool_block), so stop_reason stays tool_use below.
                content.append(_blocked_tool_block(str(block.get("id") or ""),
                                                   str(block.get("name") or ""), reason))
            elif reason:
                content.append(_refused_tool_block(provider, block, reason))
            else:
                content.append(block)
        body["content"] = content
        refused = any(
            _denial(blocked, b, b.get("name")) for b in body_blocks
            if isinstance(b, dict) and b.get("type") == "tool_use")
        kept_tool = any(isinstance(b, dict) and b.get("type") == "tool_use" for b in content)
        # Only end the turn when no call is left to run; a kept sibling still
        # needs stop_reason tool_use or the client never executes it.
        if refused and not kept_tool:
            body["stop_reason"] = "end_turn"
    converse = _converse_message(body)
    if converse:
        blocks = [b for b in converse.get("content") or [] if isinstance(b, dict)]
        reasons = [_denial(blocked, b["toolUse"], b["toolUse"].get("name"))
                   if isinstance(b.get("toolUse"), dict) else None for b in blocks]
        converse["content"] = [{"text": r} if r else b for b, r in zip(blocks, reasons)]
        if any(reasons) and not any("toolUse" in b for b in converse["content"]):
            body["stopReason"] = "end_turn"
    for choice in _chat_choices(body):
        message = (choice or {}).get("message") or {}
        kept, refusals = [], []
        for call in message.get("tool_calls") or []:
            reason = _denial(blocked, call, ((call or {}).get("function") or {}).get("name"))
            if reason:
                refusals.append(reason)
            else:
                kept.append(call)
        legacy = message.get("function_call")
        legacy_reason = (_denial(blocked, legacy, legacy.get("name"))
                         if isinstance(legacy, dict) else None)
        if legacy_reason:
            # The pre-tools function_call shape: judged above, so drop it too,
            # or a denied call is logged as blocked and still handed over.
            message.pop("function_call", None)
            refusals.append(legacy_reason)
        if refusals:
            if "tool_calls" in message:
                message["tool_calls"] = kept
            message["content"] = "\n".join(
                filter(None, [message.get("content") or ""] + refusals))
            if not kept:
                message.pop("tool_calls", None)
                if "function_call" not in message:
                    # Mistral on Bedrock calls it stop_reason.
                    choice["stop_reason" if "stop_reason" in choice
                           and "finish_reason" not in choice else "finish_reason"] = "stop"
    for holder in _cohere_bodies(body):
        top = [c for c in holder["tool_calls"] if isinstance(c, dict)]
        reasons = [_denial(blocked, c, c.get("name")) for c in top]
        if any(reasons):
            holder["tool_calls"] = [c for c, r in zip(top, reasons) if not r]
            holder["text"] = "\n".join(filter(None, [holder.get("text"), *reasons]))
            for turn in holder.get("chat_history") or []:     # repeats the calls
                if isinstance(turn, dict):
                    turn.pop("tool_calls", None)
    # Responses API: tool calls are top-level output items, not inside a
    # message. Without this branch a denied call is recorded as blocked but
    # still handed back to the agent -- and gpt-6-luna forces this endpoint for
    # any request with tools, so enforce mode was silently a no-op for it.
    items = body.get("output")

    def _denied_reason(item: Any) -> Optional[str]:
        call = _response_item_call(item)
        return _denial(blocked, item, call[0]) if call is not None else None

    if isinstance(items, list) and any(_denied_reason(i) for i in items):
        kept_items, refusals = [], []
        for item in items:
            reason = _denied_reason(item)
            if reason:
                refusals.append(reason)
            else:
                kept_items.append(item)
        # A message item carrying the refusal, so an agent that reads output
        # text learns why instead of retrying a call it never sees. The id is
        # required: the Vercel AI SDK rejects an output item without one.
        if refusals:
            kept_items.append({"id": f"msg_prismor_{len(kept_items)}",
                               "type": "message", "role": "assistant", "status": "completed",
                               "content": [{"type": "output_text", "text": "\n".join(refusals), "annotations": []}]})
        body["output"] = kept_items
        if not any(_response_item_call(i) is not None for i in kept_items):
            body["status"] = "completed"
    return body


def _meter(screen: Screen, body: Dict[str, Any], model: str, session_id: str = "",
           subject: Optional[str] = None, t0: Optional[float] = None,
           on_cost: Optional[Callable[[float], None]] = None) -> None:
    """Record token usage against the session. Best-effort, never fatal.

    ``session_id`` is this request's conversation, not the proxy's process
    session: without it a buffered response's tokens landed on the pid-keyed
    log session instead of the chat the caller was in. The streaming path
    already threads it (StreamScreen.session_id)."""
    usage = body.get("usage")
    if not isinstance(usage, dict):
        usage = body.get("usageMetadata")   # Gemini's name for the same thing
    if not isinstance(usage, dict) and "prompt_eval_count" in body:     # Ollama
        usage = {"prompt_tokens": body["prompt_eval_count"],
                 "completion_tokens": body.get("eval_count") or 0}
    if isinstance(usage, dict) and "inputTokens" in usage:
        usage = _converse_usage(usage)
    if not isinstance(usage, dict) or (session_id or screen.session_id) in screen.hooked:
        return
    try:
        import uuid
        from prismor.runtime.token_usage import record_llm_usage
        cost = record_llm_usage(
            workspace=screen.workspace,
            session_id=session_id or screen.session_id,
            agent=PROXY_AGENT,
            agent_name=screen.agent_name,
            model=_billed_model(model, _served_fields(body).get("model")),
            usage=usage,
            service_tier=_served_fields(body).get("service_tier", ""),
            message_id=str(body.get("id") or body.get("responseId") or uuid.uuid4()),
            subject=_subject_id(subject),
            latency_ms=int(1000 * (time.monotonic() - t0)) if t0 is not None else None,
        )
        if cost and on_cost:
            on_cost(cost)
    except Exception:
        pass


def _served_fields(obj: Any) -> Dict[str, str]:
    """The model and service tier a response says it ran on: OpenAI chat and
    Anthropic ``model``, Gemini ``modelVersion``, OpenAI ``service_tier``."""
    if not isinstance(obj, dict):
        return {}
    out = {}
    model = obj.get("model") or obj.get("modelVersion")
    if isinstance(model, str) and model:
        out["model"] = model
    tier = obj.get("service_tier")
    if isinstance(tier, str) and tier:
        out["service_tier"] = tier
    return out


def _billed_model(requested: str, served: Optional[str]) -> str:
    """Price what answered, not what was asked for: an alias, ``openrouter/auto``
    or an Azure deployment name resolves to a real model only in the response.
    Keeps the requested id when the served one has no price and it does."""
    if not served or served == requested:
        return requested
    try:
        from prismor.runtime.pricing import price_for
        if price_for(served, fetch=False) is None and price_for(requested, fetch=False) is not None:
            return requested
    except Exception:
        pass
    return served


def _subject_id(subject: Optional[str]) -> str:
    """The user id a virtual key's subject resolves to (for per-user budgets)."""
    if not subject:
        return ""
    try:
        from prismor.runtime.principal import resolve_subject
        return str(getattr(resolve_subject(subject), "user_id", "") or "")
    except Exception:
        return ""


# ── entry point ──────────────────────────────────────────────────────────────

def install_background_sinks(maxsize: int = 10000) -> "queue.Queue[Any]":
    """Ship telemetry (sink dispatch + org heartbeat) from one background worker.

    ``evaluate_tool_call`` hands findings to ``sinks.dispatch`` inline, which
    is right for a hook: the process exits as soon as it answers, so there is
    no later to ship them in. The proxy is a long-lived server, and inline it
    put a control-plane POST (up to a 6s timeout, never skipped for a block)
    inside every turn, under the lock that serializes evaluation. Measured on
    ElevenLabs: blocked turns took 2-12s, past the platform's turn timeout, so
    it retried and the caller heard nothing.

    One worker keeps delivery order; a full queue falls back to sending inline
    rather than dropping. ``run_proxy`` drains the queue on the way out.
    """
    from prismor.runtime import sinks

    existing = getattr(sinks.dispatch, "queue", None)
    if existing is not None:
        return existing
    inline = sinks.dispatch
    pending: "queue.Queue[Any]" = queue.Queue(maxsize=maxsize)

    def _worker() -> None:
        while True:
            args, kwargs = pending.get()
            try:
                call = kwargs.pop("_call", None)
                if call is not None:
                    fn, fargs, fkwargs = call
                    fn(*fargs, **fkwargs)
                else:
                    inline(*args, **kwargs)
            except Exception as exc:  # dispatch already swallows; belt and braces
                sys.stderr.write(f"[prismor-proxy] telemetry error: {exc}\n")
            finally:
                pending.task_done()

    def dispatch(*args: Any, **kwargs: Any) -> None:
        try:
            pending.put_nowait((args, kwargs))
        except queue.Full:
            inline(*args, **kwargs)

    dispatch.queue = pending  # type: ignore[attr-defined]
    dispatch.inline = inline  # type: ignore[attr-defined]
    threading.Thread(target=_worker, name="prismor-proxy-sinks", daemon=True).start()
    sinks.dispatch = dispatch

    # The org heartbeat flush is the same kind of upload, reached from
    # runtime.evaluate_tool_call rather than through dispatch: measured at
    # 1.3s on the request path against a slow control plane. Its result is
    # unused there, so it can ride the same worker. (The remote-policy version
    # check stays inline on purpose: it is how an org kill switch arrives.)
    try:
        from prismor.runtime.enterprise import heartbeat

        flush_inline = heartbeat.maybe_flush

        def maybe_flush(*args: Any, **kwargs: Any) -> bool:
            if kwargs.get("force"):          # process exit: must run now
                return flush_inline(*args, **kwargs)
            try:
                pending.put_nowait(((), {"_call": (flush_inline, args, kwargs)}))
            except queue.Full:
                return flush_inline(*args, **kwargs)
            return True

        heartbeat.maybe_flush = maybe_flush
    except Exception:
        pass
    sinks.run_sink_hook("start_background")
    return pending


def warm_up(workspace: Optional[Path] = None) -> float:
    """Pay the cold start before the first caller does. Returns seconds taken.

    The first evaluation in a fresh process imports and loads everything (the
    policy engine and its YAML, the threat feed, the semantic guard): measured
    24-30s on a loaded host, which on a voice line is the first caller hearing
    nothing. Warms the *pure* pieces only -- PolicyEngine.evaluate returns
    findings and records nothing -- so no session, audit-trail record,
    heartbeat or telemetry is written for a call that never happened.
    """
    t0 = time.monotonic()
    try:
        from prismor.runtime.feed import load_feed
        from prismor.runtime.policy_engine import PolicyEngine
        engine = PolicyEngine(workspace=workspace)
        engine.evaluate({"type": "prompt", "agent_event": "prompt",
                         "prompt": "warm-up: what is the status of order A1001?"}, 0)
        load_feed()
    except Exception as exc:
        sys.stderr.write(f"[prismor-proxy] warm-up skipped: {exc}\n")
    return time.monotonic() - t0


def drain_background_sinks(timeout: float = 5.0) -> None:
    """Give queued telemetry a bounded chance to ship before the process exits."""
    from prismor.runtime import sinks

    pending = getattr(sinks.dispatch, "queue", None)
    if pending is None:
        return
    deadline = time.monotonic() + timeout
    while pending.unfinished_tasks and time.monotonic() < deadline:
        time.sleep(0.05)


def default_config_path() -> Path:
    home = os.environ.get("PRISMOR_HOME") or str(Path.home() / ".prismor")
    return Path(home) / "proxy.json"


def parse_ttl(text: str) -> int:
    """``90``, ``30m``, ``2h`` or ``1d`` -> seconds. Raises ValueError."""
    t = str(text).strip().lower()
    unit = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(t[-1:], None)
    seconds = int(float(t[:-1]) * unit) if unit else int(float(t))
    if seconds <= 0:
        raise ValueError("ttl must be positive")
    return seconds


def mint_task_key(config_path: Path, task: str, ttl: str = "8h", max_usd: Optional[float] = None,
                  subject: str = "", upstream: str = "") -> Tuple[str, Dict[str, Any]]:
    """Add a key that works for one task: ``expires`` after ``ttl``, optionally
    capped at ``max_usd``. Returns ``(key, entry)``. A running proxy picks it up
    on its next request. Expired keys more than a day old are dropped here."""
    import secrets
    if not re.fullmatch(r"[\w.:-]{1,80}", task or ""):
        raise ValueError("task must be 1-80 characters of letters, digits and . _ : -")
    try:
        cfg = json.loads(config_path.read_text(encoding="utf-8")) if config_path.exists() else {}
    except (OSError, ValueError) as exc:
        raise ProxyConfigError(f"cannot read proxy config {config_path}: {exc}") from exc
    keys = cfg.setdefault("keys", {})
    now = time.time()
    for k in [k for k, m in keys.items() if isinstance(m, dict)
              and isinstance(m.get("expires"), (int, float)) and m["expires"] < now - 86400]:
        del keys[k]
    entry: Dict[str, Any] = {"subject": subject or f"task:{task}", "task": task,
                             "expires": int(now) + parse_ttl(ttl)}
    if upstream:
        entry["upstream"] = upstream
    if max_usd is not None:
        entry["max_usd"] = float(max_usd)
    key = "psk_task_" + secrets.token_hex(16)
    keys[key] = entry
    config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = config_path.with_suffix(config_path.suffix + ".tmp")
    tmp.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)           # holds keys
    tmp.replace(config_path)
    return key, entry


def default_workspace() -> Path:
    """Where the proxy reads policy and stores sessions when none is given.

    Deliberately *not* ``Path.cwd()``. The proxy is a long-lived server
    governing some other agent's traffic, so the directory it happens to be
    launched from has nothing to do with what it screens - but the
    instruction-file scan reads that directory's CLAUDE.md / AGENTS.md and
    attributes what it finds to every event. Start it from a security repo
    whose own docs quote the attack strings its rules match and every request
    is refused with ``source: project_memory``, which reads as a false
    positive on the agent and is not one. A neutral home-owned directory keeps
    the surface judging only the traffic; ``--workspace`` opts into a repo's
    policy on purpose.
    """
    home = os.environ.get("PRISMOR_HOME") or str(Path.home() / ".prismor")
    ws = Path(home) / "surfaces" / "proxy"
    ws.mkdir(parents=True, exist_ok=True)
    try:
        return ws.resolve()
    except OSError:
        return ws


def build_proxy_server(host: str = "127.0.0.1", port: int = 7080,
                       workspace: Optional[Path] = None, mode: str = "observe",
                       config_path: Optional[Path] = None,
                       session_id: str = "", agent_name: str = "",
                       judge_budget_ms: int = 0, judge: str = ""):
    """Configure the handler and bind. Returns (server, workspace, warm_s, config).

    Split out of :func:`run_proxy` so ``prismor proxy -- <agent>`` (warp.py) can
    start the same proxy on a kernel-picked port without printing over the
    agent's terminal.
    """
    if judge:
        # Read by the semantic layer when the policy names no provider of its own.
        os.environ["PRISMOR_SEMANTIC_PROVIDER"] = judge
    if judge_budget_ms > 0:
        # Read by the semantic layer when the policy sets no budget_ms of its own.
        os.environ["PRISMOR_SEMANTIC_BUDGET_MS"] = str(int(judge_budget_ms))
    ws = workspace or default_workspace()
    try:
        ws = ws.resolve()
    except OSError:
        pass
    config = ProxyConfig.load(config_path if config_path is not None
                              else default_config_path())
    ProxyHandler.config = config
    install_background_sinks()
    warm = warm_up(ws)
    ProxyHandler.screen = Screen(
        workspace=ws, mode=mode,
        session_id=session_id or os.environ.get("PRISMOR_SESSION_ID")
        or f"proxy-{int(time.time())}-{os.getpid()}",
        agent_name=agent_name,
    )

    ProxyHandler.screen.local_disk = _is_loopback_host(host)
    ProxyHandler.screen.client_cwd = workspace is None and _is_loopback_host(host)
    server = _ThreadingHTTPServer((host, port), ProxyHandler)
    return server, ws, warm, config


def _is_loopback_host(host: str) -> bool:
    import ipaddress
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def shutdown_proxy() -> None:
    """Flush anything still inside the debounce window."""
    ProxyHandler.screen._writer_stop.set()
    if ProxyHandler.screen._writer.is_alive():
        ProxyHandler.screen._writer.join(timeout=2.0)
    ProxyHandler.screen.snapshot()
    drain_background_sinks()


def run_proxy(host: str = "127.0.0.1", port: int = 7080,
              workspace: Optional[Path] = None, mode: str = "observe",
              config_path: Optional[Path] = None,
              session_id: str = "", agent_name: str = "",
              judge_budget_ms: int = 0, judge: str = "") -> None:
    """Start the LLM proxy (blocking)."""
    server, ws, warm, config = build_proxy_server(
        host, port, workspace=workspace, mode=mode, config_path=config_path,
        session_id=session_id, agent_name=agent_name,
        judge_budget_ms=judge_budget_ms, judge=judge)
    base = f"http://{host}:{port}"
    print(f"[prismor] proxy listening on {base}  (mode: {mode})")
    sys.stderr.write(f"[prismor] listening on {base} mode={mode}\n")
    sys.stderr.flush()
    sys.stdout.flush()
    print(f"[prismor] workspace: {ws}")
    print(f"[prismor] warmed up in {warm:.1f}s")
    if os.environ.get("PRISMOR_SEMANTIC_PROVIDER"):
        print(f"[prismor] LLM judge: {os.environ['PRISMOR_SEMANTIC_PROVIDER']} "
              "unless policy sets semantic_guard.provider")
    if os.environ.get("PRISMOR_SEMANTIC_BUDGET_MS"):
        print(f"[prismor] LLM judge budget: {os.environ['PRISMOR_SEMANTIC_BUDGET_MS']}ms per event "
              "unless policy sets semantic_guard.budget_ms")
    if config.keys:
        print(f"[prismor] virtual keys: {len(config.keys)} "
              "(client keys swapped for provider credentials)")
    else:
        print("[prismor] auth pass-through (no virtual keys configured)")
    print(f"[prismor] point an agent at it:  ANTHROPIC_BASE_URL={base} claude")
    print(f"[prismor]                        codex -c openai_base_url={base}/v1"
          "   (Codex ignores OPENAI_BASE_URL)")
    print(f"[prismor]                        genai.Client(http_options="
          f"types.HttpOptions(base_url='{base}'))")
    print(f"[prismor]                        A2A client base URL={base}")
    # Agents whose hooks do not fire (or not everywhere) are governed only here,
    # and each takes the base URL a different way (each verified live).
    print(f"[prismor]   qwen / openclaw / hermes:  OPENAI_BASE_URL={base}/v1")
    print(f"[prismor]   goose:                     OPENAI_HOST={base}")
    print(f"[prismor]   Continue CLI (cn):         apiBase: {base}/v1   (model entry in config.yaml)")
    print(f"[prismor]   crush:                     \"providers\": {{\"openai\": {{\"base_url\": \"{base}/v1\"}}}}"
          "   (crush.json; it ignores OPENAI_BASE_URL)")
    print("[prismor]   or skip the base URL:      prismor proxy -- claude   (keeps first-party features)")
    def _stop(signum, _frame):
        # SIGTERM is how a container stops, so the flush has to hang off the
        # signal rather than only off KeyboardInterrupt.
        raise KeyboardInterrupt

    for _sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(_sig, _stop)
        except (ValueError, OSError):
            pass  # not the main thread, or the platform lacks the signal

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[prismor] proxy stopped.")
    finally:
        shutdown_proxy()


if __name__ == "__main__":
    import argparse as _ap
    _p = _ap.ArgumentParser(description="Prismor LLM policy proxy")
    _p.add_argument("--host", default="127.0.0.1")
    _p.add_argument("--port", type=int, default=7080)
    _p.add_argument("--mode", choices=["observe", "enforce"], default="observe")
    _p.add_argument("--workspace", default=None)
    _p.add_argument("--config", default=None)
    _a = _p.parse_args()
    run_proxy(host=_a.host, port=_a.port, mode=_a.mode,
              workspace=Path(_a.workspace) if _a.workspace else None,
              config_path=Path(_a.config) if _a.config else None)
