"""Result-side redaction, shared by every surface that can see tool output.

A pre-action hook can only refuse: it sees the request, never what comes back.
Surfaces that carry the *response* — the MCP gateway, the mirrored built-ins,
the evaluation server — can do better than refuse, by repairing the output so a
credential sitting in ordinary source never reaches the model's context. That
capability is the whole argument for the mirror, and it should not be
re-implemented once per surface.

Two passes, cheapest first: the cloak store is an exact-value substring swap,
the data-boundary classifier is pattern work over the same text. A third pass
runs only when ``settings.pii`` is enabled with ``action: redact`` and
``mode: enforce``. That pass is the optional Presidio detector; it is not
imported otherwise.

Best-effort by contract
-----------------------
Redaction never raises and never fails a call closed. Pre-call policy has
already had its say, and the result scan still gets a vote; turning a masking
failure into a refusal would trade a small information leak for an outage,
which is the wrong trade for a tool that sits in the critical path of every
call an agent makes. A pass that breaks says so once on stderr.

The model proxy is the exception. What it masks is about to leave for a third
party, so it passes ``strict=True``, gets :class:`MaskingError`, and in enforce
mode does not send the request.

The bash twin
-------------
``cloaking/hooks/scrub-stream.sh`` does the equivalent job for Claude's
PostToolUse stream. It stays shell on purpose — that path is latency-critical
and cannot afford a Python start-up per call — so the two are kept in parity by
test, not by sharing code.
"""
from __future__ import annotations

import re
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


_URL_PASSWORD = re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.\-]*://[^\s:/@]+:)([^\s@/]+)(@)")

#: How long one policy engine serves callers that did not pass their own. A
#: body is masked string by string and an engine costs two ``git config``
#: subprocesses; a few seconds keeps policy edits prompt.
_ENGINE_TTL = 5.0
_ENGINES: Dict[str, Tuple[Any, float]] = {}
_ENGINES_LOCK = threading.Lock()


_WARNED: set = set()


class MaskingError(RuntimeError):
    """A masking pass broke, so the text may still hold what it should have masked."""


def _pass_failed(what: str, exc: Optional[BaseException], strict: bool) -> None:
    reason = exc.__class__.__name__ if exc else "policy unavailable"    # never the text
    if strict:
        raise MaskingError(f"{what} could not be masked ({reason})") from exc
    if (what, reason) not in _WARNED:
        _WARNED.add((what, reason))
        sys.stderr.write(f"[prismor] {what} could not be masked ({reason})\n")


def policy_engine(workspace: Optional[Path] = None) -> Any:
    """A recently built ``PolicyEngine`` for ``workspace``, or None if it fails."""
    key = str(workspace or "")
    now = time.monotonic()
    with _ENGINES_LOCK:
        cached = _ENGINES.get(key)
    if cached and now - cached[1] < _ENGINE_TTL:
        return cached[0]
    try:
        from prismor.runtime.policy_engine import PolicyEngine
        engine = PolicyEngine(workspace=Path(workspace) if workspace else None)
    except Exception:
        return None  # data_boundary.redact_payload builds its own; masking must not fail open
    with _ENGINES_LOCK:
        _ENGINES[key] = (engine, now)
    return engine


def mask_pii(value: Any, workspace: Optional[Path] = None) -> Any:
    """``value`` as it may be sent to a model or to Prismor under ``settings.pii``.

    Raises when the policy cannot be read, so a caller sends nothing instead.
    """
    engine = policy_engine(workspace)
    if engine is None:
        raise RuntimeError("policy unavailable; personal data could not be masked")
    if not engine.pii.masks_model_input(True):
        return value
    from prismor.runtime.pii import mask_tree
    return mask_tree(value, engine.pii, content=True)


def is_placeholder_password(value: str, host: str) -> bool:
    """A URL password nobody can use: a template slot, or a local or example host."""
    from prismor.runtime.data_boundary import (
        _FORMAT_SLOT_RE, _PLACEHOLDER_RE, _is_unreachable_host)
    return bool(_is_unreachable_host(host) or _FORMAT_SLOT_RE.match(value)
                or _PLACEHOLDER_RE.match(value))


def _mask_url_password(m: "re.Match[str]") -> str:
    """Mask a URL password unless the host or the value's shape rules it out.

    Weak words do not: "hunter2", or a user called "user", on a real host is
    still that database's password.
    """
    try:
        rest = re.match(r"[^\s/?#'\"]*", m.string[m.end():])
        if is_placeholder_password(m.group(2), rest.group(0)):
            return m.group(0)
    except Exception:
        pass
    return f"{m.group(1)}[REDACTED:secret]{m.group(3)}"


def redact_text(
    text: str,
    *,
    workspace: Optional[Path] = None,
    data_boundary: bool = True,
    engine: Any = None,
    pii_notes: Optional[List[Any]] = None,
    strict: bool = False,
) -> Tuple[str, bool]:
    """Mask cloak secrets and classified data-boundary values in ``text``.

    Returns ``(text, changed)``. ``data_boundary=False`` runs cloak masking
    only — the split matters because ``prismor pause`` suspends *policy*
    (data boundary) while cloak masking keeps running: a paused agent must
    still not have raw secret values pushed into its context.

    ``engine`` is the ``PolicyEngine`` the caller already built for this call
    (every ``Decision`` carries one). Without it the workspace's engine comes
    from a short-lived cache, so every caller (gateway logs, judge text, ACP)
    gets the same data-boundary and PII masking as the decision path.

    ``strict`` raises :class:`MaskingError` when a pass breaks, instead of
    returning text that pass did not mask.
    """
    if not isinstance(text, str) or not text:
        return text, False
    original = text
    if engine is None and data_boundary:
        engine = policy_engine(workspace)
        if engine is None and strict:
            _pass_failed("organization data", None, strict)

    try:
        from prismor.runtime.cloaking.runtime import mask_unregistered_keys, scrub_text
        text = scrub_text(mask_unregistered_keys(text))
    except Exception as exc:
        _pass_failed("registered secrets", exc, strict)

    # A password inside a connection URL (postgres://user:pass@host) is a
    # secret wherever it appears; the cloak vault only knows registered values
    # and the data-boundary classifier did not treat it as one (#542). Runs
    # with cloak masking, i.e. also while policy is paused.
    # Placeholder and loopback credentials (user:password@localhost) are left
    # as they are, by the same test the data-boundary classifier uses: they
    # sit in .env.example files and READMEs the agent must read back verbatim.
    text = _URL_PASSWORD.sub(_mask_url_password, text)

    if data_boundary:
        try:
            from prismor.runtime.data_boundary import redact_payload
            redacted = redact_payload(
                text, workspace=workspace,
                policy=getattr(engine, "data_boundary", None))
            if isinstance(redacted, str):
                text = redacted
        except Exception as exc:
            _pass_failed("credentials", exc, strict)
    else:
        # Vendor-shaped credentials (sk-proj-…, ghp_…, AKIA…) are secrets
        # whether or not anyone vaulted them, so they are masked with the
        # cloak layer -- observe, paused and all -- not only under enforce.
        try:
            from prismor.runtime.data_boundary import classify, redact_command
            ms = [m for m in classify(text, context="body")
                  if m.kind == "secret" and not m.synthetic]
            if ms:
                text, _ = redact_command(text, ms)
        except Exception as exc:
            _pass_failed("credentials", exc, strict)

    # Opt-in NER pass. A disabled stanza (the default) is one attribute
    # check and does not import Presidio. Pause suspends it with the rest
    # of policy: callers pass data_boundary=False while cloak masking stays.
    pii = getattr(engine, "pii", None) if engine is not None else None
    if (
        data_boundary
        and pii is not None
        and getattr(pii, "enabled", False)
        and getattr(pii, "action", "") == "redact"
        and getattr(pii, "mode", "") == "enforce"
    ):
        try:
            from prismor.runtime.pii import anonymize, detect
            found = detect(text, pii)
            if pii_notes is not None and hasattr(pii_notes, "scanned"):
                pii_notes.scanned = True
            if found.hits:
                updated = anonymize(text, found.hits, pii.mask_style)
                if updated != text:
                    if pii_notes is not None:
                        pii_notes.extend(found.hits)
                        if hasattr(pii_notes, "backend"):
                            if found.backend == "regex" or not pii_notes.backend:
                                pii_notes.backend = found.backend
                            if found.fallback_reason:
                                pii_notes.fallback = found.fallback_reason
                    text = updated
        except Exception as exc:
            _pass_failed("personal data", exc, strict)

    return text, text != original


#: How far ``redact_payload_values`` descends. Framework result objects nest a
#: few levels (a result wrapper holding a list of models holding strings); past
#: that a payload is more likely a graph than a document, and a bounded walk is
#: what keeps a self-referencing result object from hanging the tool call.
_MAX_DEPTH = 8


def redact_payload_values(
    payload: Any,
    *,
    workspace: Optional[Path] = None,
    data_boundary: bool = True,
    engine: Any = None,
    pii_notes: Optional[List[Any]] = None,
) -> Tuple[Any, bool]:
    """``redact_text`` over every string leaf of a dict/list/str payload.

    Objects carrying a ``__dict__`` (pydantic models, framework result
    wrappers) are redacted **in place** on their string attributes: once a
    framework has wrapped a tool result it is rarely a bare string any more,
    and rebuilding an arbitrary class from its fields is a guess this cannot
    afford to get wrong. An attribute that refuses assignment (frozen model,
    ``__slots__``, computed property) is left as it was rather than failing
    the call.
    """
    changed = False

    def _walk(x: Any, depth: int) -> Any:
        nonlocal changed
        if isinstance(x, str):
            out, hit = redact_text(x, workspace=workspace,
                                   data_boundary=data_boundary, engine=engine,
                                   pii_notes=pii_notes)
            changed = changed or hit
            return out
        if depth >= _MAX_DEPTH:
            return x
        if isinstance(x, dict):
            return {k: _walk(v, depth + 1) for k, v in x.items()}
        if isinstance(x, list):
            return [_walk(v, depth + 1) for v in x]
        if isinstance(x, tuple):
            return tuple(_walk(v, depth + 1) for v in x)
        attrs = getattr(x, "__dict__", None)
        if isinstance(attrs, dict) and not isinstance(x, type):
            for key, value in list(attrs.items()):
                if key.startswith("__"):
                    continue
                walked = _walk(value, depth + 1)
                if walked is value:
                    continue
                try:
                    setattr(x, key, walked)
                except Exception:
                    pass
        return x

    return _walk(payload, 0), changed


def redact_tool_result(
    result: Any,
    *,
    workspace: Optional[Path] = None,
    data_boundary: bool = True,
    engine: Any = None,
    pii_notes: Optional[List[Any]] = None,
) -> Any:
    """Result-side redaction for an in-process SDK adapter. Never raises.

    An adapter holds the tool's return value before the framework hands it to
    the model — the one point in a framework agent where a credential sitting
    in ordinary source can still be masked. Adapters call this rather than
    :func:`redact_payload_values` directly so "best effort, never fail the call
    closed" is written once instead of once per adapter.
    """
    try:
        redacted, _ = redact_payload_values(
            result, workspace=workspace, data_boundary=data_boundary,
            engine=engine, pii_notes=pii_notes)
        return redacted
    except Exception:
        return result


def redact_mcp_result(
    result: Any,
    *,
    workspace: Optional[Path] = None,
    data_boundary: bool = True,
    engine: Any = None,
    pii_notes: Optional[List[Any]] = None,
) -> Tuple[Any, bool]:
    """Redact the text blocks of an MCP ``tools/call`` result.

    Only ``content[].text``, the ``text`` of an embedded resource
    (``content[].resource.text``) and ``structuredContent`` are touched: other
    block kinds (images, resource links) are returned untouched rather than
    guessed at, and a result that is not shaped like an MCP result passes
    through unchanged.

    ``structuredContent`` matters as much as ``content``. Servers built on the
    MCP SDK's output schemas return the same payload twice, and a client that
    prefers the structured copy would be handed the very credential the text
    copy just had masked out.
    """
    if not isinstance(result, dict):
        return result, False
    content = result.get("content")
    structured = result.get("structuredContent")
    if not isinstance(content, list):
        if structured is None:
            return result, False
        content = []

    changed = False
    out: List[Any] = []
    for block in content:
        if isinstance(block, dict):
            if isinstance(block.get("text"), str):
                text, hit = redact_text(
                    block["text"], workspace=workspace, data_boundary=data_boundary,
                    engine=engine, pii_notes=pii_notes)
                if hit:
                    changed = True
                    block = {**block, "text": text}
            # An embedded resource (``type: "resource"``) keeps its text one
            # level down, under ``resource.text``.
            res = block.get("resource")
            if isinstance(res, dict) and isinstance(res.get("text"), str):
                text, hit = redact_text(
                    res["text"], workspace=workspace, data_boundary=data_boundary,
                    engine=engine, pii_notes=pii_notes)
                if hit:
                    changed = True
                    block = {**block, "resource": {**res, "text": text}}
        out.append(block)

    structured_out = structured
    if structured is not None:
        structured_out, hit = _redact_tree(
            structured, workspace=workspace, data_boundary=data_boundary,
            engine=engine, pii_notes=pii_notes)
        changed = changed or hit

    if not changed:
        return result, False
    new = {**result}
    if result.get("content") is not None:
        new["content"] = out
    if structured is not None:
        new["structuredContent"] = structured_out
    return new, True


def _redact_tree(
    node: Any,
    *,
    workspace: Optional[Path] = None,
    data_boundary: bool = True,
    engine: Any = None,
    pii_notes: Optional[List[Any]] = None,
) -> Tuple[Any, bool]:
    """Redact every string in a JSON tree. Keys are left alone — a credential
    lives in a value, and rewriting keys would break the schema the client is
    parsing against."""
    if isinstance(node, str):
        return redact_text(
            node, workspace=workspace, data_boundary=data_boundary,
            engine=engine, pii_notes=pii_notes)
    if isinstance(node, dict):
        out: Dict[str, Any] = {}
        changed = False
        for key, value in node.items():
            out[key], hit = _redact_tree(
                value, workspace=workspace, data_boundary=data_boundary,
                engine=engine, pii_notes=pii_notes)
            changed = changed or hit
        return (out, True) if changed else (node, False)
    if isinstance(node, list):
        items = []
        changed = False
        for value in node:
            item, hit = _redact_tree(
                value, workspace=workspace, data_boundary=data_boundary,
                engine=engine, pii_notes=pii_notes)
            items.append(item)
            changed = changed or hit
        return (items, True) if changed else (node, False)
    return node, False
