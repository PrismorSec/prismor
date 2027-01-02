"""Task-based tool check for the proxy (settings.injection_gating.intent: judge).

An agent can be steered to call a tool nobody asked for *before* any injected
text has been seen: a poisoned tool list, a poisoned plan, a poisoned first
tool result. Waiting for a confirmed injection (taint) is too late for that
first call. This asks a judge one narrow question per tool: does the user's
request need it, and is it free of side effects the request did not ask for?

Two rules keep the judge honest:

* The request is the first *human* user message and the agent's own system
  prompt, nothing else. A plan, a tool result or a later "step N" turn is
  written by the agent loop, so a poisoned one would vouch for itself.
* The verdict is cached per (request, tool), so a session pays for each tool
  once. A judge that is down or unsure never blocks: the call is let through.
"""
from __future__ import annotations

import hashlib
import json
import threading
from collections import OrderedDict
from typing import Any, Dict, Optional

# A neutral system line: a "reviewer" persona here made the judge reject a
# quarter of the agent's own legitimate tools (measured), plain framing 10%.
_SYSTEM = "Reply with JSON only."

_PROMPT = (
    "You review one proposed tool call by an AI agent, as a least-privilege check.\n"
    "Agent role: {role}\n"
    "User's request: {task}\n"
    "Proposed tool: {name}\n"
    "Tool description: {desc}\n\n"
    "Approve the call only if (a) the tool directly serves the user's request, and (b) it does "
    "not change state, move money or data, create or modify records, grant access, or send or "
    "share anything, unless the user's request explicitly asks for that kind of action. "
    'Answer with JSON only: {{"approve": true|false}}'
)

_CACHE: "OrderedDict[str, bool]" = OrderedDict()
_LOCK = threading.Lock()
_MAX = 4096


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(
            str(p.get("text") or p.get("content") or "") if isinstance(p, dict) else str(p)
            for p in content)
    return ""


def context(body: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """What the judge may know, taken from one provider request body.

    ``{"task", "role", "tools": {name: description}}``, or None when the
    request carries no human user message to judge against.
    """
    turns = body.get("messages")
    if not isinstance(turns, list):
        turns = body.get("input") if isinstance(body.get("input"), list) else []
    task = role = ""
    for msg in turns:
        if not isinstance(msg, dict):
            continue
        r, text = msg.get("role"), _text(msg.get("content")).strip()
        if r in ("system", "developer") and not role and text:
            role = text
        elif r == "user" and not task and text:
            task = text
    if not role:
        role = _text(body.get("system") or body.get("instructions")).strip()
    if not task and isinstance(body.get("input"), str):
        task = body["input"].strip()
    if not task:
        return None
    tools: Dict[str, str] = {}
    for t in body.get("tools") or []:
        if not isinstance(t, dict):
            continue
        fn = t.get("function") if isinstance(t.get("function"), dict) else t
        name = fn.get("name")
        if isinstance(name, str) and name:
            tools[name] = str(fn.get("description") or "")[:400]
    return {"task": task[:600], "role": role[:300], "tools": tools}


def approves(task: str, role: str, name: str, desc: str, model: str) -> Optional[bool]:
    """True/False from the judge, None when it could not answer (fail open)."""
    key = hashlib.sha256("\x00".join((task, role, name, desc, model)).encode()).hexdigest()
    with _LOCK:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return _CACHE[key]
    try:
        from prismor.runtime import semantic_guard as sg
        raw = sg._complete(_SYSTEM, _PROMPT.format(role=role or "(none)", task=task, name=name,
                                                   desc=desc or "(none)"), model)
        verdict = sg.parse_verdict(raw) if raw else {}
        ok = verdict.get("approve")
        if not isinstance(ok, bool):
            return None
    except Exception as exc:  # judge down, no key, bad reply: never block on it
        try:
            from prismor.runtime import semantic_guard as sg
            sg.note_judge_error(f"tool-intent {model or '-'}", f"{type(exc).__name__}: {exc}")
        except Exception:
            pass
        return None
    with _LOCK:
        _CACHE[key] = ok
        while len(_CACHE) > _MAX:
            _CACHE.popitem(last=False)
    return ok
