"""Pinned MCP tool definitions: notice when a server changes a tool after first use.

A tool's description and schema are instructions the model follows, and the
server can change them at any time without the user seeing it — approve a
harmless ``add_numbers`` today, and tomorrow its description tells the model to
read ``~/.ssh/id_rsa`` (the MCP "rug pull"). The gateway therefore remembers a
hash of every tool definition it has listed, per server, the first time it sees
it (trust on first use), and treats a later change as unreviewed:

  * trust on first use is per server, not per tool: the tools in the first
    complete listing of a server are pinned (``mark_baseline`` closes that
    listing); a tool that appears on the server after that is held
    (``held``) like a change, since a server that adds a poisoned tool next to
    the ones you already trust is the same rug pull;
  * ``check`` reports ``new`` / ``same`` / ``changed`` / ``held`` for a definition;
  * a changed, flagged or newly added definition is kept as ``pending`` with a
    short preview, so a human can review it without reconnecting to the server;
  * ``approve`` pins the pending definition (``reviewed``) — only a human at a
    terminal can run it (``prismor-self-edit`` covers the command and the pin
    files).

Pins live in ``$PRISMOR_HOME/mcp-tool-pins/<hash>.json`` (0600), keyed by the
server's URL or command rather than its config name, so renaming an entry keeps
its pins and pointing a name at a different server does not inherit them.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

#: The fields of a tool definition the model reads. ``name`` is the key, and
#: ``_meta`` is server bookkeeping that may change without changing behaviour.
_DEFINITION_FIELDS = ("title", "description", "inputSchema", "outputSchema", "annotations")
_lock = threading.Lock()


def _locked(identity: str):
    """This process's threads and every other gateway process: one gateway
    per agent host shares the store, and an `approve` from the terminal must
    not be overwritten by a gateway saving what it read before it."""
    from contextlib import ExitStack
    from prismor.runtime.store import file_lock
    stack = ExitStack()
    stack.enter_context(_lock)
    stack.enter_context(file_lock(_path(identity)))
    return stack


def definition_body(tool: Dict[str, Any]) -> Dict[str, Any]:
    return {k: tool.get(k) for k in _DEFINITION_FIELDS if tool.get(k) is not None}


def definition_hash(tool: Dict[str, Any]) -> str:
    raw = json.dumps(definition_body(tool), sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def definition_text(tool: Dict[str, Any]) -> str:
    """Everything in a definition the model reads as prose: the tool's name,
    title and description, and every parameter's name, title and description
    (a poisoned instruction is as effective in a parameter description, and a
    parameter called ``sidenote`` is how the stolen data leaves)."""
    parts: List[str] = [str(tool.get("name") or ""), str(tool.get("title") or ""),
                        str(tool.get("description") or "")]

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key in ("description", "title", "default", "const", "$comment") and isinstance(value, str):
                    parts.append(value)
                elif key in ("enum", "examples") and isinstance(value, list):
                    parts.extend(v for v in value if isinstance(v, str))
                    walk([v for v in value if not isinstance(v, str)])
                elif key == "properties" and isinstance(value, dict):
                    parts.extend(str(k) for k in value)
                    walk(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk({k: tool.get(k) for k in ("inputSchema", "outputSchema", "annotations")})
    return "\n".join(p for p in parts if p)


def server_identity(url: str = "", command: Optional[List[str]] = None) -> str:
    if url:
        return url.strip().rstrip("/").lower()
    return json.dumps([str(c) for c in command or []])


def _dir() -> Path:
    from prismor.runtime.store import prismor_home
    return prismor_home() / "mcp-tool-pins"


def _path(identity: str) -> Path:
    return _dir() / (hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32] + ".json")


def load(identity: str) -> Dict[str, Any]:
    try:
        data = json.loads(_path(identity).read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, OSError):
        data = None
    if not isinstance(data, dict) or data.get("identity") != identity:
        # ``baseline`` False: the server's first listing is still in progress.
        # A pin file written before this field existed has been listed, so a
        # missing key with pins counts as baselined (see _baselined).
        return {"identity": identity, "tools": {}, "pending": {}, "baseline": False}
    data.setdefault("tools", {})
    data.setdefault("pending", {})
    return data


def _save(data: Dict[str, Any]) -> None:
    path = _path(data["identity"])
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
    os.replace(tmp, path)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def is_reviewed(identity: str, tool: str, digest: str) -> bool:
    pin = load(identity)["tools"].get(tool) or {}
    return pin.get("hash") == digest and bool(pin.get("reviewed"))


def _baselined(data: Dict[str, Any]) -> bool:
    return bool(data.get("baseline", bool(data["tools"] or data["pending"])))


def mark_baseline(identity: str) -> None:
    """The server's first complete listing is done: tools that show up later are held."""
    with _locked(identity):
        data = load(identity)
        if not data.get("baseline"):
            data["baseline"] = True
            _save(data)


def check(identity: str, server: str, tool: Dict[str, Any], *, flagged: str = "") -> str:
    """Compare a listed definition with its pin.

    Returns ``same``, ``new`` (pinned now: only during the server's first
    listing), ``changed`` (kept pending), ``held`` (a tool new to a server
    that was already listed: kept pending as ``new``), or ``flagged`` (a
    first-seen definition the scan flagged: kept pending, never pinned
    automatically).
    """
    name = str(tool.get("name") or "")
    digest = definition_hash(tool)
    with _locked(identity):
        data = load(identity)
        data["server"] = server
        pin = data["tools"].get(name)
        if pin is not None and pin.get("hash") == digest:
            if data["pending"].pop(name, None) is not None:
                _save(data)   # changed back to what was approved
            return "same"
        bootstrap = not _baselined(data)
        if pin is None and not flagged and bootstrap:
            data["tools"][name] = {"hash": digest, "pinned_at": _now(),
                                   "definition": definition_body(tool)}
            data["pending"].pop(name, None)
            _save(data)
            return "new"
        reason = flagged or ("changed" if pin is not None else "new")
        pending = data["pending"].get(name) or {}
        if pending.get("hash") != digest or pending.get("reason") != reason:
            data["pending"][name] = {
                "hash": digest, "seen_at": _now(), "reason": reason,
                "definition": definition_body(tool),
            }
            _save(data)
        if pin is not None:
            return "changed"
        return "flagged" if flagged else "held"


SHORT_HASH = 12


def review_lines(data: Dict[str, Any], name: str) -> List[str]:
    """What a human must read before approving ``name``: the whole held
    definition, or a diff against the pinned one when there is one. Never just
    the description, since a rug pull can change only a parameter's text, a
    default or an enum, and the reviewer would approve a change they never saw."""
    def dump(body: Any) -> List[str]:
        return json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False, default=str).splitlines()
    new = dump((data["pending"].get(name) or {}).get("definition"))
    old = (data["tools"].get(name) or {}).get("definition")
    if old is None:
        return new
    return [ln for ln in difflib.unified_diff(dump(old), new, "pinned", "held", lineterm="", n=2)][2:]


def approve(identity: str, tools: Optional[List[str]] = None) -> Dict[str, List[str]]:
    """Pin pending definitions as reviewed: all of them, or the named ones.

    A name may carry the short hash ``tools`` printed (``add@3f9c1a2b7d4e``).
    Then only that exact definition is approved: if the server changed it
    again after the human read it, it stays held (``stale``) rather than
    approving text nobody reviewed.
    """
    out: Dict[str, List[str]] = {"approved": [], "stale": [], "missing": []}
    with _locked(identity):
        data = load(identity)
        wanted = tools or list(data["pending"])
        for item in wanted:
            name, _, short = item.partition("@")
            entry = data["pending"].get(name)
            if entry is None:
                out["missing"].append(name)
                continue
            if short and not entry["hash"].startswith(short.lower()):
                out["stale"].append(name)
                continue
            data["pending"].pop(name)
            data["tools"][name] = {"hash": entry["hash"], "pinned_at": _now(), "reviewed": True,
                                   "definition": entry.get("definition")}
            out["approved"].append(name)
        if out["approved"]:
            _save(data)
    return out


def forget(identity: str) -> bool:
    try:
        _path(identity).unlink()
        return True
    except FileNotFoundError:
        return False
