"""Gemini CLI transcript adapter.

Gemini CLI records ``~/.gemini/tmp/<project>/chats/session-*.jsonl``. The first
line is a header (``sessionId``, ``startTime``). Each message is then appended as
its own line: ``{id, timestamp, type, content, toolCalls?}`` where ``type`` is
``user`` or ``gemini`` and ``toolCalls`` entries carry ``{id, name, args}``. The
whole list can also be rewritten as ``{"$set": {"messages": [...]}}``.

Checked against a session recorded by Gemini CLI 0.72.0 with a file read and a
shell command (``tests/fixtures/transcripts/gemini``). The ``$set.messages`` form
was seen in an August 2026 recording.

A message is written again when its tool calls or results change, so message and
call ids are de-duplicated per session. Tool names are Gemini's own
(``run_shell_command``, ``read_file``, ...), which the live normalizer expects.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from prismor.runtime.transcripts.base import (
    DiscoveredSession, JsonlAdapter, env_root, home,
)

#: Gemini seeds each chat with an environment-summary "user" message.
_CONTEXT_PREFIX = "<session_context>"


def _text(content: Any) -> str:
    if isinstance(content, str):
        return content.strip()
    if not isinstance(content, list):
        return ""
    return "\n".join(
        p["text"] for p in content if isinstance(p, dict) and isinstance(p.get("text"), str)
    ).strip()


def _messages(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The messages a line carries: itself, or a rewritten ``messages`` list."""
    if record.get("type") in ("user", "gemini"):
        return [record]
    patch = record.get("$set")
    found = (patch if isinstance(patch, dict) else record).get("messages")
    return [m for m in found if isinstance(m, dict)] if isinstance(found, list) else []


def _prompt(msg: Dict[str, Any]) -> str:
    """What the user typed, or "" for a reply or the seeded context message."""
    text = _text(msg.get("content")) if msg.get("type") == "user" else ""
    return "" if text.startswith(_CONTEXT_PREFIX) else text


class GeminiAdapter(JsonlAdapter):
    agent = "gemini"
    label = "Gemini CLI"
    pattern = "*/chats/session-*.jsonl"

    def __init__(self) -> None:
        self._seen: Set[Tuple[str, str]] = set()

    def roots(self) -> List[Path]:
        # GEMINI_CLI_HOME replaces the home directory, not ~/.gemini itself.
        return [env_root("GEMINI_CLI_HOME", home()) / ".gemini" / "tmp"]

    def session_id_for(self, path: Path) -> str:
        """The ``sessionId`` in the header line, not the filename.

        Gemini's live hooks report that id, and the coverage audit matches
        transcripts to live captures by it. The filename
        (``session-<timestamp>-<short>``) never matches, so using it would flag
        every Gemini session as ungoverned.
        """
        try:
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                header = json.loads(handle.readline())
        except (OSError, ValueError):
            return path.stem
        found = header.get("sessionId") if isinstance(header, dict) else None
        return found if isinstance(found, str) and found else path.stem

    def workspace_for(self, path: Path) -> Optional[Path]:
        """The folder the session ran in, which Gemini keeps beside ``chats/``."""
        try:
            root = (path.parent.parent / ".project_root").read_text(encoding="utf-8").strip()
        except (OSError, ValueError):
            return None
        return Path(root) if root else None

    def handles(self, record: Dict[str, Any]) -> bool:
        return any(m.get("toolCalls") or _prompt(m) for m in _messages(record))

    def _fresh(self, session: DiscoveredSession, kind: str, ident: Any) -> bool:
        if not ident:
            return True
        key = (session.session_id, f"{kind}:{ident}")
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    def record_to_payloads(
        self, record: Dict[str, Any], session: DiscoveredSession
    ) -> Iterator[Dict[str, Any]]:
        for msg in _messages(record):
            base: Dict[str, Any] = {
                "session_id": session.session_id,
                "timestamp": msg.get("timestamp"),
            }
            if session.workspace:
                base["cwd"] = str(session.workspace)

            if msg.get("type") == "user":
                prompt = _prompt(msg)
                if prompt and self._fresh(session, "msg", msg.get("id")):
                    yield {**base, "hook_event_name": "BeforeAgent", "prompt": prompt}
                continue

            for call in msg.get("toolCalls") or []:
                if not isinstance(call, dict) or not call.get("name"):
                    continue
                if not self._fresh(session, "call", call.get("id")):
                    continue
                args = call.get("args")
                yield {**base, "hook_event_name": "BeforeTool",
                       "tool_name": call["name"],
                       "tool_input": args if isinstance(args, dict) else {}}
