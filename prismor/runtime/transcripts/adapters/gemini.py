"""Gemini CLI transcript adapter.

Gemini CLI records ``~/.gemini/tmp/<project>/chats/session-*.jsonl``. The first
line is a header (``sessionId``, ``startTime``); later lines are patches of the
form ``{"$set": {"messages": [...]}}``. A message is ``{id, timestamp, type,
content, toolCalls?}`` where ``type`` is ``user`` or ``gemini``, and
``toolCalls`` entries carry ``{id, name, args}``.

Verified against real session files only for the header and user messages. The
``toolCalls`` shape follows Gemini CLI's chat-recording schema but has not been
checked against a recorded tool call, so a format mismatch will show up as a
silent adapter (see ``ParseStats``) rather than as wrong events.

A patch can re-send a message once its tool results arrive, so message and call
ids are de-duplicated per session. Tool names are Gemini's own
(``run_shell_command``, ``read_file``, ...), which the live normalizer expects.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Iterator, List, Set, Tuple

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


class GeminiAdapter(JsonlAdapter):
    agent = "gemini"
    label = "Gemini CLI"
    pattern = "*/chats/session-*.jsonl"

    def __init__(self) -> None:
        self._seen: Set[Tuple[str, str]] = set()

    def roots(self) -> List[Path]:
        return [env_root("GEMINI_CLI_HOME", home() / ".gemini") / "tmp"]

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

    def handles(self, record: Dict[str, Any]) -> bool:
        patch = record.get("$set")
        return isinstance(patch, dict) and isinstance(patch.get("messages"), list)

    def _fresh(self, session: DiscoveredSession, ident: Any) -> bool:
        if not ident:
            return True
        key = (session.session_id, str(ident))
        if key in self._seen:
            return False
        self._seen.add(key)
        return True

    def record_to_payloads(
        self, record: Dict[str, Any], session: DiscoveredSession
    ) -> Iterator[Dict[str, Any]]:
        patch = record.get("$set")
        messages = patch.get("messages") if isinstance(patch, dict) else None
        if not isinstance(messages, list):
            return
        for msg in messages:
            if not isinstance(msg, dict):
                continue
            base: Dict[str, Any] = {
                "session_id": session.session_id,
                "timestamp": msg.get("timestamp"),
            }
            if session.workspace:
                base["cwd"] = str(session.workspace)

            if msg.get("type") == "user":
                prompt = _text(msg.get("content"))
                if (prompt and not prompt.startswith(_CONTEXT_PREFIX)
                        and self._fresh(session, "msg:" + str(msg.get("id") or ""))):
                    yield {**base, "hook_event_name": "BeforeAgent", "prompt": prompt}
                continue

            for call in msg.get("toolCalls") or []:
                if not isinstance(call, dict) or not call.get("name"):
                    continue
                if not self._fresh(session, "call:" + str(call.get("id") or "")):
                    continue
                args = call.get("args")
                yield {**base, "hook_event_name": "BeforeTool",
                       "tool_name": call["name"],
                       "tool_input": args if isinstance(args, dict) else {}}
