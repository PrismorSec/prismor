"""Cursor transcript adapter.

Cursor's agent writes one JSONL per conversation under
``~/.cursor/projects/<encoded-workspace>/agent-transcripts/<id>/<id>.jsonl``.
Records are ``{"role": "user"|"assistant", "message": {"content": [...]}}``;
assistant blocks of ``{"type": "tool_use", "name", "input"}`` are the tool
calls. There are no per-record timestamps, so none are emitted.

Cursor's live hooks are named per operation, not per tool, and the live
normalizer keys off those names. Each native tool is therefore replayed under
the hook it would have fired: ``Shell`` -> ``beforeShellExecution``, ``Read``
-> ``beforeReadFile``, ``CallMcpTool`` -> ``beforeMCPExecution``, and writes ->
``beforeFileEdit`` (Cursor's own ``afterFileEdit`` is post-action and would be
skipped by ``_is_pre_action``). Search tools (Glob, Grep, ...) are not screened
live and are skipped here too.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List

from prismor.runtime.transcripts.base import DiscoveredSession, JsonlAdapter, home

_QUERY_RE = re.compile(r"<user_query>\s*(.*?)\s*</user_query>", re.DOTALL)


def _input(block: Dict[str, Any]) -> Dict[str, Any]:
    raw = block.get("input")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return {}
    return raw if isinstance(raw, dict) else {}


class CursorAdapter(JsonlAdapter):
    agent = "cursor"
    label = "Cursor"
    pattern = "*/agent-transcripts/*/*.jsonl"

    def roots(self) -> List[Path]:
        return [home() / ".cursor" / "projects"]

    def handles(self, record: Dict[str, Any]) -> bool:
        return record.get("role") in ("user", "assistant")

    def record_to_payloads(
        self, record: Dict[str, Any], session: DiscoveredSession
    ) -> Iterator[Dict[str, Any]]:
        message = record.get("message")
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, list):
            return
        base: Dict[str, Any] = {"session_id": session.session_id}

        if record.get("role") == "user":
            text = "\n".join(
                b["text"] for b in content
                if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str)
            )
            found = _QUERY_RE.search(text)
            prompt = (found.group(1) if found else text).strip()
            if prompt:
                yield {**base, "hook_event_name": "beforeSubmitPrompt", "prompt": prompt}
            return

        for block in content:
            if not isinstance(block, dict) or block.get("type") != "tool_use":
                continue
            args, name = _input(block), block.get("name")
            path = args.get("path") or args.get("file_path") or ""
            if name == "Shell":
                yield {**base, "hook_event_name": "beforeShellExecution",
                       "command": args.get("command") or ""}
            elif name == "Read":
                yield {**base, "hook_event_name": "beforeReadFile", "file_path": path}
            elif name in ("Write", "StrReplace", "Edit", "MultiEdit"):
                body = args.get("contents") or args.get("new_string") or args.get("content") or ""
                yield {**base, "hook_event_name": "beforeFileEdit",
                       "file_path": path, "content": body}
            elif name == "CallMcpTool":
                yield {**base, "hook_event_name": "beforeMCPExecution",
                       "mcp_server_name": args.get("server") or "",
                       "tool_name": args.get("toolName") or "",
                       "tool_input": args.get("arguments") or {}}
