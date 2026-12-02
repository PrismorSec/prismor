"""GitHub Copilot CLI transcript adapter.

Copilot CLI writes ``~/.copilot/session-state/<session-id>/events.jsonl``, one
event per line: ``{"type": "user.message", "data": {...}, "timestamp": ...}``.
Two event types matter: ``user.message`` (``data.content`` is the prompt) and
``tool.execution_start`` (``data.toolName`` / ``data.arguments``). The
``assistant.message`` event repeats each call in ``toolRequests``, so it is not
read; ``tool.execution_complete`` is post-action.

Calls replay as Claude-shaped ``PreToolUse`` payloads, which the live Copilot
normalizer accepts (``bash``/``view``/``create``/``edit`` are matched
case-insensitively). The workspace comes from ``workspace.yaml`` next to the
events file.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from prismor.runtime.transcripts.base import (
    DiscoveredSession, JsonlAdapter, env_root, home,
)

#: Agent bookkeeping, not actions: asking the user a question, stating intent.
_IGNORED_TOOLS = {"report_intent", "ask_user"}
_CWD_RE = re.compile(r"^cwd:\s*(.+?)\s*$", re.MULTILINE)


class CopilotAdapter(JsonlAdapter):
    agent = "copilot"
    label = "Copilot CLI"
    pattern = "*/events.jsonl"

    def roots(self) -> List[Path]:
        return [env_root("COPILOT_HOME", home() / ".copilot") / "session-state"]

    def session_id_for(self, path: Path) -> str:
        return path.parent.name

    def workspace_for(self, path: Path) -> Optional[Path]:
        try:
            match = _CWD_RE.search((path.parent / "workspace.yaml").read_text(encoding="utf-8"))
        except OSError:
            return None
        return Path(match.group(1)) if match else None

    def handles(self, record: Dict[str, Any]) -> bool:
        return record.get("type") in ("user.message", "tool.execution_start")

    def record_to_payloads(
        self, record: Dict[str, Any], session: DiscoveredSession
    ) -> Iterator[Dict[str, Any]]:
        data = record.get("data")
        if not isinstance(data, dict):
            return
        base: Dict[str, Any] = {
            "session_id": session.session_id,
            "timestamp": record.get("timestamp"),
        }
        if session.workspace:
            base["cwd"] = str(session.workspace)

        kind = record.get("type")
        if kind == "user.message":
            prompt = data.get("content")
            if isinstance(prompt, str) and prompt.strip():
                yield {**base, "hook_event_name": "UserPromptSubmit", "prompt": prompt}
            return
        if kind != "tool.execution_start":
            return
        name = str(data.get("toolName") or "")
        if not name or name in _IGNORED_TOOLS:
            return
        args = data.get("arguments")
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {"raw": args}
        yield {**base, "hook_event_name": "PreToolUse", "tool_name": name,
               "tool_input": args if isinstance(args, dict) else {}}
