"""OpenCode transcript adapter.

OpenCode writes no transcript files. Every session lives in one SQLite store,
``$XDG_DATA_HOME/opencode/opencode.db`` (default ``~/.local/share/opencode``):
a ``session`` row per conversation, ``message`` rows carrying the role, and
``part`` rows carrying what happened. A tool call is a part of
``{"type": "tool", "tool": "bash", "callID", "state": {"input": {...}}}``; a
user prompt is a ``text`` part of a user message (``synthetic`` ones are
OpenCode's own injected context, not the user).

Each session is replayed as the payload the live plugin sends
(``hookEvent`` / ``toolName`` / ``toolInput``), so ``_normalize_opencode``
turns it into the same event a live hook would have produced (#1293).

The store is opened read-only (``mode=ro``): a sweep must never write to an
agent's own state. Verified against a real OpenCode 1.x store.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List

from prismor.runtime.transcripts.base import (
    DiscoveredSession,
    JsonlAdapter,
    ParseStats,
    env_root,
    home,
)

_PARTS_SQL = """
SELECT p.data, json_extract(m.data, '$.role'), p.time_created
FROM part p JOIN message m ON m.id = p.message_id
WHERE p.session_id = ?
ORDER BY p.time_created, p.id
"""


def _connect(db: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True, timeout=2)


def _iso(ms: Any) -> str | None:
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


class OpenCodeAdapter(JsonlAdapter):
    agent = "opencode"
    label = "OpenCode"

    def roots(self) -> List[Path]:
        return [env_root("XDG_DATA_HOME", home() / ".local" / "share") / "opencode"]

    def _db(self) -> Path | None:
        db = self.roots()[0] / "opencode.db"
        return db if db.is_file() else None

    def discover(self) -> Iterator[DiscoveredSession]:
        db = self._db()
        if db is None:
            return
        try:
            with _connect(db) as conn:
                rows = conn.execute(
                    "SELECT id, directory, time_updated FROM session ORDER BY time_updated"
                ).fetchall()
        except sqlite3.Error:
            return
        for sid, directory, updated in rows:
            yield DiscoveredSession(
                agent=self.agent,
                path=db,
                session_id=str(sid),
                mtime=(updated or 0) / 1000,
                workspace=Path(directory) if directory else None,
            )

    def iter_records(self, session: DiscoveredSession, stats: ParseStats) -> Iterator[Dict[str, Any]]:
        try:
            with _connect(session.path) as conn:
                rows = conn.execute(_PARTS_SQL, (session.session_id,)).fetchall()
        except sqlite3.Error as exc:
            stats.errors.append(f"{session.path}#{session.session_id}: {exc}")
            return
        for data, role, created in rows:
            try:
                record = json.loads(data)
            except (TypeError, ValueError):
                stats.malformed_lines += 1
                continue
            if not isinstance(record, dict):
                stats.malformed_lines += 1
                continue
            stats.records_read += 1
            yield {**record, "_role": role, "_ts": created}

    def handles(self, record: Dict[str, Any]) -> bool:
        return record.get("type") == "tool" or (
            record.get("type") == "text" and record.get("_role") == "user"
        )

    def record_to_payloads(
        self, record: Dict[str, Any], session: DiscoveredSession
    ) -> Iterator[Dict[str, Any]]:
        base = {"session_id": session.session_id, "timestamp": _iso(record.get("_ts"))}
        if record.get("type") == "tool":
            state = record.get("state") if isinstance(record.get("state"), dict) else {}
            tool_input = state.get("input")
            yield {**base, "hook_event_name": "PreToolUse", "hookEvent": "PreToolUse",
                   "toolName": str(record.get("tool") or ""),
                   "toolInput": tool_input if isinstance(tool_input, dict) else {},
                   "callId": record.get("callID")}
        elif (record.get("type") == "text" and record.get("_role") == "user"
              and not record.get("synthetic") and str(record.get("text") or "").strip()):
            yield {**base, "hook_event_name": "UserPromptSubmit", "hookEvent": "UserPromptSubmit",
                   "toolInput": {"content": record["text"]}}
