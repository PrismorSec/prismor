"""Which calls Prismor really stopped, read from the agents' own transcripts.

A finding is saved before a pause or an unlock window lets its call run, so on
its own it says only that a rule matched. The transcript has the refusal.
``devlog.session_calls`` reads a whole session that way; the dashboard needs
every session of a month on each refresh, so this looks only at refusals, and
only at the lines added since last time.

Only the dashboard imports this. Hooks never do.
"""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from prismor.runtime import devlog

_CALL_ID = re.compile(rb'"id":\s*"([^"]+)"')
_RESULT_ID = re.compile(rb'"tool_use_id":\s*"([^"]+)"')
_FAILED = re.compile(rb'"is_error":\s*"?[Tt]rue|"toolDenialKind"')
_ASSISTANT = re.compile(rb'"type":\s*"assistant"')
_PROMPT = devlog._PROMPT_REFUSED.encode()
_LOCK = threading.Lock()
_FILES: Dict[str, "_File"] = {}
_PATHS: Dict[str, Tuple[int, str]] = {}  # session -> (its newest event when looked up, transcript)


class _File:
    """One transcript: how far it was read and the refusals found so far."""

    def __init__(self) -> None:
        self.offset = 0
        self.open: Dict[bytes, int] = {}  # calls with no result yet -> where their line starts
        self.calls = False
        self.refused: Dict[str, Dict[str, Any]] = {}
        self.prompts: Dict[str, Dict[str, Any]] = {}

    def read(self, path: Path) -> None:
        size = path.stat().st_size
        if size < self.offset:  # rewritten
            self.__init__()
        if size == self.offset:
            return
        with open(path, "rb") as fh:
            fh.seek(self.offset)
            for line in fh:
                if not line.endswith(b"\n"):
                    break  # still being written: next time
                if b'"tool_use"' in line:
                    self.calls = self.calls or bool(_ASSISTANT.search(line))
                    for call_id in _CALL_ID.findall(line):
                        self.open[call_id] = self.offset
                if b'"tool_result"' in line:
                    if _FAILED.search(line):
                        self._result(path, line)
                    for call_id in _RESULT_ID.findall(line):
                        self.open.pop(call_id, None)
                elif _PROMPT in line:
                    self._prompt(line)
                self.offset += len(line)

    def _result(self, path: Path, line: bytes) -> None:
        rec = _row(line)
        for item in _items(rec):
            call_id = str(item.get("tool_use_id"))
            if item.get("type") != "tool_result" or item.get("is_error") not in (True, "True", "true") \
                    or call_id.encode() not in self.open:
                continue
            body = item.get("content")
            if isinstance(body, list):
                body = "\n".join(str(b.get("text") or "") for b in body if isinstance(b, dict))
            body, kind = str(body or "error"), str(rec.get("toolDenialKind") or "")
            by = devlog._stopped_by(body, kind)
            if by not in ("prismor", "timeout") or not (kind or devlog._DENIAL.match(devlog._error_line(body))):
                continue
            with open(path, "rb") as fh:
                fh.seek(self.open[call_id.encode()])
                asked = _row(fh.readline())
            for use in _items(asked):
                if use.get("type") == "tool_use" and str(use.get("id")) == call_id:
                    tool, inp = str(use.get("name") or ""), use.get("input")
                    self.refused[call_id] = devlog._redact({
                        "id": call_id, "ts": asked.get("timestamp") or "", "tool": tool, "by": by,
                        "detail": devlog._detail(tool, inp if isinstance(inp, dict) else {}),
                        "error": devlog._error_line(body, 1500)})  # the way out comes last

    def _prompt(self, line: bytes) -> None:
        rec = _row(line)
        said = str(rec.get("content") or "")
        if rec.get("type") != "system" or not said.startswith(devlog._PROMPT_REFUSED):
            return
        said = said[len(devlog._PROMPT_REFUSED):].strip()
        by = devlog._stopped_by(said)
        if by in ("prismor", "timeout"):
            self.prompts[str(rec.get("uuid"))] = devlog._redact({
                "id": "", "ts": rec.get("timestamp") or "", "tool": "", "by": by,
                "detail": "(prompt not sent)", "error": devlog._error_line(said, 1500)})


def _row(line: bytes) -> Dict[str, Any]:
    try:
        rec = json.loads(line)
    except ValueError:
        return {}
    return rec if isinstance(rec, dict) else {}


def _items(rec: Dict[str, Any]) -> List[Dict[str, Any]]:
    msg = rec.get("message")
    content = msg.get("content") if isinstance(msg, dict) and rec.get("type") in ("user", "assistant") else None
    return [i for i in content if isinstance(i, dict)] if isinstance(content, list) else []


def _path(conn: Any, sid: str, newest: int) -> str:
    known = _PATHS.get(sid)
    if known is None or (not known[1] and known[0] != newest):
        known = _PATHS[sid] = (newest, devlog._transcript_path(conn, sid))
    return known[1]


def read(sessions: Dict[str, int]) -> Tuple[Dict[str, Dict[str, Any]], List[Dict[str, Any]], set]:
    """For ``{session: id of its newest event}``, oldest session first: the refused
    calls by id, the refused prompts, and the sessions whose transcript could be
    read. For any other session only the findings can say what was stopped."""
    calls: Dict[str, Dict[str, Any]] = {}
    prompts: Dict[str, Dict[str, Any]] = {}
    seen = set()
    conn = devlog._db()
    if conn is None:
        return calls, [], seen
    try:
        with _LOCK:
            for sid, newest in sessions.items():
                path = _path(conn, sid, newest)
                main: Optional[Path] = Path(path) if path else None
                if main is None:
                    continue
                for p in [main, *sorted(main.with_suffix("").glob("subagents/**/*.jsonl"))]:
                    f = _FILES.setdefault(str(p), _File())
                    try:
                        f.read(p)
                    except OSError:
                        continue
                    if f.calls or f.prompts:
                        seen.add(sid)
                    # A continued session's file repeats its parent's rows: the first to have one keeps it.
                    for call_id, call in f.refused.items():
                        calls.setdefault(call_id, {**call, "session": sid})
                    if p == main:
                        for uid, prompt in f.prompts.items():
                            prompts.setdefault(uid, {**prompt, "session": sid})
    finally:
        conn.close()
    return calls, list(prompts.values()), seen
