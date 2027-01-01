"""Token usage from agents whose hooks carry no usage: Copilot CLI, Gemini CLI,
OpenCode and Antigravity. Each writes per-call token counts to its own local files; this
reads them into ``token_usage`` beside the Claude Code and Codex turns, so
``prismor tokens``, the dashboard and session costs cover them too.

Where each agent keeps usage (env var first, then the default):

- Copilot CLI: ``$COPILOT_HOME`` or ``~/.copilot``, ``session-state/<id>/events.jsonl``,
  one ``session.usage_record`` event per model call. Its session id is the
  one Copilot's hooks report, so session costs line up.
- Gemini CLI: ``$GEMINI_DATA_DIR`` or ``~/.gemini/tmp``, ``**/chats/*.json(l)``,
  ``messages[]`` of ``type: gemini`` with a ``tokens`` object.
- OpenCode: ``$OPENCODE_DATA_DIR`` or ``$XDG_DATA_HOME/opencode``,
  ``opencode*.db``: the ``message`` table (v1) and ``session_message`` (v2).
- Antigravity: ``~/.gemini/antigravity*/brain/<id>/.system_generated/logs/transcript_full.jsonl``,
  counts on each ``PLANNER_RESPONSE`` row.

Files are read again only when their size or mtime changed since the last
import (stamps in ``$PRISMOR_HOME/agent-usage-stamps.json``), so calling
:func:`import_all` before every report is cheap.
"""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from prismor.runtime import store

# GitHub AI credits: 1 credit = $0.01, logged in billionths ("nano AIU").
_NANO_AIU_PER_USD = 1e11


def _home(env: str, default: Path) -> Path:
    v = os.environ.get(env)
    return Path(v).expanduser() if v else default


def _iso_ms(ms: Any) -> str:
    try:
        return datetime.fromtimestamp(float(ms) / 1000, timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return ""


def _int(v: Any) -> int:
    try:
        return max(0, int(v or 0))
    except (TypeError, ValueError):
        return 0


def _row(mid: str, ts: str, model: str, inp: int, out: int, cread: int = 0, cwrite: int = 0,
         cost: Optional[float] = None) -> Dict[str, Any]:
    return {"message_id": mid, "ts": ts, "model": model or "", "input_tokens": inp, "output_tokens": out,
            "cache_read_tokens": cread, "cache_creation_tokens": cwrite, "cache_1h_tokens": 0,
            "reported_cost_usd": cost}


# A batch: (session_id, workspace, rows) for one session.
Batch = Tuple[str, Path, List[Dict[str, Any]]]


# ── Copilot CLI ──────────────────────────────────────────────────────────

def copilot_files() -> List[Path]:
    root = _home("COPILOT_HOME", Path.home() / ".copilot") / "session-state"
    return sorted(root.glob("*/events.jsonl")) if root.is_dir() else []


def _nano_usd(v: Any) -> Optional[float]:
    return float(v) / _NANO_AIU_PER_USD if isinstance(v, (int, float)) and v > 0 else None


def read_copilot(path: Path) -> Iterator[Batch]:
    sid, cwd, rows = path.parent.name, "", []
    last_shutdown: Optional[Dict[str, Any]] = None
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh):
            if not any(k in line for k in ("session.start", "session.usage_record", "session.shutdown")):
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            data = ev.get("data") or {}
            if ev.get("type") == "session.start":
                sid = data.get("sessionId") or sid
                cwd = ((data.get("context") or {}).get("cwd")) or cwd
                continue
            if ev.get("type") == "session.shutdown":
                last_shutdown = ev
                continue
            u = data.get("usage") if ev.get("type") == "session.usage_record" else None
            if not isinstance(u, dict):
                continue
            # inputTokens includes the cache read and write; Prismor's buckets are disjoint.
            cread, cwrite = _int(u.get("cacheReadTokens")), _int(u.get("cacheWriteTokens"))
            cost = _nano_usd((u.get("copilotUsage") or {}).get("totalNanoAiu"))
            mid = u.get("apiCallId") or u.get("serviceRequestId") or ev.get("id") or f"{sid}:{n}"
            rows.append(_row(f"copilot:{mid}", ev.get("timestamp") or "", u.get("model") or "",
                             max(0, _int(u.get("inputTokens")) - cread - cwrite),
                             _int(u.get("outputTokens")), cread, cwrite, cost))
    if not rows and last_shutdown:
        # Older Copilot versions log no per-call records, only per-model totals
        # when the process exits. A resumed session restores and grows those
        # totals, so the last shutdown is the whole session: one row per model.
        # ponytail: versions that restart totals on resume undercount here.
        metrics = ((last_shutdown.get("data") or {}).get("modelMetrics")) or {}
        for model, m in metrics.items():
            u = (m or {}).get("usage") or {}
            cread, cwrite = _int(u.get("cacheReadTokens")), _int(u.get("cacheWriteTokens"))
            row = _row(f"copilot:{sid}:session:{model}", last_shutdown.get("timestamp") or "", model,
                       max(0, _int(u.get("inputTokens")) - cread - cwrite), _int(u.get("outputTokens")),
                       cread, cwrite, _nano_usd((m or {}).get("totalNanoAiu")))
            if row["input_tokens"] or row["output_tokens"] or cread:
                rows.append(row)
    if rows:
        yield sid, Path(cwd) if cwd else Path.home(), rows


# ── Gemini CLI ───────────────────────────────────────────────────────────

def gemini_files() -> List[Path]:
    root = _home("GEMINI_DATA_DIR", Path.home() / ".gemini" / "tmp")
    if not root.is_dir():
        return []
    return sorted(p for p in root.glob("**/chats/*") if p.suffix in (".json", ".jsonl"))


def _gemini_tokens(t: Dict[str, Any]) -> Tuple[int, int, int]:
    """(fresh input, output incl. thoughts, cached). ``input`` includes the
    cached prompt when ``total`` is the sum without ``cached`` added again."""
    inp, out, cached = _int(t.get("input")), _int(t.get("output")), _int(t.get("cached"))
    thoughts, tool = _int(t.get("thoughts")), _int(t.get("tool"))
    inclusive = inp + out + thoughts + tool
    if cached and t.get("total") == inclusive and t.get("total") != inclusive + cached:
        inp = max(0, inp - cached)
    return inp, out + thoughts, cached


def read_gemini(path: Path) -> Iterator[Batch]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        docs = [json.loads(text)] if path.suffix == ".json" else [json.loads(l) for l in text.splitlines() if l.strip()]
    except ValueError:
        return
    sid, model, rows = path.stem, "", []
    messages: List[Dict[str, Any]] = []
    for d in docs:
        if not isinstance(d, dict):
            continue
        sid = d.get("sessionId") or sid
        messages.extend(d.get("messages") if isinstance(d.get("messages"), list) else [d])
    for i, m in enumerate(messages):
        if not isinstance(m, dict):
            continue
        model = m.get("model") or model
        t = m.get("tokens")
        if m.get("type") != "gemini" or not isinstance(t, dict):
            continue
        inp, out, cached = _gemini_tokens(t)
        if inp or out or cached:
            rows.append(_row(f"gemini:{sid}:{m.get('id') or i}", m.get("timestamp") or "", model, inp, out, cached))
    if rows:
        # ~/.gemini/tmp/<project>/.project_root names the folder Gemini ran in, when written.
        marker = path.parent.parent / ".project_root"
        ws = marker.read_text(encoding="utf-8").strip() if marker.is_file() else ""
        yield sid, Path(ws) if ws else Path.home(), rows


# ── OpenCode ─────────────────────────────────────────────────────────────

def opencode_files() -> List[Path]:
    xdg = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    root = _home("OPENCODE_DATA_DIR", xdg / "opencode")
    return sorted(root.glob("opencode*.db")) if root.is_dir() else []


def _opencode_row(mid: str, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    t = data.get("tokens")
    if not isinstance(t, dict):
        return None
    ref = data.get("model") if isinstance(data.get("model"), dict) else {}
    # claude-agent runs Claude Code, whose own transcript already holds these calls.
    if (data.get("providerID") or ref.get("providerID")) == "claude-agent":
        return None
    cache = t.get("cache") if isinstance(t.get("cache"), dict) else {}
    row = _row(f"opencode:{mid}", _iso_ms((data.get("time") or {}).get("created")),
               data.get("modelID") or ref.get("modelID") or ref.get("id") or "",
               _int(t.get("input")), _int(t.get("output")) + _int(t.get("reasoning")),
               _int(cache.get("read")), _int(cache.get("write")),
               float(data["cost"]) if isinstance(data.get("cost"), (int, float)) and data["cost"] > 0 else None)
    return row if any(row[k] for k in ("input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens")) else None


def read_opencode(path: Path) -> Iterator[Batch]:
    # ponytail: v2 forks copy the parent's rows under new ids, so a forked
    # session's inherited turns count twice; skip rows at or below the fork
    # boundary (session_v2.fork_boundary) if forks become common.
    conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        dirs: Dict[str, str] = {}
        if "session" in tables:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(session)")}
            if "directory" in cols:
                dirs = {r[0]: r[1] or "" for r in conn.execute("SELECT id, directory FROM session")}
        by_session: Dict[str, List[Dict[str, Any]]] = {}
        queries = []
        if "message" in tables:
            queries.append("SELECT id, session_id, data FROM message")
        if "session_message" in tables:
            queries.append("SELECT id, session_id, data FROM session_message WHERE type = 'assistant'")
        for q in queries:
            for mid, sid, raw in conn.execute(q):
                try:
                    data = json.loads(raw) if raw else None
                except (TypeError, ValueError):
                    continue
                if isinstance(data, dict) and data.get("role", "assistant") == "assistant":
                    row = _opencode_row(str(mid), data)
                    if row:
                        by_session.setdefault(str(sid), []).append(row)
    finally:
        conn.close()
    for sid, rows in by_session.items():
        d = dirs.get(sid)
        yield sid, Path(d) if d else Path.home(), rows


# ── import ───────────────────────────────────────────────────────────────

# ── Antigravity ──────────────────────────────────────────────────────────

def antigravity_files() -> List[Path]:
    root = Path.home() / ".gemini"
    return sorted(f for app in ("antigravity", "antigravity-cli")
                  for f in root.glob(f"{app}/brain/*/.system_generated/logs/transcript_full.jsonl"))


def read_antigravity(path: Path) -> Iterator[Batch]:
    sid, rows = path.parents[2].name, []
    with path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if '"PLANNER_RESPONSE"' not in line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                continue  # agy is still writing the last line
            if not isinstance(r, dict) or r.get("type") != "PLANNER_RESPONSE":
                continue
            # input_tokens already leaves out the cached prompt.
            inp, out, cached = (_int(r.get(k)) for k in ("input_tokens", "output_tokens", "cache_read_tokens"))
            if inp or out or cached:
                ts = str(r.get("created_at") or "")
                # A rewound conversation reuses step numbers, so the time is in the id.
                rows.append(_row(f"agy:{sid}:{r.get('step_index')}:{ts}", ts, str(r.get("model") or ""),
                                 inp, out, cached))
    if rows:
        yield sid, Path.home(), rows


SOURCES = {
    "copilot": (copilot_files, read_copilot),
    "gemini": (gemini_files, read_gemini),
    "opencode": (opencode_files, read_opencode),
    "antigravity": (antigravity_files, read_antigravity),
}


def _stamp_path() -> Path:
    return store.prismor_home() / "agent-usage-stamps.json"


def import_all() -> Dict[str, int]:
    """Read changed usage files of every source into the store. Returns
    {agent: turns read}. Never raises: one unreadable file skips only itself."""
    from prismor.runtime.token_usage import _record_many
    try:
        stamps = json.loads(_stamp_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        stamps = {}
    counts: Dict[str, int] = {}
    changed = False
    for agent, (files, read) in SOURCES.items():
        for f in files():
            try:
                st = f.stat()
                # OpenCode writes through a WAL; its size moves when the db's doesn't.
                wal = f.with_name(f.name + "-wal")
                stamp = [st.st_mtime_ns, st.st_size] + ([wal.stat().st_mtime_ns] if wal.exists() else [])
                if stamps.get(str(f)) == stamp:
                    continue
                file_rows = 0
                for sid, ws, rows in read(f):
                    _record_many(ws, sid, agent, rows, raise_on_error=True)
                    file_rows += len(rows)
                if file_rows:
                    counts[agent] = counts.get(agent, 0) + file_rows
                stamps[str(f)] = stamp
                changed = True
            except (OSError, sqlite3.Error, ValueError):
                continue
    if changed:
        try:
            _stamp_path().parent.mkdir(parents=True, exist_ok=True)
            _stamp_path().write_text(json.dumps(stamps), encoding="utf-8")
        except OSError:
            pass
    return counts
