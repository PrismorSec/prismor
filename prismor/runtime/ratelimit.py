"""Atomic, workspace-scoped sliding-window admissions in the runtime store.

Only live action gates reserve slots. Policy evaluation and status are pure
readers of the result; neither replay nor supplied event metadata can reserve
or manufacture an admission. Denied retries do not grow the ledger.
"""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

WINDOW_SECONDS = 60.0
DATABASE_TIMEOUT = 0.1

DDL = """
CREATE TABLE IF NOT EXISTS rate_limit_admissions (
    workspace TEXT NOT NULL,
    identity TEXT NOT NULL,
    ts REAL NOT NULL,
    call_id TEXT,
    UNIQUE (workspace, identity, call_id)
);
CREATE INDEX IF NOT EXISTS idx_rate_identity_time
    ON rate_limit_admissions(workspace, identity, ts);
CREATE INDEX IF NOT EXISTS idx_rate_expiry ON rate_limit_admissions(ts);
CREATE TABLE IF NOT EXISTS rate_limit_clock (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    ts REAL NOT NULL
);
"""


def validate_settings(raw: Any) -> List[str]:
    if not isinstance(raw, dict):
        return ["settings.rate_limit must be a mapping"]
    errors = []
    for key, minimum in (("requests_per_minute", 1), ("max_burst", 0)):
        value = raw.get(key, 0 if key == "max_burst" else None)
        if type(value) is not int or value < minimum:
            errors.append(f"settings.rate_limit.{key} must be an integer >= {minimum}")
    for key in raw.keys() - {"requests_per_minute", "max_burst"}:
        errors.append(f"settings.rate_limit: unknown setting {key!r}")
    return errors


@dataclass(frozen=True)
class Scope:
    """Host-owned accounting context, never decoded from a request body.

    HTTP integrations pin workspace and agent here. Only a local hook may set
    call_id: arbitrary client idempotency keys cannot waive accounting.
    """

    workspace: Path
    agent: str
    call_id: Optional[str] = None
    authoritative: bool = False


def validate_repeat_limits(raw: Any) -> List[str]:
    """Exact MCP server -> tool -> identical calls allowed per rolling minute."""
    prefix = "settings.mcp_tool_repeat_limits"
    if not isinstance(raw, dict):
        return [f"{prefix}: must be a mapping of server names to tool limits"]
    errors = []
    for server, tools in raw.items():
        if not isinstance(server, str) or not server.strip() or not isinstance(tools, dict):
            errors.append(f"{prefix}: each server must have a name and a tool mapping")
            continue
        for tool, limit in tools.items():
            if (not isinstance(tool, str) or not tool.strip()
                    or isinstance(limit, bool) or not isinstance(limit, int) or limit < 1):
                errors.append(f"{prefix}: each tool must have a name and a positive integer limit")
    return errors


def validate_session_tool_limit(raw: Any) -> List[str]:
    """Most distinct MCP tools one session may call."""
    if isinstance(raw, bool) or not isinstance(raw, int) or raw < 1:
        return ["settings.mcp_session_tool_limit: must be an integer >= 1"]
    return []


def repeat_key(session: str, server: str, tool: str, arguments: Any) -> str:
    # Canonical JSON ignores object-key order, but preserves array order and
    # value types. Request IDs are deliberately absent: retries still count.
    return "mcp-repeat:" + _digest([session, server, tool, arguments if arguments is not None else {}])


def identity_key(subject: Any, agent: str, surface: str = "") -> str:
    from prismor.runtime.principal import is_verified

    principal = None
    if is_verified(subject, surface):
        principal = [subject.org_id, subject.user_id, subject.claims.get("iss")]
    # Unverified labels never partition a principal's quota. The agent here is
    # configured by the host; HTTP integrations supply a fixed integration id.
    return _digest([principal, agent])


def _digest(value: Any) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, default=str).encode()).hexdigest()


def hook_call_id(payload: Dict[str, Any], agent: str, session: str) -> Optional[str]:
    call_id = payload.get("tool_use_id") or payload.get("toolUseId")
    if not call_id:
        return None
    # Bind to the input too: a changed payload under a reused id is a new
    # attempt. Only the digest, never arguments or commands, reaches SQLite.
    bound = {k: v for k, v in payload.items()
             if k not in {"hook_event_name", "hookEventName", "timestamp", "ts"}}
    return _digest([agent, session, call_id, bound])


def _clock(connection: sqlite3.Connection, now: float) -> float:
    row = connection.execute("SELECT ts FROM rate_limit_clock WHERE singleton=1").fetchone()
    # All processes share this admission high-water mark, so a clock stepping
    # back a little cannot free reservations. A mark more than a window ahead
    # came from a clock that was wrong (or is wrong now): following it would
    # refuse every call until real time caught up, so `admit` moves the
    # reservations to now instead, where they age out normally.
    previous = float(row[0]) if row else now
    if not math.isfinite(now) or not math.isfinite(previous):
        raise ValueError("invalid rate-limit clock")
    return now if previous > now + WINDOW_SECONDS else max(now, previous)


def _retry_after(connection: sqlite3.Connection, workspace: str, identity: str,
                 used: int, limit: int, now: float) -> float:
    if used < limit:
        return 0.0
    # If policy lowered the limit below current usage, enough slots must age
    # out, not merely the oldest one. The same query drives CLI and verdicts.
    row = connection.execute(
        "SELECT ts FROM rate_limit_admissions WHERE workspace=? AND identity=? AND ts > ? "
        "ORDER BY ts LIMIT 1 OFFSET ?",
        (workspace, identity, now - WINDOW_SECONDS, used - limit)).fetchone()
    if not row:
        return 0.0
    stamp = float(row[0])
    if not math.isfinite(stamp):
        raise ValueError("invalid admission timestamp")
    return min(WINDOW_SECONDS, max(0.0, stamp + WINDOW_SECONDS - now))


def admit(workspace: Path, identity: str, settings: Dict[str, int], *,
          call_id: Optional[str] = None, now: Optional[float] = None) -> Dict[str, Any]:
    """Reserve at most one slot; all count/check/write operations serialize.

    `count` is the attempted ordinal for YAML's comparison with `limit`.
    `used` is the number of stored reservations. A duplicate still undergoes
    policy evaluation and can be denied by a newly tightened limit.
    """
    from prismor.runtime import store

    limit = settings["requests_per_minute"] + settings.get("max_burst", 0)
    result: Dict[str, Any] = {"limit": limit, "count": 0, "used": 0,
                              "remaining": 0, "retry_after": 0.0,
                              "identity": identity, "error": None}
    connection = None
    try:
        stamp = time.time() if now is None else now
        db_path = store.get_db_path(workspace)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(db_path, timeout=DATABASE_TIMEOUT)
        # Match the shared store's WAL mode even when a live proxy is the
        # first user of a fresh database (it does its own session persistence).
        connection.execute("PRAGMA journal_mode=WAL")
        connection.executescript(DDL)
        connection.execute("BEGIN IMMEDIATE")
        stamp = _clock(connection, stamp)
        connection.execute("UPDATE rate_limit_admissions SET ts=? WHERE ts > ?", (stamp, stamp))
        connection.execute("DELETE FROM rate_limit_admissions WHERE ts <= ?",
                           (stamp - WINDOW_SECONDS,))
        scope = store.canonical_workspace_path(workspace)
        used = connection.execute(
            "SELECT COUNT(*) FROM rate_limit_admissions "
            "WHERE workspace=? AND identity=? AND ts > ?",
            (scope, identity, stamp - WINDOW_SECONDS)).fetchone()[0]
        duplicate = bool(call_id and connection.execute(
            "SELECT 1 FROM rate_limit_admissions WHERE workspace=? AND identity=? AND call_id=?",
            (scope, identity, call_id)).fetchone())
        count = used if duplicate else used + 1
        if not duplicate and count <= limit:
            connection.execute("INSERT OR REPLACE INTO rate_limit_clock VALUES (1, ?)", (stamp,))
            connection.execute("INSERT INTO rate_limit_admissions VALUES (?, ?, ?, ?)",
                               (scope, identity, stamp, call_id))
            used += 1
        result.update(count=count, used=used, remaining=max(0, limit - used),
                      retry_after=_retry_after(connection, scope, identity, used, limit, stamp))
        connection.commit()
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError) as exc:
        # No raw database exception: it can contain filesystem paths or SQL.
        result["error"] = exc.__class__.__name__
        if connection is not None:
            try:
                connection.rollback()
            except (sqlite3.Error, OSError):
                pass  # Closing also rolls back; retain the original unavailable result.
    finally:
        if connection is not None:
            try:
                connection.close()
            except (sqlite3.Error, OSError) as exc:
                result["error"] = exc.__class__.__name__
    return result


def status(workspace: Path, settings: Optional[Dict[str, int]], *,
           now: Optional[float] = None) -> Dict[str, Any]:
    """Read existing accounting only; never create directories/schema or prune."""
    from prismor.runtime import store

    result: Dict[str, Any] = {"configured": settings is not None,
                              "window_seconds": WINDOW_SECONDS, "identities": [],
                              "error": None}
    if settings is None:
        return result
    limit = settings["requests_per_minute"] + settings.get("max_burst", 0)
    result.update(settings, limit=limit)
    try:
        path = store.existing_db_path()
        if path is None:
            return result
        connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=DATABASE_TIMEOUT)
        try:
            connection.execute("BEGIN")  # one consistent read snapshot during concurrent admissions
            if not connection.execute("SELECT 1 FROM sqlite_master WHERE name='rate_limit_admissions'").fetchone():
                return result
            stamp = _clock(connection, time.time() if now is None else now)
            rows = connection.execute(
                "SELECT identity, COUNT(*) FROM rate_limit_admissions "
                "WHERE workspace=? AND ts > ? AND identity NOT LIKE 'mcp-repeat:%' "
                "GROUP BY identity ORDER BY identity",
                (store.canonical_workspace_path(workspace), stamp - WINDOW_SECONDS)).fetchall()
            result["identities"] = [
                {"identity": key, "used": count, "remaining": max(0, limit - count),
                 "retry_after": _retry_after(connection, store.canonical_workspace_path(workspace),
                                             key, count, limit, stamp)}
                for key, count in rows]
        finally:
            connection.close()
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError) as exc:
        result["error"] = exc.__class__.__name__
    return result


# ── Session Denial Breaker (Issue #1021) ─────────────────────────────────────

DENIAL_BREAKER_DEFAULTS: Dict[str, Any] = {
    "enabled": False,
    "consecutive": 3,
    "total": 20,
    "action": "step_up",
}

_DENIAL_BREAKER_KEYS = frozenset(DENIAL_BREAKER_DEFAULTS)
_DENIAL_BREAKER_ACTIONS = frozenset({"step_up", "block"})

DENIAL_BREAKER_TIMEOUT = 2.0
DENIAL_BREAKER_TTL_SECONDS = 86400.0
DENIAL_BREAKER_MAX_RULES = 5

DENIAL_BREAKER_DDL = """
CREATE TABLE IF NOT EXISTS denial_breaker_state (
    workspace TEXT NOT NULL,
    session_scope TEXT NOT NULL,
    consecutive INTEGER NOT NULL DEFAULT 0,
    total INTEGER NOT NULL DEFAULT 0,
    tripped INTEGER NOT NULL DEFAULT 0,
    last_rules TEXT NOT NULL DEFAULT '[]',
    updated_at REAL NOT NULL,
    PRIMARY KEY (workspace, session_scope)
);
CREATE TABLE IF NOT EXISTS denial_breaker_calls (
    workspace TEXT NOT NULL,
    session_scope TEXT NOT NULL,
    call_key TEXT NOT NULL,
    kind TEXT NOT NULL,
    ts REAL NOT NULL,
    PRIMARY KEY (workspace, session_scope, call_key, kind)
);
CREATE INDEX IF NOT EXISTS idx_db_calls_ts ON denial_breaker_calls(ts);
CREATE INDEX IF NOT EXISTS idx_db_state_updated ON denial_breaker_state(updated_at);
"""

_BREAKER_CALL_ID_KEYS = (
    "tool_use_id", "toolUseId", "call_id", "callId", "tool_call_id", "toolCallId",
)

# Mirrors approvals_local._NON_SEMANTIC_INPUT_KEYS so retries/display metadata
# do not change a call's fingerprint.
_BREAKER_VOLATILE_INPUT_KEYS = frozenset({
    "description", "toolSummary", "summary", "justification", "explanation",
    "timeout", "timeout_ms", "WaitMsBeforeAsync", "NotificationTimeoutSeconds",
    "yield_time_ms", "max_output_tokens", "run_in_background", "IsDaemon",
    "SafeToAutoRun",
})


def validate_denial_breaker(raw: Any) -> List[str]:
    """Validate settings.denial_breaker. Empty list == valid."""
    if not isinstance(raw, dict):
        return ["settings.denial_breaker must be a mapping"]
    errors: List[str] = []
    if "enabled" in raw and type(raw["enabled"]) is not bool:
        errors.append("settings.denial_breaker.enabled must be a boolean")
    for key in ("consecutive", "total"):
        if key in raw:
            val = raw[key]
            if type(val) is not int or val < 1:
                errors.append(f"settings.denial_breaker.{key} must be an integer >= 1")
    if "action" in raw:
        val = raw["action"]
        if not isinstance(val, str) or val not in _DENIAL_BREAKER_ACTIONS:
            errors.append("settings.denial_breaker.action must be 'step_up' or 'block'")
    for key in sorted(raw.keys() - _DENIAL_BREAKER_KEYS):
        errors.append(f"settings.denial_breaker: unknown setting {key!r}")
    return errors


def normalize_denial_breaker(raw: Any) -> Optional[Dict[str, Any]]:
    """Return a complete normalized denial_breaker config dict, or None if unset."""
    if not isinstance(raw, dict):
        return None
    return {
        "enabled": bool(raw.get("enabled", DENIAL_BREAKER_DEFAULTS["enabled"])),
        "consecutive": int(raw.get("consecutive", DENIAL_BREAKER_DEFAULTS["consecutive"])),
        "total": int(raw.get("total", DENIAL_BREAKER_DEFAULTS["total"])),
        "action": str(raw.get("action", DENIAL_BREAKER_DEFAULTS["action"])),
    }


def _recloak_obj(obj: Any) -> Any:
    """Best-effort recloak via store._recloak_event so raw secrets never enter hashes."""
    try:
        from prismor.runtime.store import _recloak_event
        return _recloak_event(obj)
    except Exception:
        return obj


def _extract_native_call_id(
    event: Dict[str, Any],
    meta: Dict[str, Any],
    raw: Dict[str, Any],
    explicit_call_id: Optional[str],
) -> Optional[str]:
    if isinstance(explicit_call_id, str) and explicit_call_id:
        return explicit_call_id
    for container in (meta, raw, event):
        if not isinstance(container, dict):
            continue
        for key in _BREAKER_CALL_ID_KEYS:
            val = container.get(key)
            if isinstance(val, str) and val:
                return val
    tool_call = raw.get("toolCall") if isinstance(raw, dict) else None
    if isinstance(tool_call, dict):
        for key in ("toolCallId", "callId", "id"):
            val = tool_call.get(key)
            if isinstance(val, str) and val:
                return val
    return None


def denial_call_key(
    event: Dict[str, Any],
    *,
    call_id: Optional[str] = None,
    payload: Optional[Dict[str, Any]] = None,
) -> str:
    """Derive a stable, secret-free digest that matches across PreToolUse and
    PostToolUse/PostToolUseFailure. Never hashes response/output fields and
    never returns raw arguments or secrets."""
    ev = event if isinstance(event, dict) else {}
    meta = ev.get("metadata") if isinstance(ev.get("metadata"), dict) else {}
    raw: Dict[str, Any] = {}
    if isinstance(meta.get("raw"), dict):
        raw = dict(meta["raw"])
    if isinstance(payload, dict):
        raw = {**raw, **payload}

    # Priority 1: host-native tool call ID
    cid = _extract_native_call_id(ev, meta, raw, call_id)
    if cid:
        return "cid:" + _digest(["call_id", cid])

    # Priority 2: Antigravity stepIdx / step_index
    if str(ev.get("agent") or "") == "antigravity":
        step = meta.get("step_index")
        if step is None:
            step = raw.get("stepIdx")
        if step is None:
            step = raw.get("step_index")
        if step is not None and type(step) is not bool and str(step) != "":
            return "step:" + _digest(["antigravity", str(step)])

    # Priority 3: normalized recloaked tool + input fingerprint
    recloaked_ev = _recloak_obj(ev)
    if not isinstance(recloaked_ev, dict):
        recloaked_ev = ev
    recloaked_meta = recloaked_ev.get("metadata") if isinstance(recloaked_ev.get("metadata"), dict) else {}

    mcp_server = str(
        recloaked_ev.get("mcp_server")
        or raw.get("mcp_server_name")
        or raw.get("server")
        or ""
    )
    mcp_tool = str(recloaked_ev.get("mcp_tool") or "")
    kind = "mcp" if mcp_server else str(recloaked_ev.get("type") or "")

    tool_call = raw.get("toolCall") if isinstance(raw.get("toolCall"), dict) else {}
    tool_name = str(
        meta.get("tool_name")
        or raw.get("tool_name")
        or raw.get("toolName")
        or tool_call.get("name")
        or ""
    ).lower()

    input_part: Any = None
    raw_input: Any = None
    for k in ("tool_input", "toolInput", "toolArgs", "input"):
        if k in raw and raw[k] is not None:
            raw_input = raw[k]
            break
    if raw_input is None and isinstance(tool_call, dict) and tool_call.get("args") is not None:
        raw_input = tool_call.get("args")

    if isinstance(raw_input, str) and raw_input.strip():
        try:
            parsed = json.loads(raw_input)
            raw_input = parsed
        except ValueError:
            pass

    if isinstance(raw_input, dict):
        cleaned = {
            k: v for k, v in raw_input.items()
            if k not in _BREAKER_VOLATILE_INPUT_KEYS and v is not None
        }
        if cleaned:
            input_part = _recloak_obj(cleaned)
    elif raw_input is not None and raw_input != "":
        input_part = _recloak_obj(raw_input)

    if not input_part:
        fallback: Dict[str, Any] = {}
        for k in ("command", "path", "url", "query", "content"):
            val = recloaked_ev.get(k)
            if isinstance(val, str) and val:
                fallback[k] = " ".join(val.split()) if k in ("command", "path", "url") else val
        if fallback:
            input_part = fallback
        else:
            kw = recloaked_meta.get("kwargs")
            ar = recloaked_meta.get("args")
            if kw or ar:
                input_part = {"kwargs": kw, "args": ar}

    return "fp:" + _digest(["fp", kind, tool_name, mcp_server, mcp_tool, input_part])


def _open_breaker_db(workspace: Path) -> sqlite3.Connection:
    from prismor.runtime import store

    db_path = store.get_db_path(workspace)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # isolation_level=None for explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
    conn = sqlite3.connect(db_path, timeout=DENIAL_BREAKER_TIMEOUT, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=2000")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(DENIAL_BREAKER_DDL)
    return conn


def _parse_last_rules(raw: Any) -> List[str]:
    if not isinstance(raw, str) or not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(x)[:120] for x in parsed if isinstance(x, str) and x][-DENIAL_BREAKER_MAX_RULES:]
    except ValueError:
        pass
    return []


def record_denial(
    workspace: Path,
    session_scope: str,
    rule_id: str,
    cfg: Dict[str, Any],
    *,
    call_key: Optional[str] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Atomically record one enforced denial for (workspace, session_scope)."""
    from prismor.runtime import store

    result: Dict[str, Any] = {
        "consecutive": 0,
        "total": 0,
        "tripped": False,
        "deduped": False,
        "last_rules": [],
        "error": None,
    }
    if not session_scope:
        return result

    conn: Optional[sqlite3.Connection] = None
    try:
        stamp = time.time() if now is None else float(now)
        if not math.isfinite(stamp):
            raise ValueError("invalid timestamp")
        cutoff = stamp - DENIAL_BREAKER_TTL_SECONDS
        ws = store.canonical_workspace_path(workspace)

        conn = _open_breaker_db(workspace)
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM denial_breaker_calls WHERE ts <= ?", (cutoff,))
            conn.execute("DELETE FROM denial_breaker_state WHERE updated_at <= ?", (cutoff,))

            row = conn.execute(
                "SELECT consecutive, total, tripped, last_rules FROM denial_breaker_state "
                "WHERE workspace=? AND session_scope=?",
                (ws, session_scope),
            ).fetchone()
            consecutive = int(row[0]) if row else 0
            total = int(row[1]) if row else 0
            tripped = int(row[2]) if row else 0
            last_rules = _parse_last_rules(row[3]) if row else []

            if call_key and conn.execute(
                "SELECT 1 FROM denial_breaker_calls "
                "WHERE workspace=? AND session_scope=? AND call_key=? AND kind='counted'",
                (ws, session_scope, call_key),
            ).fetchone():
                conn.execute("COMMIT")
                result.update(
                    consecutive=consecutive,
                    total=total,
                    tripped=bool(tripped),
                    deduped=True,
                    last_rules=last_rules,
                )
                return result

            consecutive += 1
            total += 1
            if rule_id:
                last_rules = (last_rules + [str(rule_id)[:120]])[-DENIAL_BREAKER_MAX_RULES:]
            cons_limit = int(cfg["consecutive"])
            total_limit = int(cfg["total"])
            tripped = 1 if (tripped or consecutive >= cons_limit or total >= total_limit) else 0

            conn.execute(
                "INSERT INTO denial_breaker_state "
                "(workspace, session_scope, consecutive, total, tripped, last_rules, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(workspace, session_scope) DO UPDATE SET "
                "consecutive=excluded.consecutive, total=excluded.total, "
                "tripped=excluded.tripped, last_rules=excluded.last_rules, "
                "updated_at=excluded.updated_at",
                (ws, session_scope, consecutive, total, tripped, json.dumps(last_rules), stamp),
            )
            if call_key:
                conn.execute(
                    "INSERT OR IGNORE INTO denial_breaker_calls "
                    "(workspace, session_scope, call_key, kind, ts) "
                    "VALUES (?, ?, ?, 'counted', ?)",
                    (ws, session_scope, call_key, stamp),
                )
            conn.execute("COMMIT")
            result.update(
                consecutive=consecutive,
                total=total,
                tripped=bool(tripped),
                deduped=False,
                last_rules=last_rules,
            )
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError, KeyError) as exc:
        result["error"] = exc.__class__.__name__
    finally:
        if conn is not None:
            try:
                conn.close()
            except (sqlite3.Error, OSError) as exc:
                result["error"] = exc.__class__.__name__
    return result


def check_or_clear_streak(
    workspace: Path,
    session_scope: str,
    *,
    call_key: Optional[str] = None,
    record_held: bool = False,
    read_only: bool = False,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """Check whether the session breaker is tripped; if not tripped (and not
    read_only), reset the consecutive streak to 0 while keeping total."""
    from prismor.runtime import store

    result: Dict[str, Any] = {
        "consecutive": 0,
        "total": 0,
        "tripped": False,
        "last_rules": [],
        "error": None,
    }
    if not session_scope:
        return result

    conn: Optional[sqlite3.Connection] = None
    try:
        stamp = time.time() if now is None else float(now)
        if not math.isfinite(stamp):
            raise ValueError("invalid timestamp")
        cutoff = stamp - DENIAL_BREAKER_TTL_SECONDS
        ws = store.canonical_workspace_path(workspace)

        if read_only:
            path = store.existing_db_path()
            if path is None:
                return result
            conn = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=DENIAL_BREAKER_TIMEOUT)
            conn.execute("PRAGMA busy_timeout=2000")
            if not conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='denial_breaker_state'"
            ).fetchone():
                return result
            row = conn.execute(
                "SELECT consecutive, total, tripped, last_rules, updated_at "
                "FROM denial_breaker_state WHERE workspace=? AND session_scope=?",
                (ws, session_scope),
            ).fetchone()
            if not row or float(row[4]) <= cutoff:
                return result
            result.update(
                consecutive=int(row[0]),
                total=int(row[1]),
                tripped=bool(row[2]),
                last_rules=_parse_last_rules(row[3]),
            )
            return result

        existing = store.existing_db_path()
        if existing is None:
            return result
        conn = sqlite3.connect(existing, timeout=DENIAL_BREAKER_TIMEOUT, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=2000")
        if not conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='denial_breaker_state'"
        ).fetchone():
            return result
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM denial_breaker_calls WHERE ts <= ?", (cutoff,))
            conn.execute("DELETE FROM denial_breaker_state WHERE updated_at <= ?", (cutoff,))

            row = conn.execute(
                "SELECT consecutive, total, tripped, last_rules FROM denial_breaker_state "
                "WHERE workspace=? AND session_scope=?",
                (ws, session_scope),
            ).fetchone()
            if not row:
                conn.execute("COMMIT")
                return result

            consecutive = int(row[0])
            total = int(row[1])
            tripped = int(row[2])
            last_rules = _parse_last_rules(row[3])

            if tripped:
                if record_held and call_key:
                    conn.execute(
                        "INSERT OR REPLACE INTO denial_breaker_calls "
                        "(workspace, session_scope, call_key, kind, ts) "
                        "VALUES (?, ?, ?, 'held', ?)",
                        (ws, session_scope, call_key, stamp),
                    )
                conn.execute("COMMIT")
                result.update(
                    consecutive=consecutive,
                    total=total,
                    tripped=True,
                    last_rules=last_rules,
                )
                return result

            if consecutive > 0:
                conn.execute(
                    "UPDATE denial_breaker_state SET consecutive=0, updated_at=? "
                    "WHERE workspace=? AND session_scope=?",
                    (stamp, ws, session_scope),
                )
            conn.execute("COMMIT")
            result.update(
                consecutive=0,
                total=total,
                tripped=False,
                last_rules=last_rules,
            )
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError) as exc:
        result["error"] = exc.__class__.__name__
    finally:
        if conn is not None:
            try:
                conn.close()
            except (sqlite3.Error, OSError) as exc:
                result["error"] = exc.__class__.__name__
    return result


def reset_denial_breaker(
    workspace: Path,
    session_scope: str,
    *,
    held_call_key: Optional[str] = None,
    now: Optional[float] = None,
) -> bool:
    """Reset consecutive/total/tripped for (workspace, session_scope).

    When ``held_call_key`` is provided (inline-ask PostToolUse/PostToolUseFailure),
    resets ONLY if a matching non-expired 'held' row exists.
    When ``held_call_key`` is None (explicit local/org approval), resets unconditionally.
    """
    from prismor.runtime import store

    if not session_scope:
        return False
    db_path = store.existing_db_path()
    if db_path is None:
        return False

    conn: Optional[sqlite3.Connection] = None
    try:
        stamp = time.time() if now is None else float(now)
        if not math.isfinite(stamp):
            raise ValueError("invalid timestamp")
        cutoff = stamp - DENIAL_BREAKER_TTL_SECONDS
        ws = store.canonical_workspace_path(workspace)

        conn = sqlite3.connect(db_path, timeout=DENIAL_BREAKER_TIMEOUT, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=2000")
        tables = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name IN ('denial_breaker_state', 'denial_breaker_calls')"
            ).fetchall()
        }
        if len(tables) < 2:
            return False

        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("DELETE FROM denial_breaker_calls WHERE ts <= ?", (cutoff,))
            conn.execute("DELETE FROM denial_breaker_state WHERE updated_at <= ?", (cutoff,))

            if held_call_key is not None:
                matched = conn.execute(
                    "SELECT 1 FROM denial_breaker_calls "
                    "WHERE workspace=? AND session_scope=? AND call_key=? AND kind='held'",
                    (ws, session_scope, held_call_key),
                ).fetchone()
                if not matched:
                    conn.execute("COMMIT")
                    return False

            cur_state = conn.execute(
                "UPDATE denial_breaker_state "
                "SET consecutive=0, total=0, tripped=0, last_rules='[]', updated_at=? "
                "WHERE workspace=? AND session_scope=?",
                (stamp, ws, session_scope),
            )
            cur_held = conn.execute(
                "DELETE FROM denial_breaker_calls "
                "WHERE workspace=? AND session_scope=? AND kind='held'",
                (ws, session_scope),
            )
            conn.execute(
                "DELETE FROM denial_breaker_calls "
                "WHERE workspace=? AND session_scope=? AND kind='counted'",
                (ws, session_scope),
            )
            conn.execute("COMMIT")
            if held_call_key is not None:
                return True
            return bool(cur_state.rowcount > 0 or cur_held.rowcount > 0)
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError):
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except (sqlite3.Error, OSError):
                pass


def undo_denial(
    workspace: Path,
    session_scope: str,
    call_key: Optional[str],
    *,
    cfg: Optional[Dict[str, Any]] = None,
    now: Optional[float] = None,
) -> bool:
    """Roll back a previously counted denial (e.g., lifted by unlock_window,
    benign_settings_edit, defer allow, or local one-shot approval)."""
    from prismor.runtime import store

    if not session_scope or not call_key:
        return False
    db_path = store.existing_db_path()
    if db_path is None:
        return False

    conn: Optional[sqlite3.Connection] = None
    try:
        stamp = time.time() if now is None else float(now)
        if not math.isfinite(stamp):
            raise ValueError("invalid timestamp")
        ws = store.canonical_workspace_path(workspace)

        conn = sqlite3.connect(db_path, timeout=DENIAL_BREAKER_TIMEOUT, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=2000")
        tables = {
            r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name IN ('denial_breaker_state', 'denial_breaker_calls')"
            ).fetchall()
        }
        if len(tables) < 2:
            return False

        conn.execute("BEGIN IMMEDIATE")
        try:
            cur = conn.execute(
                "DELETE FROM denial_breaker_calls "
                "WHERE workspace=? AND session_scope=? AND call_key=? AND kind='counted'",
                (ws, session_scope, call_key),
            )
            if cur.rowcount == 0:
                conn.execute("COMMIT")
                return False

            row = conn.execute(
                "SELECT consecutive, total, tripped, last_rules FROM denial_breaker_state "
                "WHERE workspace=? AND session_scope=?",
                (ws, session_scope),
            ).fetchone()
            if not row:
                conn.execute("COMMIT")
                return False

            new_consecutive = max(0, int(row[0]) - 1)
            new_total = max(0, int(row[1]) - 1)
            old_tripped = int(row[2])
            last_rules = _parse_last_rules(row[3])[:-1]

            if cfg is not None:
                cons_limit = int(cfg["consecutive"])
                total_limit = int(cfg["total"])
                new_tripped = 1 if (new_consecutive >= cons_limit or new_total >= total_limit) else 0
            else:
                new_tripped = 0 if (new_consecutive == 0 and new_total == 0) else old_tripped

            conn.execute(
                "UPDATE denial_breaker_state "
                "SET consecutive=?, total=?, tripped=?, last_rules=?, updated_at=? "
                "WHERE workspace=? AND session_scope=?",
                (new_consecutive, new_total, new_tripped, json.dumps(last_rules), stamp, ws, session_scope),
            )
            conn.execute("COMMIT")
            return True
        except Exception:
            if conn.in_transaction:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            raise
    except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError, KeyError):
        return False
    finally:
        if conn is not None:
            try:
                conn.close()
            except (sqlite3.Error, OSError):
                pass
