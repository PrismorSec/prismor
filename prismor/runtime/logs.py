"""prismor/runtime/logs.py — every recorded agent event, filterable, for the
dashboard's Logs page (GET /api/logs, GET /api/logs/event).

The tool name lives inside each event's raw_json, and reading those blobs for
a week of events takes seconds. So each workspace DB gets a small in-process
index of light rows (no blobs), built once and topped up with only the new
events on every request. Filters, facet counts and the chart run over it.

Building it for all 30 days takes many seconds on a large store, so there are
two: a small one that answers windows up to RECENT_DAYS, and the full one, built
outside the lock and swapped in when it is ready.

ponytail: the index grows for the life of the server (about 100 bytes a row,
~30 MB per 300k events); prune by ts if a long-lived server ever needs it.
"""
from __future__ import annotations

import json
import threading
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from prismor.runtime import refusals
from prismor.runtime.inline_images import public, strip_images_deep
from prismor.runtime.store import (
    _SETTLED_PHASES, _absolute_time_store, _connect_ro, _epoch_of, _read_failed, _relative_time_store,
    _reports_failed_reads, _state_query_workspaces, get_db_path, pct_change,
)

MAX_DAYS = 30
RECENT_DAYS = 7
STATUSES = ("allowed", "blocked", "asked", "flagged")
_LOCK = threading.Lock()
_BUILD = threading.Lock()  # one full build at a time; never taken while holding _LOCK
_IDX: Dict[str, Dict[str, Any]] = {}     # full, MAX_DAYS
_RECENT: Dict[str, Dict[str, Any]] = {}  # stands in until the full one is ready
_BLOCKS: Dict[int, Dict[str, int]] = {}  # days -> blocked calls per session, as last counted

# Light rows only: no blobs kept, though the tool name is read out of one.
_ROWS_SQL = """
SELECT e.id, e.ts, e.session_id, e.type, e.agent_event,
       json_extract(e.raw_json, '$.metadata.tool_name') AS tool,
       json_extract(e.raw_json, '$.metadata.raw.tool_use_id') AS use_id,
       substr(coalesce(nullif(e.command_text, ''), nullif(e.path_text, ''),
                       nullif(e.url_text, ''), substr(e.content_text, 1, 300), ''), 1, 300) AS detail
FROM events e INDEXED BY idx_events_ts
WHERE e.ts >= ? AND e.id > ? AND e.type != 'supply_chain'
"""
_ACTIVE_SQL = "SELECT DISTINCT session_id FROM events INDEXED BY idx_events_ts WHERE ts >= ? AND type != 'supply_chain'"
# Same columns for whole sessions. The unary + keeps SQLite off the ts index.
_SESSION_ROWS_SQL = _ROWS_SQL.split("FROM events")[0] + """FROM events e
WHERE e.session_id IN (SELECT value FROM json_each(?)) AND +e.ts >= ? AND e.type != 'supply_chain'
"""  # nosec B608 - joins module constants; values are bound
_FINDINGS_SQL = """
SELECT rowid, session_id, event_index, severity, category, title,
       json_extract(enrichment_json, '$.action'), json_extract(enrichment_json, '$.mode'),
       json_extract(enrichment_json, '$.ruleId'), json_extract(enrichment_json, '$.contextInert')
FROM findings WHERE rowid > ?
"""
_SESSION_FINDINGS_SQL = _FINDINGS_SQL.split("WHERE")[0] + """WHERE session_id IN (SELECT value FROM json_each(?))
ORDER BY rowid
"""  # nosec B608 - joins module constants; values are bound


def _status(findings: List[tuple]) -> str:
    """One outcome per event. `flagged` covers findings that did not stop the
    call: observe mode, warn/log rules, matched text that never runs, and old
    findings with no action."""
    if not findings:
        return "allowed"
    # finding tuple: (severity, category, title, action, mode, rule[, contextInert])
    acts = {(f[3] or "", f[4] or "") for f in findings if not any(f[6:])}
    if any(a == "block" and m in ("enforce", "") for a, m in acts):
        return "blocked"
    if any(a == "step_up" for a, _ in acts):
        return "asked"
    return "flagged"


def _settle(rows: List[tuple], cutoff: str) -> List[tuple]:
    """(ws, row, findings on the call, findings on its result, result) -> `_all_rows` tuples.

    Makes "blocked" mean stopped, as `store._settle_blocks` does for one session:
    with a transcript, what it shows Prismor refused; without one, an enforced
    match before the call. Any other match is `flagged`: the call ran."""
    newest: Dict[str, int] = {}
    for x in reversed(rows):  # oldest session first
        newest[x[1][2]] = max(x[1][0], newest.get(x[1][2], 0))
    calls, prompts, readable = refusals.read(newest)
    asked: Dict[str, List[int]] = {p["session"]: [] for p in prompts}
    done = set()  # calls that have a row
    out = []
    for wi, r, fs, on_result, res in rows:
        status = _status(fs + on_result)
        sid, phase, use = r[2], r[4], r[10]
        pre = phase in ("PreToolUse", "UserPromptSubmit")
        twin = bool(use) and use in done  # a hook installed at two scopes logs each call twice
        if sid in readable:
            stopped = pre and use in calls and not twin
        else:
            stopped = status == "blocked" and (
                phase not in _SETTLED_PHASES or (pre and not twin and _status(fs) == "blocked"))
        if stopped or status == "blocked":
            status = "blocked" if stopped else "flagged"
        if use and pre:
            done.add(use)
        if sid in asked and r[3] == "prompt":
            asked[sid].append(len(out))
        out.append((wi, r, status, fs + on_result, res))
    missing = [c for i, c in calls.items() if i not in done]
    for p in prompts:  # a refused prompt has no id: the prompt row nearest before the refusal
        at = _epoch_of(p["ts"]) or 0
        near = [i for i in asked[p["session"]] if out[i][2] != "blocked"
                and -1 <= at - (_epoch_of(out[i][1][1]) or 0) <= 30]
        if near:
            i = near[0]  # newest first
            out[i] = (*out[i][:2], "blocked", *out[i][3:])
        else:
            missing.append(p)
    agents = {x[1][2]: (x[0], x[1][9]) for x in rows}
    for c in missing:  # a timeout leaves no event, so these have no record to open
        if c["ts"] < cutoff:
            continue
        wi, agent = agents[c["session"]]
        tool = c["tool"]
        server = _server(tool)
        kind = "prompt" if not tool else "mcp" if server else "shell" if tool == "Bash" else "tool_result"
        title = "Prismor's check timed out" if c["by"] == "timeout" else "Blocked by Prismor"
        out.append((wi, (0, c["ts"], c["session"], kind, "PreToolUse" if tool else "UserPromptSubmit", tool, server,
                         c["detail"][:300], -1, agent, c["id"]), "blocked",
                    [("high", "runtime_policy", title, "block", "enforce", "")], None))
    out.sort(key=lambda x: x[1][1], reverse=True)
    return out


def _server(tool: str) -> str:
    return tool[5:].split("__", 1)[0] if tool.startswith("mcp__") and "__" in tool[5:] else ""


def _new_index(recent: bool = False) -> Dict[str, Any]:
    # post: call event id -> (result id, result ts, result rn); merged: result
    # ids folded into their call; pending: calls still waiting for a result.
    # sids: the sessions a recent index holds; None on a full one.
    return {"last_id": 0, "last_f": 0, "rows": [], "findings": {}, "post": {}, "merged": set(), "pending": {},
            "sids": set() if recent else None}


def _cutoff(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")


def _refresh(db, idx: Dict[str, Any]) -> bool:
    """Add what is new in the store to `idx`. False if the store can't be opened."""
    conn = _connect_ro(db)
    if conn is None:
        _read_failed(db)
        return False
    try:
        conn.execute("BEGIN")  # every read below sees the same store
        shape = tuple(conn.execute(sql).fetchone()[0] for sql in (
            "PRAGMA schema_version", "SELECT COUNT(*) FROM sessions"))
        held = idx.get("shape")
        if held and (shape[0] != held[0] or shape[1] < held[1]):
            # `prismor storage` ran: compacting renumbers the findings' rowids
            # (and raises this version), and removing leaves fewer sessions.
            idx.update(_new_index(recent=idx["sids"] is not None))
        idx["shape"] = shape
        sids_held = idx["sids"]
        first_recent = sids_held is not None and not idx["last_id"]
        # The first recent read needs only to know which sessions to bring in.
        new = [] if first_recent else conn.execute(_ROWS_SQL, (_cutoff(MAX_DAYS), idx["last_id"])).fetchall()
        fresh = ""
        if sids_held is not None:
            # A result pairs with the oldest open call of its session, which can be
            # older than the recent window. So a session comes in whole or not at all.
            joined = ({r[0] for r in conn.execute(_ACTIVE_SQL, (_cutoff(RECENT_DAYS),))} if first_recent
                      else {r["session_id"] for r in new} - sids_held)
            if joined:
                fresh = json.dumps(sorted(joined))
                new = [r for r in new if r["session_id"] not in joined]
                new += conn.execute(_SESSION_ROWS_SQL, (fresh, _cutoff(MAX_DAYS))).fetchall()
        # findings.event_index is the event's position in its WHOLE session,
        # so number every event of the sessions these rows belong to.
        sids = list({r["session_id"] for r in new})
        rn: Dict[int, int] = {}
        for k in range(0, len(sids), 500):
            chunk = sids[k:k + 500]
            prev, n = None, 0
            for sid, eid in conn.execute(
                    f"SELECT session_id, id FROM events WHERE session_id IN ({','.join('?' * len(chunk))}) "  # nosec B608
                    "ORDER BY session_id, id", chunk):
                n = n + 1 if sid == prev else 0
                prev = sid
                rn[eid] = n
        agents = dict(conn.execute("SELECT session_id, agent FROM sessions").fetchall()) if new else {}
        if sids_held is None:
            found = conn.execute(_FINDINGS_SQL, (idx["last_f"],)).fetchall()
        else:
            found = [f for f in conn.execute(_FINDINGS_SQL, (idx["last_f"],)) if f[1] in sids_held] if sids_held else []
            if fresh:
                found += conn.execute(_SESSION_FINDINGS_SQL, (fresh,)).fetchall()
        last_f = conn.execute("SELECT coalesce(max(rowid), 0) FROM findings").fetchone()[0]
        # All reads are done: from here `idx` changes, and nothing can fail halfway.
        new.sort(key=lambda r: r["id"])
        for r in new:
            # One row per tool call: a PostToolUse folds into its PreToolUse,
            # matched on the agent's tool_use_id, else the oldest open call of
            # the same tool in the same session.
            ev = (r["agent_event"] or "").lower()
            if ev in ("pretooluse", "posttooluse"):
                key = (r["session_id"], "u", r["use_id"]) if r["use_id"] else (r["session_id"], "t", r["tool"] or "")
                if ev == "pretooluse":
                    idx["pending"].setdefault(key, []).append(r["id"])
                else:
                    open_calls = idx["pending"].get(key)
                    if open_calls:
                        pre = open_calls.pop(0)
                        if not open_calls:
                            del idx["pending"][key]
                        idx["post"][pre] = (r["id"], r["ts"] or "", rn.get(r["id"], -1))
                        idx["merged"].add(r["id"])
            tool = r["tool"] or ""
            server = _server(tool)
            # The store types every MCP call `tool_result`; call it what it is.
            etype = "mcp" if server else (r["type"] or "")
            idx["rows"].append((r["id"], r["ts"] or "", r["session_id"], etype, r["agent_event"] or "",
                                tool, server, r["detail"] or "", rn.get(r["id"], -1), agents.get(r["session_id"]) or "", r["use_id"] or ""))
            idx["last_id"] = max(idx["last_id"], r["id"])
        if new:
            # Newest first; the id breaks ties, so both indexes give one order.
            idx["rows"].sort(key=lambda x: (x[1], -x[0]), reverse=True)
        for f in found:
            idx["findings"].setdefault((f[1], f[2]), []).append(tuple(f)[3:])
        idx["last_f"] = last_f
        if fresh:
            sids_held |= joined
    finally:
        conn.close()
    return True


def _build_full() -> None:
    """Build the MAX_DAYS index of every store that has none. Holds _LOCK only
    to swap it in, so short windows keep answering from the recent index."""
    with _BUILD:
        for ws in _state_query_workspaces():
            db = get_db_path(ws)
            if str(db) in _IDX:
                continue
            idx = _new_index()
            if _refresh(db, idx):
                with _LOCK:
                    _IDX[str(db)] = idx
                    _RECENT.pop(str(db), None)


def warm() -> None:
    """Build the indexes ahead of the first request, the recent one first."""
    # The last one reads the transcripts the comparison with the previous week needs.
    for step in (lambda: _all_rows(RECENT_DAYS), _build_full, lambda: _all_rows(RECENT_DAYS * 2)):
        try:
            step()
        except Exception:
            pass


def _all_rows(days: int):
    """(workspace index, row, status, findings, result) for every call or
    event in the window, newest first. `result` is the folded-in PostToolUse."""
    if days > RECENT_DAYS:
        _build_full()
    cutoff = _cutoff(days)
    out = []
    with _LOCK:
        for wi, ws in enumerate(_state_query_workspaces()):
            db = get_db_path(ws)
            idx = _IDX.get(str(db))
            if idx is None:
                if days > RECENT_DAYS:
                    continue  # the store could not be opened
                idx = _RECENT.setdefault(str(db), _new_index(recent=True))
            _refresh(db, idx)
            fmap, post, merged = idx["findings"], idx["post"], idx["merged"]
            for r in idx["rows"]:
                if r[1] < cutoff:
                    break
                if r[0] in merged:
                    continue
                res = post.get(r[0])
                out.append((wi, r, fmap.get((r[2], r[8]), []), fmap.get((r[2], res[2]), []) if res else [], res))
    out.sort(key=lambda x: x[1][1], reverse=True)
    out = _settle(out, cutoff)  # reads transcripts, so not while holding _LOCK
    _BLOCKS[days] = Counter(x[1][2] for x in out if x[2] == "blocked")
    return out


def _with_previous(days: int) -> Tuple[List[tuple], Optional[int]]:
    """The window's rows, and how many calls were blocked in the same number of days
    before it: None while the full index is being built, or when it is too short."""
    if days * 2 > MAX_DAYS or not all(str(get_db_path(ws)) in _IDX for ws in _state_query_workspaces()):
        return _all_rows(days), None
    wide, edge = _all_rows(days * 2), _cutoff(days)
    rows = [x for x in wide if x[1][1] >= edge]
    _BLOCKS[days] = Counter(x[1][2] for x in rows if x[2] == "blocked")
    return rows, sum(x[2] == "blocked" for x in wide[len(rows):])


def _blocks(rows: List[tuple], prev: Optional[int]) -> Dict[str, Any]:
    """What the Overview and Sessions cards say about blocked calls."""
    # So the page does not say "all clear" over a serious match that ran.
    severe = sum(x[2] == "flagged" and any(str(f[0]).lower() in ("critical", "high") for f in x[3]) for x in rows)
    rows = [x for x in rows if x[2] == "blocked"]
    last: Dict[str, tuple] = {}
    for x in rows:
        last.setdefault(x[1][2], x[1])  # newest first
    return {"total": len(rows), "change": pct_change(len(rows), prev), "severe": severe,
            "agents": [{"agent": a or "unknown", "blocked": n}
                       for a, n in Counter(x[1][9] for x in rows).most_common(10)],
            "sessions": [{"sessionId": sid, "agent": last[sid][9] or "unknown", "blocked": n,
                          "lastSeen": _relative_time_store(last[sid][1]),
                          "lastSeenAbs": _absolute_time_store(last[sid][1])}
                         for sid, n in Counter(x[1][2] for x in rows).most_common(10)]}


def blocked_by_session(days: int) -> Optional[Dict[str, int]]:
    """Blocked calls per session as last counted; None before the first count. Never waits."""
    return _BLOCKS.get(max(1, min(days or MAX_DAYS, MAX_DAYS)))


@_reports_failed_reads
def stops(days: int, limit: int = 100) -> Dict[str, Any]:
    """The newest blocked calls, for the "Stopped by Prismor" card: the same rows Logs lists."""
    from prismor.runtime import devlog
    days = max(1, min(days or RECENT_DAYS, MAX_DAYS))
    rows = [x for x in _all_rows(days) if x[2] == "blocked"]
    calls, prompts, readable = refusals.read({x[1][2]: x[1][0] for x in reversed(rows)})
    why = {**{c["ts"]: c for c in prompts}, **calls}
    out = []
    for _, r, _s, fs, _res in rows[:limit]:
        real = why.get(r[10]) or why.get(r[1]) or {}
        out.append({"ts": r[1], "tool": r[5] or r[3], "detail": real.get("detail") or r[7], "sessionId": r[2],
                    "by": real.get("by") or "prismor", "error": real.get("error") or next(
                        (f[2] for f in fs if f[3] == "block" and not any(f[6:])), fs[0][2] if fs else "Blocked by Prismor")})
    return {"stops": devlog._redact(out), "stopsDays": days, "stopsTotal": len(rows),
            # No transcript: if Prismor was paused at the time, the call ran.
            "stopsUnsure": sum(x[1][2] not in readable for x in rows)}


def _tool_label(r) -> str:
    return r[5] or r[3] or r[4] or "event"


_FACETS = {
    "status": lambda x: x[2],
    "type": lambda x: x[1][3] or "other",
    "tool": lambda x: _tool_label(x[1]),
    "server": lambda x: x[1][6],
    "agent": lambda x: x[1][9],
    "session": lambda x: x[1][2],
    # One event can trip several rules, so this facet is a set. A finding with
    # no rule id falls back to its category.
    "rule": lambda x: {f[5] or f[1] for f in x[3] if f[5] or f[1]},
}


def _vals(k, x) -> set:
    v = _FACETS[k](x)
    return v if isinstance(v, set) else {v}


# Bar widths the zoomed chart may use, in seconds: 1s up to one day.
_FIT_STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400]


def _fit_buckets(stamps: List[tuple]) -> tuple:
    """Buckets that span just the time the calls happened in, with the width picked to give
    about 40 bars. Returns (buckets, step_seconds). `stamps` is [(datetime, status)]."""
    lo, hi = min(t for t, _ in stamps), max(t for t, _ in stamps)
    span = max((hi - lo).total_seconds(), 60)  # a lone call should not fill the whole plot
    sec = next((m for m in _FIT_STEPS if span / m <= 40), _FIT_STEPS[-1])
    step = timedelta(seconds=sec)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    start = epoch + ((lo - epoch) // step) * step - step * 2  # air before the first call
    n = max(24, int((hi - start) / step) + 3)
    buckets = [{"t": (start + step * i).isoformat(), **{s: 0 for s in STATUSES}} for i in range(n)]
    for t, status in stamps:
        buckets[int((t - start) / step)][status] += 1
    return buckets, sec


@_reports_failed_reads
def query_logs(filters: Dict[str, str], page: int = 1, limit: int = 50, days: int = 7, bucket_hours: int = 0,
               fit: bool = False) -> Dict[str, Any]:
    days = max(1, min(days or 7, MAX_DAYS))
    bucket_hours = max(0, min(bucket_hours or 0, 24))
    limit = max(1, min(limit, 200))
    rows, prev = _with_previous(days) if fit else (_all_rows(days), None)
    blocks = _blocks(rows, prev) if fit else None
    want = {k: set(v for v in (filters.get(k) or "").split(",") if v) for k in _FACETS}
    q = (filters.get("q") or "").strip().lower()

    def base_ok(x):
        r = x[1]
        return not q or q in r[7].lower() or q in r[5].lower() or q in r[2]

    base = [x for x in rows if base_ok(x)]

    def passes(x, skip=""):
        return all(not v or k == skip or v & _vals(k, x) for k, v in want.items())

    # Each facet counts what the OTHER filters leave, so its own boxes stay open.
    facets = {}
    for k in _FACETS:
        counts: Dict[str, int] = {}
        for x in base:
            if passes(x, k):
                for key in _vals(k, x):
                    if key:
                        counts[key] = counts.get(key, 0) + 1
        top = sorted(counts.items(), key=lambda kv: -kv[1])
        facets[k] = [{"value": v, "count": c} for v, c in (top if k == "status" else top[:300])]

    hits = [x for x in base if passes(x)]
    stats = {s: 0 for s in STATUSES}
    for x in hits:
        stats[x[2]] += 1
    stats["total"] = len(hits)
    stats["sessions"] = len({x[1][2] for x in hits})

    # Chart: hourly for one day, daily otherwise, stacked by outcome.
    now = datetime.now(timezone.utc)
    hourly = days == 1 and not bucket_hours
    if bucket_hours:
        # Finer bars for the Overview chart: every `bucket_hours` hours, aligned to the clock.
        n = max(1, days * 24 // bucket_hours)
        step = timedelta(hours=bucket_hours)
        floor = now.replace(minute=0, second=0, microsecond=0)
        start = floor.replace(hour=floor.hour - floor.hour % bucket_hours) - step * n
        n += 1  # both ends are part bars; without this the oldest hours fell off the chart
    else:
        n = 24 if hourly else days
        step = timedelta(hours=1) if hourly else timedelta(days=1)
        start = (now.replace(minute=0, second=0, microsecond=0) if hourly
                 else now.replace(hour=0, minute=0, second=0, microsecond=0)) - step * (n - 1)
    buckets = [{"t": (start + step * i).isoformat(), **{s: 0 for s in STATUSES}} for i in range(n)]
    stamps = []
    for x in hits:
        try:
            ts = datetime.fromisoformat(x[1][1].replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
        stamps.append((ts, x[2]))
        i = int((ts - start) / step)
        if 0 <= i < n:
            buckets[i][x[2]] += 1
    # Calls bunched into a few bars of a long window (a demo, a fresh install, one busy
    # afternoon) draw as one stub. Zoom the chart to when they happened instead.
    fit_seconds = 0
    if fit and stamps and sum(1 for b in buckets if any(b[st] for st in STATUSES)) < 4:
        buckets, fit_seconds = _fit_buckets(stamps)

    pages = max(1, -(-len(hits) // limit))
    page = max(1, min(page, pages))
    items = []
    for wi, r, status, fs, res in hits[(page - 1) * limit: page * limit]:
        items.append({
            "post": f"{wi}:{res[0]}" if res else "", "ms": _ms(r[1], res[1]) if res else None,
            "id": f"{wi}:{r[0]}" if r[0] else "", "ts": r[1], "rel": _relative_time_store(r[1]), "abs": _absolute_time_store(r[1]),
            "session": r[2], "type": r[3], "event": r[4], "tool": _tool_label(r), "server": r[6],
            "detail": r[7], "agent": r[9], "status": status,
            "findings": [{"severity": f[0], "category": f[1], "title": f[2], "action": f[3], "mode": f[4], "rule": f[5]} for f in fs[:3]],
        })
    return {"items": items, "total": len(hits), "page": page, "pages": pages, "limit": limit,
            "days": days, "hourly": hourly, "bucketHours": bucket_hours, "fitSeconds": fit_seconds, "stats": stats, "histogram": buckets, "facets": facets,
            **({"blocks": blocks} if fit else {})}


def _ms(a: str, b: str):
    try:
        return max(0, int((datetime.fromisoformat(b) - datetime.fromisoformat(a)).total_seconds() * 1000))
    except (ValueError, TypeError):
        return None


def _clip(v, n=4000):
    if isinstance(v, str):
        return v if len(v) <= n else v[:n] + f"… ({len(v) - n} more chars)"
    if isinstance(v, dict):
        return {k: _clip(x, n) for k, x in v.items()}
    if isinstance(v, list):
        return [_clip(x, n) for x in v[:200]]
    return v


def _load_event(conn, eid: int):
    e = conn.execute("SELECT id, session_id, ts, type, agent_event, raw_json FROM events WHERE id = ?", (eid,)).fetchone()
    if e is None:
        return None, [], {}, []
    rn = conn.execute("SELECT COUNT(*) FROM events WHERE session_id = ? AND id < ?", (e["session_id"], eid)).fetchone()[0]
    fs = conn.execute("SELECT finding_id, severity, category, title, evidence, enrichment_json FROM findings "
                      "WHERE session_id = ? AND event_index = ?", (e["session_id"], rn)).fetchall()
    try:
        raw = json.loads(e["raw_json"] or "{}")
    except ValueError:
        raw = {"raw_json": e["raw_json"]}
    findings = []
    for f in fs:
        try:
            enr = json.loads(f["enrichment_json"] or "{}")
        except ValueError:
            enr = {}
        findings.append({"id": f["finding_id"], "severity": f["severity"], "category": f["category"],
                         "title": f["title"], "evidence": _clip(f["evidence"] or "", 2000),
                         "action": enr.get("action"), "mode": enr.get("mode"), "rule": enr.get("ruleId"),
                         "contextInert": bool(enr.get("contextInert"))})
    raw, images = strip_images_deep(raw)
    return e, findings, _clip(raw), public(images)


def get_log_event(ident: str, post: str = "") -> Dict[str, Any]:
    """One call in full: the stored call record and, when given, its result
    record (long strings clipped), with every finding on either."""
    try:
        wi, eid = (int(p) for p in ident.split(":", 1))
        pid = int(post.split(":", 1)[1]) if post else 0
        ws = _state_query_workspaces()[wi]
    except (ValueError, IndexError):
        return {"error": "unknown event"}
    conn = _connect_ro(get_db_path(ws))
    if conn is None:
        return {"error": "store unavailable"}
    try:
        e, findings, raw, images = _load_event(conn, eid)
        if e is None:
            return {"error": "unknown event"}
        result = None
        if pid:
            pe, pf, praw, pimages = _load_event(conn, pid)
            if pe is not None and pe["session_id"] == e["session_id"]:
                findings += [{**f, "on": "result"} for f in pf]
                result = {"ts": pe["ts"], "abs": _absolute_time_store(pe["ts"] or ""), "event": pe["agent_event"],
                          "ms": _ms(e["ts"], pe["ts"]), "raw": praw, "images": pimages}
        hook = (raw.get("metadata") or {}) if isinstance(raw, dict) else {}
        use = str((hook.get("raw") or {}).get("tool_use_id") or "") if isinstance(hook.get("raw"), dict) else ""
        on_call, on_result = ([(f["severity"], f["category"], f["title"], f["action"], f["mode"], f["rule"], f["contextInert"])
                               for f in findings if (f.get("on") == "result") is late] for late in (False, True))
        row = (eid, e["ts"] or "", e["session_id"], e["type"], e["agent_event"] or "", "", "", "", 0, "", use)
        status = next(x[2] for x in _settle([(wi, row, on_call, on_result, None)], "~") if x[1][0] == eid)
        stopped = refusals.read({e["session_id"]: eid})[0].get(use) or {}
        return {"id": ident, "session": e["session_id"], "ts": e["ts"], "abs": _absolute_time_store(e["ts"] or ""),
                "type": e["type"], "event": e["agent_event"],
                "status": status, "refusal": stopped.get("error") or "",
                "findings": findings, "raw": raw, "images": images, "result": result}
    finally:
        conn.close()
