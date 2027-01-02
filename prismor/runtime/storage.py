"""What takes the space in Prismor's folder, and removing old session data.

``prismor storage`` only looks. ``remove`` and ``compact`` are for a person at a
terminal with the Prismor password (unlock.confirm_person); the self-edit rule
stops an agent before that. Nothing here runs by itself.

Removal works from a short list of what a session leaves behind: the files in
``sessions/`` whose endings are below, and that session's rows in four tables.
Everything else in the folder is shown and left alone: the signed audit trail,
secrets, policy, approvals, trust baselines, spend history, what a session read
or was allowed (``taint/``, ``scoped/``), and any file this version does not know.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from prismor.runtime.store import _epoch_of, existing_db_path, prismor_home

MIN_DAYS = 7  # a session someone may still be in is never this old
_DAY = 86400

# Endings of the files a session has in sessions/ (store.session_log_path and
# its sidecars), the longest first so ``.jsonl.lock`` is not read as ``.lock``.
_ENDINGS = (".snapshot.lock.lock", ".analysis.json.lock", ".snapshot.lock", ".analysis.json", ".jsonl")
_TABLES = ("events", "findings", "hook_timings", "sessions")


class StorageError(Exception):
    """A reason not to go on, in words for the person."""


def parse_days(text: str) -> int:
    match = re.fullmatch(r"\s*(\d{1,5})\s*d?(?:ays?)?\s*", str(text or ""))
    if not match:
        raise StorageError(f"'{text}' is not an age. Give days, for example --older-than 90d")
    days = int(match.group(1))
    if days < MIN_DAYS:
        raise StorageError(f"The shortest age is {MIN_DAYS}d, so a session still in use is never removed.")
    return days


def size(n: float) -> str:
    for unit in ("B", "KB", "MB"):
        if n < 1000:
            return f"{n:.0f} {unit}"
        n /= 1000
    return f"{n:.1f} GB"


def _tree_size(path: Path) -> int:
    """Bytes below ``path``. Links are counted as links, never followed."""
    try:
        info = path.lstat()
    except OSError:
        return 0
    if not stat.S_ISDIR(info.st_mode):
        return info.st_size
    total = 0
    for folder, _, names in os.walk(path):
        for name in names:
            try:
                total += os.lstat(os.path.join(folder, name)).st_size
            except OSError:
                pass
    return total


def _read_only(db: Path) -> sqlite3.Connection:
    return sqlite3.connect(f"{db.as_uri()}?mode=ro", uri=True, timeout=30)


def _tables(con: sqlite3.Connection) -> Set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}


def _db_pages(con: sqlite3.Connection) -> Tuple[int, int]:
    """(bytes in use, bytes free inside the file)"""
    page, count, free = (con.execute(f"PRAGMA {p}").fetchone()[0]  # nosec B608 - constants
                         for p in ("page_size", "page_count", "freelist_count"))
    return (count - free) * page, free * page


def overview() -> Dict[str, Any]:
    """Everything in the Prismor folder by size. Changes nothing."""
    home = prismor_home()
    db = existing_db_path()
    parts = {"database": 0, "sessions": 0, "audit": 0}
    other: List[Tuple[str, int]] = []
    try:
        entries = sorted(home.iterdir())
    except OSError:
        entries = []
    for entry in entries:
        n = _tree_size(entry)
        if db is not None and re.fullmatch(re.escape(db.name) + r"(-wal|-shm|-journal)?", entry.name):
            parts["database"] += n
        elif entry.name in ("sessions", "audit"):
            parts[entry.name] = n
        else:
            other.append((entry.name + ("/" if entry.is_dir() else ""), n))
    out: Dict[str, Any] = {"home": str(home), "total": sum(parts.values()) + sum(n for _, n in other), **parts,
                           "databaseFree": 0, "sessionCount": 0,
                           "other": sorted(other, key=lambda x: -x[1])}
    if db is not None:
        try:
            con = _read_only(db)
            try:
                out["databaseFree"] = _db_pages(con)[1]
                out["sessionCount"] = con.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            finally:
                con.close()
        except sqlite3.Error:
            pass
    return out


def _session_ids(record: Any) -> Set[str]:
    if isinstance(record, list):
        return set().union(*map(_session_ids, record)) if record else set()
    if not isinstance(record, dict):
        return set()
    found: Set[str] = set()
    for key, value in record.items():
        if isinstance(value, str) and str(key).replace("_", "").lower().endswith("sessionid"):
            found.add(value)
        else:
            found |= _session_ids(value)
    return found


def _waiting_for_upload(con: Optional[sqlite3.Connection]) -> Set[str]:
    """Sessions with something still queued for the console, from any identity's
    queue. A queue that cannot be read stops the clean-up: it may name any session."""
    waiting: Set[str] = set()
    home = prismor_home()
    for path in sorted([*home.glob("telemetry-spool*.jsonl"), *home.glob("telemetry-inflight*.jsonl")]):
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    waiting |= _session_ids(json.loads(line))
        except FileNotFoundError:
            continue  # uploaded meanwhile
        except (OSError, ValueError) as exc:
            raise StorageError(f"Cannot read what is waiting for upload ({path.name}: {exc}), so nothing is removed.")
    if con is not None and "outbox" in _tables(con):  # an older version's queue
        waiting |= {r[0] for r in con.execute("SELECT session_id FROM outbox WHERE synced_at IS NULL") if r[0]}
    return waiting


def _stem(session_id: str) -> str:
    """The file name a session id gets; the same rule as store.session_log_path."""
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in session_id)


def _files() -> Dict[str, List[Path]]:
    """{file name without its ending: files} for the session files we know."""
    found: Dict[str, List[Path]] = {}
    folder = prismor_home() / "sessions"
    try:
        entries = list(os.scandir(folder))
    except OSError:
        return found
    for entry in entries:
        ending = next((e for e in _ENDINGS if entry.name.endswith(e)), None)
        if ending and len(entry.name) > len(ending) and entry.is_file(follow_symlinks=False):
            found.setdefault(entry.name[:-len(ending)], []).append(Path(entry.path))
    return found


def _newest(files: List[Path], stamps: List[Any]) -> Optional[float]:
    """When a session was last used, or None when any part of it cannot say."""
    times: List[Optional[float]] = [_epoch_of(s) for s in stamps]
    for path in files:
        try:
            times.append(path.stat().st_mtime)
        except FileNotFoundError:
            continue
        except OSError:
            return None
    known = [t for t in times if t is not None]
    return max(known) if known and len(known) == len(times) else None


def plan(days: int, now: Optional[float] = None) -> Dict[str, Any]:
    """Which sessions were last used more than ``days`` ago. Changes nothing."""
    cutoff = (time.time() if now is None else now) - days * _DAY
    files = _files()
    db = existing_db_path()
    ids: Dict[str, List[Tuple[str, Any]]] = {}
    rows: Dict[str, int] = {}
    in_use = 0
    con = None
    try:
        con = _read_only(db) if db is not None else None
        waiting = {_stem(s) for s in _waiting_for_upload(con)}
        if con is not None:
            tables = _tables(con)
            if "sessions" in tables:
                for sid, updated in con.execute("SELECT session_id, updated_at FROM sessions"):
                    ids.setdefault(_stem(str(sid)), []).append((sid, updated))
            if "events" in tables:
                rows = dict(con.execute("SELECT session_id, COUNT(*) FROM events GROUP BY session_id"))
            in_use = _db_pages(con)[0]
    except sqlite3.Error as exc:
        raise StorageError(f"Cannot read the session database ({exc}), so nothing is removed.")
    finally:
        if con is not None:
            con.close()
    chosen: List[Dict[str, Any]] = []
    held = undated = 0
    for stem in sorted(set(files) | set(ids)):
        rows_of = ids.get(stem, [])
        last = _newest(files.get(stem, []), [u for _, u in rows_of])
        if last is None:
            undated += 1
        elif last < cutoff and stem in waiting:
            held += 1
        elif last < cutoff:
            chosen.append({"stem": stem, "ids": [s for s, _ in rows_of], "files": files.get(stem, []), "last": last})
    calls = sum(rows.get(s, 0) for c in chosen for s in c["ids"])
    every = sum(rows.values())
    return {
        "days": days, "cutoff": cutoff, "sessions": chosen, "kept": len(set(files) | set(ids)) - len(chosen),
        "waiting": held, "undated": undated, "events": calls,
        "fileBytes": sum(_tree_size(p) for c in chosen for p in c["files"]),
        # The share of the rows; reading every row to be exact would take minutes.
        "databaseBytes": int(in_use * calls / every) if every else 0,
    }


def remove_sessions(chosen: Dict[str, Any]) -> Dict[str, int]:
    """Remove what :func:`plan` chose. Each session is looked at once more and
    skipped if it was used meanwhile. One short transaction per session, so
    running agents can write in between."""
    done = {"sessions": 0, "skipped": 0, "files": 0, "fileBytes": 0, "failed": 0}
    db = existing_db_path()
    con = sqlite3.connect(db, timeout=30, isolation_level=None) if db is not None else None
    try:
        waiting = {_stem(s) for s in _waiting_for_upload(con)}
        tables = [t for t in _TABLES if con is not None and t in _tables(con)]
        for item in chosen["sessions"]:
            stamps: List[Any] = []
            if con is not None and item["ids"]:
                con.execute("BEGIN IMMEDIATE")
            try:
                if con is not None and "sessions" in tables:
                    for sid in item["ids"]:
                        stamps += [r[0] for r in con.execute(
                            "SELECT updated_at FROM sessions WHERE session_id = ?", (sid,))]
                last = _newest(item["files"], stamps)
                if last is None or last >= chosen["cutoff"] or item["stem"] in waiting:
                    done["skipped"] += 1
                    continue
                for table in tables:
                    con.executemany(f"DELETE FROM {table} WHERE session_id = ?",  # nosec B608 - constants
                                    [(sid,) for sid in item["ids"]])
                if con is not None and con.in_transaction:
                    con.execute("COMMIT")
            finally:
                if con is not None and con.in_transaction:
                    con.execute("ROLLBACK")
            # The rows go first: a file left behind by a crash is found next time.
            for path in item["files"]:
                n = _tree_size(path)
                try:
                    path.unlink()
                    done["files"] += 1
                    done["fileBytes"] += n
                except FileNotFoundError:
                    pass
                except OSError:
                    done["failed"] += 1
            done["sessions"] += 1
        if con is not None:
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error as exc:
        raise StorageError(f"The database was busy or failed ({exc}). {done['sessions']} sessions were removed; "
                           "run the same command again for the rest.")
    finally:
        if con is not None:
            con.close()
    return done


def compact_check() -> Dict[str, Any]:
    """What a compact would give back, or StorageError when the disk is too full."""
    db = existing_db_path()
    if db is None:
        raise StorageError("There is no session database yet.")
    try:
        con = _read_only(db)
        try:
            in_use, free = _db_pages(con)
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise StorageError(f"Cannot read the session database ({exc}).")
    # SQLite writes a full copy to the temp folder, then writes it back through
    # the -wal file next to the database.
    temp = Path(os.environ.get("SQLITE_TMPDIR") or tempfile.gettempdir())
    needs = [(db.parent, in_use), (temp, in_use)]
    try:
        if os.stat(temp).st_dev == os.stat(db.parent).st_dev:
            needs = [(db.parent, 2 * in_use)]
        for folder, need in needs:
            left = shutil.disk_usage(folder).free
            if left < need:
                raise StorageError(f"Compacting needs about {size(need)} free in {folder}, and there is "
                                   f"{size(left)}. Nothing changed.")
    except OSError as exc:
        raise StorageError(f"Cannot check the free disk space ({exc}). Nothing changed.")
    return {"db": db, "inUse": in_use, "free": free}


def compact_database() -> Tuple[int, int]:
    """Rewrite the database without its free space. (bytes before, bytes after)"""
    db = compact_check()["db"]

    def on_disk() -> int:
        return sum(_tree_size(db.with_name(db.name + s)) for s in ("", "-wal"))
    before = on_disk()
    try:
        con = sqlite3.connect(db, timeout=30, isolation_level=None)
        try:
            con.execute("VACUUM")
            con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise StorageError(f"Compacting did not finish ({exc}). No data was lost. Close your agents and "
                           "the dashboard, then try again.")
    return before, on_disk()


# ── the command ─────────────────────────────────────────────────────────────

def _plan_lines(chosen: Dict[str, Any]) -> List[str]:
    picked = chosen["sessions"]
    lines = [f"  Sessions last used more than {chosen['days']} days ago: {len(picked)} (keeps {chosen['kept']})"]
    if picked:
        first, last = (time.strftime("%Y-%m-%d", time.localtime(f(c["last"] for c in picked))) for f in (min, max))
        lines += [f"  Last used:         {first} to {last}",
                  f"  Session files:     {sum(len(c['files']) for c in picked)}, {size(chosen['fileBytes'])}",
                  f"  In the database:   {chosen['events']} recorded steps, about {size(chosen['databaseBytes'])}, "
                  "with their findings and timings"]
    if chosen["waiting"]:
        lines.append(f"  Kept, waiting to be uploaded: {chosen['waiting']}")
    if chosen["undated"]:
        lines.append(f"  Kept, no readable date: {chosen['undated']}")
    lines.append("  Not touched: the signed audit trail, spend history, secrets, policy, approvals, trust baselines")
    return lines


def _print_overview(info: Dict[str, Any]) -> None:
    print(f"\n  Prismor storage: {size(info['total'])} in {info['home'].replace(str(Path.home()), '~')}\n")
    free = f", {size(info['databaseFree'])} of it free inside" if info["databaseFree"] else ""
    print(f"  {size(info['database']):>8}  session database ({info['sessionCount']} sessions{free})")
    print(f"  {size(info['sessions']):>8}  session files")
    print(f"  {size(info['audit']):>8}  signed audit trail (this command never removes it)")
    big = [(name, n) for name, n in info["other"] if n >= 50_000_000][:8]
    for name, n in big:
        print(f"  {size(n):>8}  {name} (this command never removes it)")
    print(f"  {size(sum(n for _, n in info['other']) - sum(n for _, n in big)):>8}  everything else")
    print("\n  See what an age would remove:  prismor storage --older-than 90d\n")


def _compact() -> None:
    from prismor.runtime.unlock import confirm_person
    info = compact_check()
    confirm_person("prismor storage compact", "compact the session database", lambda: ([
        f"  About {size(info['free'])} goes back to the disk; {size(info['inUse'])} stays.",
        "  The database is locked until it finishes, which can take minutes. Close your agents first:",
        "  their calls are still screened, but the database can miss what they do meanwhile.",
    ], None))
    print("Compacting. If it is stopped halfway, no data is lost.")
    before, after = compact_database()
    print(f"Done: {size(before)} before, {size(after)} after.")


def _remove(chosen: Dict[str, Any], command: str) -> None:
    from prismor.runtime.unlock import confirm_person
    confirm_person(command, "remove old session data for good", lambda: (_plan_lines(chosen), None))
    done = remove_sessions(chosen)
    print(f"Removed {done['sessions']} sessions and {done['files']} files ({size(done['fileBytes'])}).")
    if done["skipped"]:
        print(f"Kept {done['skipped']} that were used in the meantime.")
    if done["failed"]:
        print(f"{done['failed']} files could not be removed; run the same command again.")
    print("The database file keeps its size and reuses the space.\n"
          "To give the space back to the disk:  prismor storage compact")


def run(action: Optional[str], older_than: Optional[str], as_json: bool = False) -> int:
    """`prismor storage [remove|compact] [--older-than 90d] [--json]`"""
    try:
        if as_json and action:
            raise StorageError(f"--json only shows. Leave out `{action}`, or leave out --json.")
        if action == "compact":
            _compact()
        elif older_than is None:
            if action:
                raise StorageError("Say how old: prismor storage remove --older-than 90d")
            info = overview()
            print(json.dumps(info, indent=2)) if as_json else _print_overview(info)
        else:
            chosen = plan(parse_days(older_than))
            command = f"prismor storage remove --older-than {chosen['days']}d"
            if as_json:
                print(json.dumps({**chosen, "sessions": len(chosen["sessions"])}, indent=2))
            elif action and chosen["sessions"]:
                _remove(chosen, command)
            else:
                print("\n".join(_plan_lines(chosen)))
                print(f"\nNothing was removed. To remove it, run this yourself:  {command}" if chosen["sessions"]
                      else "\nNothing to remove.")
    except StorageError as exc:
        print(f"prismor storage: {exc}", file=sys.stderr)
        return 1
    return 0
