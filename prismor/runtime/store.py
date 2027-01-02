from __future__ import annotations

import json
import hashlib
import os
import functools
import re
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from collections.abc import Sequence
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple, Union

from prismor.runtime.inline_images import is_image as _is_image, strip_images as _strip_images

try:  # POSIX advisory locks; absent on Windows.
    import fcntl
except ImportError:  # pragma: no cover - platform dependent
    fcntl = None  # type: ignore[assignment]
try:  # Windows byte-range locks.
    import msvcrt
except ImportError:  # pragma: no cover - platform dependent
    msvcrt = None  # type: ignore[assignment]


@contextmanager
def _locked(handle, wait_s: Optional[float] = None) -> Iterator[bool]:
    """Hold an exclusive advisory lock on an open file for the block.

    ``wait_s`` bounds the wait: the block then runs with ``False`` and no lock
    when another process still holds it. Without it the wait is unbounded.

    Best effort: on a platform without fcntl, or a filesystem that refuses the
    lock (some network mounts), the write still proceeds unserialized rather
    than failing the caller. Logging an event must never break the tool call it
    is recording.
    """
    if fcntl is None and msvcrt is not None:
        import time
        handle.seek(0)
        deadline = time.monotonic() + (30 if wait_s is None else wait_s)
        got = False
        while True:
            try:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                got = True
                break
            except OSError:
                if time.monotonic() > deadline:
                    break  # best effort: proceed unserialized
                time.sleep(0.005)
        try:
            yield got or wait_s is None
        finally:
            if got:
                try:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
        return
    if fcntl is None:
        yield True
        return
    busy = False
    try:
        if wait_s is None:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        else:
            import time
            deadline = time.monotonic() + wait_s
            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        busy = True
                        break
                    time.sleep(0.01)
    except OSError:
        pass  # best effort: proceed unserialized
    try:
        yield not busy
    finally:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass


@contextmanager
def file_lock(path: Path, wait_s: Optional[float] = None) -> Iterator[bool]:
    """Exclusive advisory lock for ``path``, keyed on a sibling ``.lock`` file.

    Same best-effort contract as :func:`_locked`: where the lock cannot be
    taken — Windows, which has no ``fcntl``, or a network mount that refuses
    it — the body still runs, just unserialized. Losing serialization on a
    telemetry write is survivable; failing the tool call that triggered it is
    not.

    The telemetry chain, audit trail and heartbeat all serialize through this.
    They each used to ``import fcntl`` directly inside the lock helper, so on
    Windows every single tool call surfaced ``audit trail error: No module
    named 'fcntl'`` and the record was dropped.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_suffix(path.suffix + ".lock")
    with open(lock, "a+", encoding="utf-8") as handle:
        with _locked(handle, wait_s) as got:
            yield got


@contextmanager
def locked_json_update(path: Path) -> Iterator[Dict[str, Any]]:
    """Read-modify-write a small JSON state file atomically, under a lock.

    Yields the decoded dict; whatever the caller leaves in it is written back on
    a clean exit. The read happens *inside* the lock, so a caller's in-memory
    copy can never clobber a concurrent writer's committed change — the classic
    lost update. Subagents make this the common case, not the rare one: every
    hook invocation is a separate process, and Claude runs subagents
    concurrently, so several processes race on one session's state file.

    Two properties matter for security state:

    * **No lost updates.** A dropped tag record silently un-taints a session —
      ``TagLedger.completes`` then sees a clean slate and the forbidden
      combination is never blocked. That is a fail-*open*.
    * **No torn reads.** The write goes to a sibling temp file and lands via
      ``os.replace`` (atomic on POSIX and Windows), so a reader either sees the
      whole previous version or the whole new one — never a half-written file
      that ``json.loads`` rejects. Callers treat a corrupt file as empty state,
      which is also a fail-open, so tearing must be impossible rather than rare.

    The lock is held on a sibling ``.lock`` file rather than on ``path`` itself:
    ``os.replace`` swaps the inode, so a lock taken on the data file would be
    dropped by the very write it is meant to serialize.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    lock_path = path.with_name(path.name + ".lock")
    with open(lock_path, "a+") as lock_handle:
        with _locked(lock_handle):
            state: Dict[str, Any] = {}
            if path.exists():
                try:
                    loaded = json.loads(path.read_text(encoding="utf-8"))
                    if isinstance(loaded, dict):
                        state = loaded
                except (ValueError, OSError):  # bad JSON or bad UTF-8
                    state = {}
            yield state
            tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
            try:
                tmp.write_text(json.dumps(state, indent=2), encoding="utf-8")
                from prismor.runtime.winutil import replace_retry
                replace_retry(tmp, path)
            except OSError:
                try:
                    tmp.unlink()
                except OSError:
                    pass
                raise


def prismor_home() -> Path:
    """Return Prismor's state directory, honoring $PRISMOR_HOME (default ~/.prismor).

    Single source of truth for the "home" half of state resolution (secrets
    have their own further override, $PRISMOR_SECRETS_DIR). iam.py, canary.py,
    and agents.py all import this instead of hardcoding Path.home() — see
    PrismorSec/prismor#131 for the inconsistency this replaces.
    """
    return Path(os.environ.get("PRISMOR_HOME", str(Path.home() / ".prismor")))


def relocated_home_env() -> Dict[str, str]:
    """``{"PRISMOR_HOME": ...}`` when the home is relocated, else ``{}``.

    For MCP server entries Prismor writes into agent configs. The host launches
    them from its own environment, not the shell that ran the installer, so a
    relocated $PRISMOR_HOME has to be pinned into the entry or the server runs
    under a different identity and policy than the CLI and the hooks. A default
    install keeps a clean entry.
    """
    home = os.environ.get("PRISMOR_HOME")
    if not home:
        return {}
    try:
        relocated = Path(home).expanduser().resolve() != (Path.home() / ".prismor").resolve()
    except OSError:
        relocated = True
    return {"PRISMOR_HOME": str(Path(home).expanduser())} if relocated else {}


# ── Re-cloaking: never persist a raw secret value to the audit store ─────────
#
# A decloak hook substitutes the real secret into a command for execution. The
# PostToolUse event therefore carries the resolved command (and possibly the
# command's stdout/stderr). Storing that verbatim would leak the secret into the
# session log and SQLite store — defeating the whole cloaking guarantee. We scrub
# every registered secret value back to its @@SECRET:name@@ placeholder at the
# single persistence choke point, so no event can ever land a raw value on disk.

def _secrets_dir() -> Path:
    env = os.environ.get("PRISMOR_SECRETS_DIR")
    if env:
        return Path(env)
    return prismor_home() / "secrets"


def _load_secret_map() -> List[tuple[str, str]]:
    """Return [(real_value, placeholder), …], longest value first so that a
    value which is a substring of another is replaced after the longer one.
    Only values of length >= 8 are considered, to avoid over-eager replacement
    of short, low-entropy strings."""
    # One hook call asks up to seven times; files are read again only when one changed.
    from prismor.runtime.cloaking.runtime import _read_secret_map
    pairs: List[tuple[str, str]] = []
    for name, raw in _read_secret_map(_secrets_dir()).items():
        value = raw.strip()
        if len(value) >= 8:
            pairs.append((value, f"@@SECRET:{name}@@"))
    pairs.sort(key=lambda p: len(p[0]), reverse=True)
    return pairs


@functools.lru_cache(maxsize=4)
def _compile_secret_patterns(patterns: Tuple[str, ...]) -> Optional["re.Pattern[str]"]:
    ok = []
    for pat in patterns:
        try:
            re.compile(pat)
            ok.append(f"(?:{pat})")
        except re.error:
            continue
    return re.compile("|".join(ok)) if ok else None


_URL_IN_TEXT = re.compile(r"(?:https?|wss?)://[^\s\"'<>`]+")
_URL_PARAM = re.compile(r"[?&;]([A-Za-z0-9_.\-]+)=([^&;#\s\"'<>`]+)")


def mask_secret_patterns(text: str) -> str:
    """Mask credentials that match a cloak detection pattern but were never
    registered in the vault: a key pasted straight into a prompt otherwise
    reaches the store, and the session title, in plaintext."""
    if not isinstance(text, str) or not text:
        return text
    try:
        from prismor.runtime.cloaking.patterns import all_patterns, private_key_spans
        keys = private_key_spans(text)
        rx = _compile_secret_patterns(tuple(all_patterns()))
    except Exception:
        keys, rx = [], None
    # Spans from both pattern sets are taken on the original text, then merged:
    # masking in sequence would hide the key id the AWS id+secret pattern
    # anchors on. The data_boundary set is what the proxy uses toward the
    # upstream (URL passwords, AWS secret keys, PEM bodies) and goes beyond the
    # cloak set, so the log never keeps what the upstream was spared.
    spans = keys + ([m.span() for m in rx.finditer(text)] if rx else [])
    # A key in a URL parameter (``?exaApiKey=<uuid>``) has no recognisable
    # shape, only a recognisable name. MCP servers put keys there routinely.
    if "://" in text:
        try:
            from prismor.runtime.discover import _query_key_is_secret
            for u in _URL_IN_TEXT.finditer(text):
                for m in _URL_PARAM.finditer(u.group(0)):
                    if _query_key_is_secret(m.group(1)):
                        spans.append((u.start() + m.start(2), u.start() + m.end(2)))
        except Exception:
            pass
    try:
        from prismor.runtime.data_boundary import _SECRET_PATTERNS
        from prismor.runtime.redaction import _URL_PASSWORD
        spans += [m.span(2) for m in _URL_PASSWORD.finditer(text)]
        for pat, _kind in _SECRET_PATTERNS:
            grp = "secret" if "secret" in pat.groupindex else 0
            spans += [m.span(grp) for m in pat.finditer(text) if m.group(grp)]
    except Exception:
        pass
    if not spans:
        return text
    out, pos = [], 0
    for start, end in sorted(spans):
        if end <= pos:
            continue
        if start >= pos:
            out.append(text[pos:start])
            out.append("[REDACTED:secret]")
        pos = end
    out.append(text[pos:])
    return "".join(out)


def _recloak_event(event: Dict[str, Any], secret_map: Optional[List[tuple[str, str]]] = None) -> Dict[str, Any]:
    """Replace any raw secret value with its placeholder across all string
    fields of an event (recursively), then mask anything else shaped like a
    credential. Returns a scrubbed copy; the input is not mutated.

    Pass ``secret_map`` when scrubbing many events: loading it reads every
    vault file."""
    from prismor.runtime.cloaking.patterns import mask_private_keys
    if secret_map is None:
        secret_map = _load_secret_map()

    def scrub(obj: Any) -> Any:
        if isinstance(obj, str):
            # Before the vault values: one of them can be a key's first line only.
            s = mask_private_keys(obj, (real for real, _ in secret_map))
            for real, placeholder in secret_map:
                if real in s:
                    s = s.replace(real, placeholder)
            # No credential to find in an image, and looking took 0.4 s per 0.8 MB.
            return s if _is_image(s) else mask_secret_patterns(s)
        if isinstance(obj, (list, tuple)):
            return [scrub(x) for x in obj]
        if isinstance(obj, dict):
            return {scrub(k) if isinstance(k, str) and len(k) >= 8 else k: scrub(v) for k, v in obj.items()}
        return obj

    # The event's own field names are ours, not data from the agent.
    return {k: scrub(v) for k, v in event.items()} if isinstance(event, dict) else scrub(event)


# ── Global workspace registry ────────────────────────────────────────────────

def _registry_path() -> Path:
    return prismor_home() / "workspaces.json"


def canonical_workspace_path(workspace: Optional[Union[Path, str]]) -> str:
    """Return the resolved, canonical path string for a workspace.

    Resolves symlinks so that query and write paths agree regardless of
    whether PRISMOR_HOME or --workspace traversed a symlink (e.g. macOS /tmp
    -> /private/tmp, bind mounts, symlinked home dirs).
    """
    if not workspace:
        return ""
    p = Path(workspace) if isinstance(workspace, str) else workspace
    try:
        return str(p.resolve())
    except OSError:
        return str(p)


def register_workspace(workspace: Path) -> None:
    """Add a workspace to the global registry (idempotent)."""
    ws = canonical_workspace_path(workspace)
    reg = _registry_path()
    paths: List[str] = []
    if reg.exists():
        try:
            paths = json.loads(reg.read_text(encoding="utf-8"))
        except Exception:
            paths = []
    if ws not in paths:
        paths.append(ws)
        reg.parent.mkdir(parents=True, exist_ok=True)
        reg.write_text(json.dumps(paths, indent=2), encoding="utf-8")


def list_registered_workspaces() -> List[Path]:
    """Return registered workspace paths that still exist and have Prismor state.

    Runtime state is canonicalized under ``~/.prismor``. Older installs wrote
    per-workspace DBs under ``~/.prismor/workspaces/<id>/`` or inside the
    project; those workspaces are still returned so dashboard reads can merge
    them into the global runtime DB.
    """
    reg = _registry_path()
    if not reg.exists():
        return []
    try:
        paths = json.loads(reg.read_text(encoding="utf-8"))
    except Exception:
        return []
    result = []
    for p in paths:
        ws = Path(p)
        if not ws.exists():
            continue
        # Current layout: one shared DB under $PRISMOR_HOME — every registered
        # workspace that still exists counts. Older layouts kept a DB per
        # workspace; those still qualify so their history can be merged in.
        shared_db = prismor_home() / "prismor.db"
        central_db = _workspace_state_dir(ws) / "prismor.db"
        legacy_db = ws / ".prismor" / "prismor.db"
        legacy_warden_db = ws / _LEGACY_DATA_DIR / _LEGACY_DB_NAME
        if shared_db.exists() or central_db.exists() or legacy_db.exists() or legacy_warden_db.exists():
            result.append(ws)
    return result


# ── Helpers ──────────────────────────────────────────────────────────────────

def infer_default_workspace(cwd: Path) -> Path:
    resolved = cwd.resolve()
    # Run from a subdirectory, the workspace is the nearest ancestor that holds
    # a project policy (.prismor/policy.yaml) or a git checkout (.git): the
    # closest one wins. $HOME is never a workspace just because ~/.prismor
    # (Prismor's own state) lives there.
    home = Path.home().resolve()
    for cand in (resolved, *resolved.parents):
        if cand == home:
            break
        if (cand / ".prismor" / "policy.yaml").is_file() or (cand / ".git").exists():
            return cand
    return resolved


_LEGACY_DATA_DIR = ".prismor-warden"
_LEGACY_DB_NAME = "warden.db"


def _workspace_state_id(workspace: Path) -> str:
    resolved = str(workspace.resolve())
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", workspace.name).strip("-._") or "workspace"
    digest = hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:12]
    return f"{name}-{digest}"


def _workspace_state_dir(workspace: Path) -> Path:
    return prismor_home() / "workspaces" / _workspace_state_id(workspace)


def _copy_path_once(src: Path, dst: Path) -> None:
    # copy2 follows symlinks, so a sessions/leak -> id_rsa landed in
    # PRISMOR_HOME as a regular file the secret rule does not know.
    if src.is_symlink() or not src.exists() or dst.exists():
        return
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        if src.is_dir():
            shutil.copytree(src, dst)
        else:
            shutil.copy2(src, dst)
    except OSError:
        pass


def _copy_tree_contents_once(src: Path, dst: Path) -> None:
    if not src.is_dir():
        return
    for item in src.rglob("*"):
        rel = item.relative_to(src)
        target = dst / rel
        if item.is_symlink():
            continue
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            _copy_path_once(item, target)


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _insert_missing_rows_sql(table: str, cols: List[str]) -> str:
    quoted_cols = ", ".join(_quote_ident(c) for c in cols)
    source_cols = ", ".join(f"s.{_quote_ident(c)}" for c in cols)
    row_match = " AND ".join(f"d.{_quote_ident(c)} IS s.{_quote_ident(c)}" for c in cols)
    return (
        f"INSERT INTO {_quote_ident(table)} ({quoted_cols}) "  # nosec B608
        f"SELECT {source_cols} FROM src.{_quote_ident(table)} AS s "
        f"WHERE NOT EXISTS ("
        f"SELECT 1 FROM main.{_quote_ident(table)} AS d WHERE {row_match}"
        f")"
    )


def _merge_sqlite_db_once(src_db: Path, dst_db: Path) -> None:
    if not src_db.exists() or src_db.resolve() == dst_db.resolve():
        return
    try:
        dst_db.parent.mkdir(parents=True, exist_ok=True)
        if not dst_db.exists():
            # SQLite's backup, not a file copy: a WAL database keeps recent
            # writes in its -wal file, which copying the main file would drop.
            src, dst = sqlite3.connect(src_db), sqlite3.connect(dst_db)
            try:
                src.backup(dst)
            finally:
                src.close()
                dst.close()
            return
        dst = sqlite3.connect(dst_db)
        try:
            _migrate_schema(dst)
            dst.execute("ATTACH DATABASE ? AS src", (str(src_db),))
            for table in ("sessions", "events", "findings", "supply_chain_events"):
                dst_cols = [row[1] for row in dst.execute(f"PRAGMA table_info({table})")]
                src_cols = [row[1] for row in dst.execute(f"PRAGMA src.table_info({table})")]
                cols = [c for c in dst_cols if c in src_cols and c != "id"]
                if not cols:
                    continue
                quoted = ", ".join(_quote_ident(c) for c in cols)
                source = ", ".join(f"s.{_quote_ident(c)}" for c in cols)
                key = {"sessions": "session_id", "findings": "finding_id"}.get(table)
                if key and key in cols:
                    # A workspace row must not overwrite the home row for the
                    # same id. A planted observe/warn finding was replacing
                    # the enforce/block one.
                    dst.execute(
                        f"INSERT INTO {_quote_ident(table)} ({quoted}) "  # nosec B608
                        f"SELECT {source} FROM src.{_quote_ident(table)} AS s "
                        f"WHERE NOT EXISTS (SELECT 1 FROM main.{_quote_ident(table)} AS d "
                        f"WHERE d.{_quote_ident(key)} = s.{_quote_ident(key)})"
                    )
                else:
                    dst.execute(_insert_missing_rows_sql(table, cols))
            dst.commit()
            try:
                dst.execute("DETACH DATABASE src")
            except sqlite3.Error:
                pass
        finally:
            dst.close()
    except Exception:
        pass


def _migrate_workspace_runtime_state(workspace: Path, data_dir: Path) -> None:
    """Merge legacy runtime state into Prismor home without moving project config."""
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        try:
            data_dir.chmod(0o700)
        except OSError:
            pass
    except OSError:
        return

    project_dir = workspace / ".prismor"
    legacy_dir = workspace / _LEGACY_DATA_DIR
    previous_central_dir = _workspace_state_dir(workspace)
    roots = [project_dir, legacy_dir, previous_central_dir]
    try:
        # A workspace at $HOME has .prismor == Prismor home: that is the live
        # store, not a legacy source. Its sessions/ changes every call, so the
        # marker never verified and every hook re-merged the legacy DBs.
        if project_dir.resolve() == data_dir.resolve():
            roots.remove(project_dir)
        elif project_dir.resolve() == (Path.home() / ".prismor").resolve():
            # With $PRISMOR_HOME moved, ~/.prismor is still another home's live
            # store. A demo home started from $HOME got a copy of all of it.
            # ~/.prismor-warden is that home's own older data.
            roots = [previous_central_dir]
    except OSError:
        pass
    src_dbs = [
        root / (_LEGACY_DB_NAME if root == legacy_dir else "prismor.db") for root in roots
    ]
    source_paths = src_dbs + [root / child for child in ("sessions", "scoped", "taint") for root in roots]

    marker_dir = data_dir / "migrations" / "runtime-state"
    marker = marker_dir / f"{_workspace_state_id(workspace)}.json"
    source_mtimes: Dict[str, float] = {}
    for source_path in source_paths:
        try:
            if source_path.exists():
                source_mtimes[str(source_path)] = source_path.stat().st_mtime
        except OSError:
            pass

    if marker.exists():
        try:
            marker_data = json.loads(marker.read_text(encoding="utf-8"))
            verified_mtimes = marker_data.get("source_mtimes") or {}
            if marker_data.get("verified") and all(
                verified_mtimes.get(path, 0) >= mtime
                for path, mtime in source_mtimes.items()
            ):
                return
        except (OSError, ValueError, TypeError):
            pass

    for src_db in src_dbs:
        _merge_sqlite_db_once(src_db, data_dir / "prismor.db")

    for child in ("sessions", "scoped", "taint"):
        for root in roots:
            _copy_tree_contents_once(root / child, data_dir / child)

    try:
        marker_dir.mkdir(parents=True, exist_ok=True)
        marker.write_text(
            json.dumps(
                {
                    "workspace": str(workspace.resolve()),
                    "verified": True,
                    "source_mtimes": source_mtimes,
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    except OSError:
        pass


def get_data_dir(workspace: Path) -> Path:
    data_dir = prismor_home()
    _migrate_workspace_runtime_state(workspace, data_dir)
    return data_dir


def get_db_path(workspace: Path) -> Path:
    data_dir = get_data_dir(workspace)
    new = data_dir / "prismor.db"
    legacy = data_dir / _LEGACY_DB_NAME
    if legacy.exists() and not new.exists():
        # Rename the sqlite db and its WAL/SHM siblings together. Done before the
        # connection is opened (get_db_path is the pre-open resolver), so the
        # files are not held by this process.
        try:
            for suffix in ("", "-wal", "-shm"):
                sib = data_dir / f"{_LEGACY_DB_NAME}{suffix}"
                if sib.exists():
                    sib.rename(data_dir / f"prismor.db{suffix}")
        except OSError:
            return legacy  # fall back to the legacy filename if the rename fails
    return new


def existing_db_path() -> Optional[Path]:
    """Resolve an existing store without migration, directory creation or writes."""
    for name in ("prismor.db", _LEGACY_DB_NAME):
        path = prismor_home() / name
        if path.is_file():
            return path.resolve()
    return None


def agents_seen() -> set:
    """Agents with at least one recorded session: proof their hook really ran.
    Read-only; an empty set when there is no store yet or it can't be read."""
    path = existing_db_path()
    if not path:
        return set()
    try:
        with sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1) as con:
            return {r[0] for r in con.execute("SELECT DISTINCT agent FROM sessions") if r[0]}
    except sqlite3.Error:
        return set()


def get_sessions_dir(workspace: Path) -> Path:
    return get_data_dir(workspace) / "sessions"




def ensure_data_dirs(workspace: Path) -> None:
    get_sessions_dir(workspace).mkdir(parents=True, exist_ok=True)


def session_log_path(workspace: Path, session_id: str) -> Path:
    safe = "".join(character if character.isalnum() or character in "._-" else "_" for character in session_id)
    return get_sessions_dir(workspace) / f"{safe}.jsonl"


# How long a hook waits for a parallel call's session analysis.
_SNAPSHOT_LOCK_WAIT_S = 1.0


@contextmanager
def session_snapshot_lock(workspace: Path, session_id: str) -> Iterator[bool]:
    """Serialize live read -> analyze -> save_session_snapshot pipelines per session.

    In a hook the wait is short, and the block gets ``False`` when a parallel
    call still holds the lock: skip the analysis then, a later call catches up.
    Waiting it out got harmless calls refused at the hook's time limit."""
    from prismor.runtime.hook_failclosed import time_left
    left = time_left()
    wait_s = None if left is None else min(_SNAPSHOT_LOCK_WAIT_S, left)
    snap_lock_path = session_log_path(workspace, session_id).with_suffix(".snapshot.lock")
    with file_lock(snap_lock_path, wait_s) as got:
        yield got


_RERUN_TAIL_BYTES = 16 << 20


def _logged_by_first_run(log_path: Path, event: Dict[str, Any]) -> bool:
    """True when the warm server's run of this same call, which never answered,
    got as far as logging it. Only the log line is skipped then: the audit
    record, findings and telemetry come later in a run and may be missing.

    ponytail: needs the agent's own call id; a call without one can be logged twice."""
    def ident(e: Dict[str, Any]) -> tuple:
        raw = (e.get("metadata") or {}).get("raw")
        raw = raw if isinstance(raw, dict) else {}
        return e.get("agent_event"), raw.get("tool_use_id") or raw.get("toolUseId")
    want = ident(event)
    if not want[1]:
        return False
    needle = json.dumps(want[1]).encode("utf-8")
    with log_path.open("rb") as fh:
        fh.seek(max(0, os.fstat(fh.fileno()).st_size - _RERUN_TAIL_BYTES))
        return any(needle in line and any(ident(e) == want for e in _parse_log_line(line.decode("utf-8", "replace")))
                   for line in fh)


def append_session_event(workspace: Path, session_id: str, event: Dict[str, Any]) -> Path:
    ensure_data_dirs(workspace)
    event = _recloak_event(event)
    log_path = session_log_path(workspace, session_id)
    # One record = one write, under an exclusive lock.
    #
    # Several hook processes can fire for the same event (a hook registered in
    # both user and project settings, parallel agents sharing a session id) and
    # all append here at once. Writing the JSON and the "\n" as two calls let a
    # second writer slip in between them, welding two records onto one line
    # ({"a":1}{"b":2}) and corrupting the log for every later reader. Records
    # routinely exceed the pipe-buffer size below which O_APPEND writes are
    # atomic, so the payload alone can also tear. Build the line first, then
    # take an advisory lock so cooperating writers serialize.
    payload = json.dumps(event) + "\n"
    from prismor.runtime import hookd
    with log_path.open("a", encoding="utf-8") as handle:
        with _locked(handle):
            if hookd.SENT and _logged_by_first_run(log_path, event):
                return log_path
            handle.write(payload)
            handle.flush()
    return log_path


def _decode_welded_line(line: str) -> List[Dict[str, Any]]:
    """Split a line holding several concatenated JSON objects.

    Recovers logs written before appends were locked, where interleaved writes
    produced `{"a":1}{"b":2}` on one line. Junk between objects is skipped
    rather than raising: a torn record must not cost us the whole session.
    """
    decoder = json.JSONDecoder()
    events: List[Dict[str, Any]] = []
    idx, end = 0, len(line)
    while idx < end:
        try:
            obj, idx = decoder.raw_decode(line, idx)
        except json.JSONDecodeError:
            nxt = line.find("{", idx + 1)
            if nxt == -1:
                break
            idx = nxt
            continue
        if isinstance(obj, dict):
            events.append(obj)
        while idx < end and line[idx] in " \t\r\n":
            idx += 1
    return events


def _parse_log_line(line: str) -> List[Dict[str, Any]]:
    if not line.strip():
        return []
    try:
        return [json.loads(line)]
    except json.JSONDecodeError:
        # A pre-existing welded or truncated line. Salvage what parses:
        # this runs inside the hook path, so raising here would fail the
        # tool call and leave the agent unguarded for the rest of the
        # session.
        return _decode_welded_line(line)


def read_session_events(workspace: Path, session_id: str) -> List[Dict[str, Any]]:
    log_path = session_log_path(workspace, session_id)
    with log_path.open("r", encoding="utf-8") as handle:
        raw = handle.read()
    events: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        events.extend(_parse_log_line(line))
    return events


def session_analysis_path(workspace: Path, session_id: str) -> Path:
    """Sidecar next to the session log where incremental analysis keeps state."""
    return session_log_path(workspace, session_id).with_suffix(".analysis.json")


class SessionEvents(Sequence):
    """A session log read for one hook call (``read_session_events_since``).

    Events in the trusted prefix -- bytes the last analysis found to hold
    exactly one event per line -- are JSON-decoded only when indexed. A hook
    call touches the new events and the few before them it looks back at, so
    a long session (tens of MB of tool output) no longer costs a full decode
    on every call. Indexes and contents match ``read_session_events``.

    ``clean_end``/``clean_count``: how far one-event-per-line now holds from
    the start of the log, for the next call to trust.
    """

    def __init__(self, raw: bytes, prefix_end: int, prefix_count: int,
                 tail: List[Dict[str, Any]], clean_end: int, clean_count: int) -> None:
        self._raw, self._prefix_end, self._n, self._tail = raw, prefix_end, prefix_count, tail
        self._starts: Optional[List[int]] = None
        self._cache: Dict[int, Dict[str, Any]] = {}
        self.clean_end, self.clean_count = clean_end, clean_count

    def clean_offset(self, count: int) -> Optional[int]:
        """Bytes that hold exactly the first ``count`` events, one per line, or
        None when the log is not clean that far."""
        if not 0 < count <= self.clean_count:
            return None
        end = self.clean_end
        for _ in range(self.clean_count - count):
            end = self._raw.rfind(b"\n", 0, end - 1) + 1
        return end

    def __len__(self) -> int:
        return self._n + len(self._tail)

    def __getitem__(self, index):  # type: ignore[override]
        if isinstance(index, slice):
            return [self[i] for i in range(*index.indices(len(self)))]
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        if index >= self._n:
            return self._tail[index - self._n]
        event = self._cache.get(index)
        if event is None:
            if self._starts is None:
                starts, pos = [0], 0
                while True:
                    pos = self._raw.find(b"\n", pos, self._prefix_end) + 1
                    if not pos:
                        break
                    starts.append(pos)
                self._starts = starts
            event = self._cache[index] = json.loads(self._raw[self._starts[index]:self._starts[index + 1]])
        return event


def read_session_events_since(workspace: Path, session_id: str) -> SessionEvents:
    """``read_session_events`` for the hook path: decodes only what changed
    since the last analysis recorded a clean prefix in the sidecar.

    The sidecar is a hint, checked against the log: the prefix must end on a
    newline and hold exactly the recorded number of lines. Anything else (no
    sidecar, a log that was replaced or truncated, a welded line) reads the
    whole log the eager way.
    """
    raw = session_log_path(workspace, session_id).read_bytes()
    offset = count = 0
    try:
        state = json.loads(session_analysis_path(workspace, session_id).read_text(encoding="utf-8"))
        offset, count = state.get("offset"), state.get("events")
        if not (type(offset) is int and type(count) is int and 0 < offset <= len(raw)
                and raw[offset - 1:offset] == b"\n" and raw.count(b"\n", 0, offset) == count):
            offset = count = 0
    except (OSError, ValueError, AttributeError):
        offset = count = 0
    tail: List[Dict[str, Any]] = []
    clean_end, clean_count, clean = offset, count, True
    pos = offset
    while pos < len(raw):
        nl = raw.find(b"\n", pos)
        end = len(raw) if nl == -1 else nl + 1
        line = raw[pos:end].decode("utf-8")
        parsed: List[Dict[str, Any]] = []
        for piece in line.splitlines():  # same splitting as read_session_events
            parsed.extend(_parse_log_line(piece))
        tail.extend(parsed)
        if clean and nl != -1 and len(parsed) == 1 and len(line.splitlines()) == 1:
            try:
                clean = json.loads(line) == parsed[0]  # one whole object, not a salvaged piece
            except json.JSONDecodeError:
                clean = False
        else:
            clean = False
        if clean:
            clean_end, clean_count = end, clean_count + 1
        pos = end
    return SessionEvents(raw, offset, count, tail, clean_end, clean_count)


# Expected column set per managed table. NOT NULL is intentionally omitted —
# SQLite can't ADD COLUMN NOT NULL without a default, and fresh DBs already get
# the constraint via CREATE TABLE.
_EXPECTED_COLUMNS: Dict[str, List[tuple]] = {
    "token_usage": [("cache_1h_tokens", "INTEGER DEFAULT 0"), ("reported_cost_usd", "REAL"),
                    ("agent", "TEXT"), ("subject", "TEXT"), ("latency_ms", "INTEGER"),
                    ("tier", "TEXT"), ("reasoning_tokens", "INTEGER DEFAULT 0")],
    "sessions": [
        ("session_id", "TEXT"), ("agent", "TEXT"), ("agent_name", "TEXT"),
        ("source", "TEXT"), ("workspace_path", "TEXT"), ("repo_url", "TEXT"),
        ("started_at", "TEXT"), ("updated_at", "TEXT"),
        ("risk_score", "INTEGER"), ("findings_count", "INTEGER"),
        ("summary_json", "TEXT"),
    ],
    "events": [
        ("session_id", "TEXT"), ("ts", "TEXT"), ("type", "TEXT"),
        ("agent_event", "TEXT"), ("command_text", "TEXT"),
        ("path_text", "TEXT"), ("url_text", "TEXT"),
        ("content_text", "TEXT"), ("raw_json", "TEXT"),
    ],
    "findings": [
        ("session_id", "TEXT"), ("event_index", "INTEGER"),
        ("severity", "TEXT"), ("category", "TEXT"), ("title", "TEXT"),
        ("evidence", "TEXT"), ("enrichment_json", "TEXT"),
    ],
    "supply_chain_events": [
        ("ts", "TEXT"), ("workspace_path", "TEXT"), ("ecosystem", "TEXT"),
        ("package_name", "TEXT"), ("package_version", "TEXT"),
        ("install_cmd", "TEXT"), ("verdict", "TEXT"), ("score", "INTEGER"),
        ("signals_json", "TEXT"), ("ioc_id", "TEXT"),
        ("recommended_version", "TEXT"), ("session_id", "TEXT"),
    ],
}


def _migrate_schema(connection) -> None:
    """Add any missing columns to managed tables. Idempotent."""
    for table, cols in _EXPECTED_COLUMNS.items():
        try:
            existing = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
        except sqlite3.OperationalError:
            continue  # table doesn't exist yet; CREATE TABLE will handle it
        if not existing:
            continue
        for name, sqltype in cols:
            if name in existing:
                continue
            try:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN {name} {sqltype}")
            except sqlite3.OperationalError:
                pass


def _dedupe_runtime_events_once(connection: sqlite3.Connection, db_path: Path) -> None:
    """Remove duplicate event rows left by older workspace-state migrations."""
    marker = db_path.parent / "migrations" / "runtime-state" / "dedupe-events-v1.json"
    if marker.exists():
        return
    try:
        connection.execute(
            """
            DELETE FROM events
            WHERE id NOT IN (
                SELECT MIN(id)
                FROM events
                GROUP BY session_id, ts, type, agent_event, command_text,
                         path_text, url_text, content_text, raw_json
            )
            """
        )
        connection.execute(
            """
            DELETE FROM supply_chain_events
            WHERE id NOT IN (
                SELECT MIN(id)
                FROM supply_chain_events
                GROUP BY ts, workspace_path, ecosystem, package_name,
                         package_version, install_cmd, verdict, score,
                         signals_json, ioc_id, recommended_version, session_id
            )
            """
        )
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({"version": 1}, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def _canonicalize_workspace_paths_once(connection: sqlite3.Connection, db_path: Path) -> None:
    """Canonicalize (resolve symlinks) any legacy workspace_path rows.

    Fixes PrismorSec/prismor#416: earlier versions wrote raw str(workspace)
    without resolving symlinks, causing list_sessions to miss rows on platforms
    like macOS where /tmp traverses a symlink.
    """
    # v2: v1 only collected paths from sessions, skipping orphaned telemetry rows (#509).
    marker = db_path.parent / "migrations" / "runtime-state" / "canonicalize-workspace-paths-v2.json"
    if marker.exists():
        return
    tables = ("sessions", "package_inventory", "token_usage", "tool_output_size", "supply_chain_events")
    try:
        paths = set()
        for table in tables:
            try:
                paths.update(wp for (wp,) in connection.execute(f"SELECT DISTINCT workspace_path FROM {table} WHERE workspace_path IS NOT NULL AND workspace_path != ''"))  # identifiers are constants  # nosec B608
            except sqlite3.OperationalError:
                pass
        for wp in paths:
            resolved = canonical_workspace_path(wp)
            if resolved and resolved != wp:
                for table in tables:
                    try:
                        connection.execute(f"UPDATE {table} SET workspace_path = ? WHERE workspace_path = ?", (resolved, wp))  # identifiers are constants/quoted, values bound  # nosec B608
                    except sqlite3.OperationalError:
                        pass
        connection.commit()
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({"version": 2}, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def _recloak_learning_rows_once(connection: sqlite3.Connection, db_path: Path) -> None:
    """Re-cloak raw secrets that older versions wrote into the learning tables.

    Before #808 the evasion and staged-execution detectors stored the decloaked
    PostToolUse command verbatim.
    """
    marker = db_path.parent / "migrations" / "runtime-state" / "recloak-learning-rows-v1.json"
    if marker.exists():
        return
    columns = {
        "evasion_attempts": ("blocked_command", "evading_command"),
        "staged_executions": ("created_path", "created_evidence", "executing_command"),
    }
    try:
        if _load_secret_map():
            for table, cols in columns.items():
                try:
                    rows = connection.execute(f"SELECT id, {', '.join(cols)} FROM {table}").fetchall()  # identifiers are constants  # nosec B608
                except sqlite3.OperationalError:
                    continue  # table not created yet
                for row_id, *values in rows:
                    scrubbed = _recloak_event(list(values))
                    if scrubbed != values:
                        connection.execute(
                            f"UPDATE {table} SET {', '.join(c + ' = ?' for c in cols)} WHERE id = ?",  # nosec B608
                            (*scrubbed, row_id),
                        )
            connection.commit()
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(json.dumps({"version": 1}, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass


def _connect(db_path: Path) -> sqlite3.Connection:
    """``sqlite3.connect`` that waits for a busy database for at most half of
    what the hook has left. The 5 s default sits in C, where the watchdog's
    signal is not seen until the wait is over."""
    from prismor.runtime.hook_failclosed import time_left
    left = time_left()
    return sqlite3.connect(db_path, timeout=5.0 if left is None else min(5.0, max(left / 2, 0.05)))


def initialize_database(workspace: Path) -> Path:
    ensure_data_dirs(workspace)
    db_path = get_db_path(workspace)
    connection = _connect(db_path)
    try:
        # WAL, so a reader (dashboard, `prismor sessions`) no longer blocks hook
        # writes. With the default rollback journal one read held for over 5 s
        # made every concurrent hook's snapshot fail with "database is locked":
        # three parallel Codex subagent calls each waited ~10 s and none reached
        # the store. The mode is stored in the file, so this only has to succeed
        # once; while another process holds the DB it fails and is retried here.
        try:
            connection.execute("PRAGMA journal_mode=WAL")
        except sqlite3.OperationalError:
            pass
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                agent TEXT,
                agent_name TEXT,
                source TEXT,
                workspace_path TEXT,
                repo_url TEXT,
                started_at TEXT,
                updated_at TEXT,
                risk_score INTEGER,
                findings_count INTEGER,
                summary_json TEXT
            );
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                ts TEXT,
                type TEXT,
                agent_event TEXT,
                command_text TEXT,
                path_text TEXT,
                url_text TEXT,
                content_text TEXT,
                raw_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS findings (
                finding_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                event_index INTEGER,
                severity TEXT,
                category TEXT,
                title TEXT,
                evidence TEXT,
                enrichment_json TEXT
            );
            CREATE TABLE IF NOT EXISTS supply_chain_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                workspace_path TEXT,
                ecosystem TEXT,
                package_name TEXT,
                package_version TEXT,
                install_cmd TEXT,
                verdict TEXT,
                score INTEGER,
                signals_json TEXT,
                ioc_id TEXT,
                recommended_version TEXT,
                session_id TEXT
            );
            CREATE TABLE IF NOT EXISTS token_usage (
                message_id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                workspace_path TEXT,
                ts TEXT,
                model TEXT,
                input_tokens INTEGER,
                output_tokens INTEGER,
                cache_read_tokens INTEGER,
                cache_creation_tokens INTEGER,
                cache_1h_tokens INTEGER DEFAULT 0,
                reported_cost_usd REAL,
                agent TEXT,
                subject TEXT,
                latency_ms INTEGER,
                tier TEXT,
                reasoning_tokens INTEGER DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS tool_output_size (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL,
                workspace_path TEXT,
                ts TEXT,
                agent TEXT,
                tool_name TEXT,
                label TEXT,
                size_chars INTEGER,
                approx_tokens INTEGER
            );
            CREATE TABLE IF NOT EXISTS hook_timings (
                session_id TEXT NOT NULL,
                ts TEXT NOT NULL,
                hook_event TEXT,
                hook_ms INTEGER,
                agent TEXT,
                detail_json TEXT,
                PRIMARY KEY (session_id, ts)
            );
            """
        )
        # Migrate before creating indexes — old DBs may be missing columns the
        # indexes reference (e.g. supply_chain_events.session_id).
        _migrate_schema(connection)
        _dedupe_runtime_events_once(connection, db_path)
        _canonicalize_workspace_paths_once(connection, db_path)
        _recloak_learning_rows_once(connection, db_path)
        connection.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_events_session_id ON events(session_id);
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_events_session_id_id ON events(session_id, id);
            CREATE INDEX IF NOT EXISTS idx_findings_session_id ON findings(session_id);
            CREATE INDEX IF NOT EXISTS idx_findings_session_event ON findings(session_id, event_index);
            CREATE INDEX IF NOT EXISTS idx_sessions_updated_at ON sessions(updated_at DESC);
            CREATE INDEX IF NOT EXISTS idx_sc_ts ON supply_chain_events(ts);
            CREATE INDEX IF NOT EXISTS idx_sc_verdict ON supply_chain_events(verdict);
            CREATE INDEX IF NOT EXISTS idx_sc_session ON supply_chain_events(session_id);
            CREATE INDEX IF NOT EXISTS idx_token_usage_ts ON token_usage(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_token_usage_workspace ON token_usage(workspace_path);
            CREATE INDEX IF NOT EXISTS idx_token_usage_session_id ON token_usage(session_id);
            CREATE INDEX IF NOT EXISTS idx_tool_output_size_ts ON tool_output_size(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_tool_output_size_workspace ON tool_output_size(workspace_path);
            """
        )
        from prismor.runtime.learning import initialize_learning_tables
        initialize_learning_tables(connection)
        from prismor.runtime.judge_audit import DDL as _JUDGE_AUDIT_DDL
        connection.executescript(_JUDGE_AUDIT_DDL)
        from prismor.runtime.ratelimit import DDL as _RATE_LIMIT_DDL
        connection.executescript(_RATE_LIMIT_DDL)

        connection.commit()
    finally:
        connection.close()
    return db_path


# Hook time kept back for the writes after masking, and the least one call stores.
_SNAPSHOT_RESERVE_S = 2.0
_SNAPSHOT_MIN_EVENTS = 25


def save_session_snapshot(
    *,
    workspace: Path,
    session_id: str,
    agent: str,
    source: str,
    repo_url: Optional[str],
    events: List[Dict[str, Any]],
    analysis: Dict[str, Any],
    agent_name: str = "",
    append_only: bool = False,
) -> Path:
    db_path = initialize_database(workspace)

    connection = _connect(db_path)
    try:
        cursor = connection.cursor()
        # append_only: ``events`` is an append-only session log (hook, proxy), so
        # only the rows not stored yet are inserted -- those callers snapshot
        # after every event, and rewriting the whole session made each call
        # O(session). Re-parsed sessions (ingest, replay) are rewritten in full,
        # as is a log that no longer lines up with the stored rows.
        stored = cursor.execute(
            "SELECT COUNT(*) FROM events WHERE session_id = ?", (session_id,)
        ).fetchone()[0] if append_only else 0
        if stored > len(events):
            stored = 0
        # The session's first/last timestamps: stored rows already count in the
        # session row, so only the new events are read (a lazily decoded log
        # stays undecoded).
        timestamps = [event.get("ts") for event in events[stored:] if event.get("ts")]
        if stored:
            row = cursor.execute(
                "SELECT started_at, updated_at FROM sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
            timestamps += [ts for ts in (row or ()) if ts]
        timestamps.sort()
        # Defense in depth: ensure no raw secret value reaches the SQLite store,
        # even if a caller passes events that did not pass through append_session_event.
        # Done before the first write, so the database lock is not held for it.
        # A hook killed mid-save rolls the whole transaction back, so near the
        # deadline an append-only log stores what it has: the next call resumes
        # from the row count.
        from prismor.runtime.hook_failclosed import time_left
        secret_map = _load_secret_map()
        new_events: List[Dict[str, Any]] = []
        for event in events[stored:]:
            if append_only and len(new_events) >= _SNAPSHOT_MIN_EVENTS:
                left = time_left()
                if left is not None and left < _SNAPSHOT_RESERVE_S:
                    break
            new_events.append(_recloak_event(event, secret_map))
        started_at = timestamps[0] if timestamps else None
        updated_at = timestamps[-1] if timestamps else None
        cursor.execute(
            """
            INSERT OR REPLACE INTO sessions (
                session_id, agent, agent_name, source, workspace_path, repo_url,
                started_at, updated_at, risk_score, findings_count, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                session_id,
                agent,
                agent_name or agent,
                source,
                canonical_workspace_path(workspace),
                repo_url,
                started_at,
                updated_at,
                analysis["summary"]["riskScore"],
                analysis["summary"]["totalFindings"],
                json.dumps(analysis["summary"]),
            ),
        )
        if not stored:
            cursor.execute("DELETE FROM events WHERE session_id = ?", (session_id,))
        # Re-derive analysis findings, but KEEP runtime findings (scoped-agent,
        # IAM, kill-switch, org denies — persisted by persist_runtime_findings
        # with source=runtime). They are per-event enforcement decisions, not
        # something whole-session re-analysis can reproduce; wiping them here
        # made every block vanish from `prismor status` on the next tool call.
        cursor.execute(
            "DELETE FROM findings WHERE session_id = ? "
            "AND (enrichment_json IS NULL OR enrichment_json NOT LIKE '%\"source\": \"runtime\"%')",
            (session_id,),
        )
        cursor.executemany(
            """
            INSERT INTO events (
                session_id, ts, type, agent_event, command_text, path_text, url_text, content_text, raw_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    session_id,
                    event.get("ts"),
                    event.get("type"),
                    event.get("agent_event"),
                    event.get("command"),
                    event.get("path"),
                    event.get("url"),
                    _truncate(
                        event.get("content")
                        or event.get("response")
                        or event.get("prompt")
                        or ""
                    ),
                    json.dumps(event),
                )
                for event in new_events
            ],
        )

        # OR IGNORE, not a bare INSERT (issue #345). finding_id is derived
        # ("<session>:<rule>-<eventIndex>"), not random, and persist_runtime_findings
        # stores the very same id for a finding it has already enforced on. The
        # DELETE above spares those runtime rows on purpose, so re-analysing a
        # session re-derives ids that are still present -- a UNIQUE violation.
        # Being an executemany, that aborted the WHOLE batch, so one duplicate
        # silently dropped every other finding with it, surfacing only as
        # "[prismor] analysis error: UNIQUE constraint failed: findings.finding_id".
        #
        # IGNORE rather than REPLACE: the surviving row is the runtime one, and
        # replacing it would overwrite its `source: runtime` enrichment, putting
        # it back in scope for the next snapshot's DELETE -- reintroducing the
        # vanishing-blocks bug that DELETE's carve-out exists to prevent.
        cursor.executemany(
            """
            INSERT OR IGNORE INTO findings (
                finding_id, session_id, event_index, severity, category, title, evidence, enrichment_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    finding["id"],
                    session_id,
                    finding.get("eventIndex"),
                    finding.get("severity"),
                    finding.get("category"),
                    finding.get("title"),
                    _truncate(finding.get("evidence", "")),
                    json.dumps(
                        {
                            "feedMatches": analysis.get("feedMatches", []),
                            # Without these a warn-only finding reads back as a
                            # block: the dashboard can't tell the two apart.
                            "ruleId": finding.get("ruleId") or finding.get("rule_id"),
                            "action": finding.get("action"),
                            "mode": finding.get("mode"),
                            "pattern": finding.get("pattern"),
                            "when": finding.get("when"),
                            # Matched text that never runs: reported, not blocked.
                            **({"contextInert": True} if finding.get("contextInert") else {}),
                        }
                    ),
                )
                for finding in analysis["findings"]
            ],
        )
        # The summary counts the table, not analysis + runtime: an enforced
        # finding is stored by persist_runtime_findings AND re-derived by this
        # analysis under the same finding_id, so adding the two counted every
        # block twice (`sessions` said 12 where `session` listed 6).
        _sync_session_summary(cursor, session_id, dict(analysis["summary"]))
        connection.commit()
    finally:
        connection.close()
    return db_path


def _sync_session_summary(cursor: sqlite3.Cursor, session_id: str, summary: Dict[str, Any]) -> None:
    rows = cursor.execute(
        "SELECT upper(COALESCE(severity, 'UNKNOWN')) FROM findings WHERE session_id = ?", (session_id,)
    ).fetchall()
    rank = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 45, "LOW": 15}
    breakdown = {k: 0 for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")}
    for (sev,) in rows:
        breakdown[sev if sev in breakdown else "UNKNOWN"] += 1
    summary["totalFindings"] = len(rows)
    summary["severityBreakdown"] = breakdown
    summary["riskScore"] = max(int(summary.get("riskScore") or 0),
                               max((rank.get(sev, 0) for (sev,) in rows), default=0))
    cursor.execute(
        "UPDATE sessions SET findings_count = ?, risk_score = ?, summary_json = ? WHERE session_id = ?",
        (summary["totalFindings"], summary["riskScore"], json.dumps(summary), session_id),
    )


def _enforced(finding: Dict[str, Any]) -> bool:
    """Whether a finding stopped the call. A mode other than ``enforce`` or an
    action other than ``block`` only warned, and so did a ``contextInert`` match
    (quoted text; see hooks.should_block). Missing fields (rows written before
    they were stored) count as a block, as they always have. Mirrors the
    dashboard's ``flowVerdict``."""
    mode, action = finding.get("mode"), finding.get("action")
    return not finding.get("contextInert") and not (mode and mode != "enforce") and not (action and action != "block")


#: ``_enforced`` as a SQL predicate over ``findings f``, so dashboard counts of
#: "blocked" stop including findings that only warned.
_ENFORCED_SQL = (
    "(CASE WHEN json_valid(f.enrichment_json) THEN "
    "COALESCE(NULLIF(json_extract(f.enrichment_json, '$.mode'), ''), 'enforce') = 'enforce' "
    "AND COALESCE(NULLIF(json_extract(f.enrichment_json, '$.action'), ''), 'block') = 'block' "
    "AND NOT COALESCE(json_extract(f.enrichment_json, '$.contextInert'), 0) "
    "ELSE 1 END)"
)


# A hooked agent stores both phases of a tool call -- the pre-call row and the
# post-call row -- with the same type and text, so counting rows counts every
# call twice. Count a post-call row only for a session with no pre-call rows
# (an agent that only reports after the fact). Needs alias `e` for events.
# ponytail: a post row whose own pre row was lost still drops out; match on
# tool_use_id if that ever shows up in the numbers.
# Written out literally, not built from tuples, so bandit (B608) has nothing to flag.
_ONE_ROW_PER_CALL_SQL = (
    "(COALESCE(e.agent_event, '') NOT IN ('PostToolUse', 'PostToolUseFailure', 'postToolUse',"
    " 'AfterTool', 'afterShellExecution', 'afterMCPExecution')"
    " OR NOT EXISTS (SELECT 1 FROM events pre WHERE pre.session_id = e.session_id"
    " AND pre.agent_event IN ('PreToolUse', 'preToolUse', 'BeforeTool',"
    " 'beforeShellExecution', 'beforeMCPExecution')))"
    # Cursor writes got a pre-call event later than its shell calls did, so an
    # older session has the after row only.
    " AND (COALESCE(e.agent_event, '') != 'afterFileEdit'"
    " OR NOT EXISTS (SELECT 1 FROM events pre WHERE pre.session_id = e.session_id"
    " AND pre.agent_event = 'preToolUse'))"
)

# A blocked call can carry several enforced findings (one per rule that
# matched); counting findings would count that call once per rule. The pair
# (session, event index) is the call.
_BLOCKED_CALLS_SQL = "COUNT(DISTINCT f.session_id || ':' || COALESCE(f.event_index, f.finding_id))"

def persist_runtime_findings(
    workspace: Path,
    session_id: str,
    findings: List[Dict[str, Any]],
    event_index: int,
) -> None:
    """Persist post-analysis enforcement findings for the current event.

    ``save_session_snapshot`` stores findings produced by whole-session
    analysis. Real-time enforcement layers such as scoped-agent, IAM, and
    kill-switch rules are added later in the evaluation pipeline, so they need a
    lightweight upsert here. This keeps blocked hook decisions visible in the
    dashboard event feed and session drawer.
    """
    if not findings:
        return
    db_path = initialize_database(workspace)
    connection = _connect(db_path)
    try:
        cursor = connection.cursor()
        rows = []
        for i, finding in enumerate(findings):
            idx = finding.get("eventIndex")
            if idx is None:
                idx = event_index
            fid = str(finding.get("id") or finding.get("finding_id") or f"{session_id}:runtime-{idx}-{i}")
            for singleton in ("scoped-agent", "codex-cloak-placeholder", "codex-cloak-read-guard",
                              "antigravity-cloak-read-guard"):
                if fid == f"{session_id}:{singleton}":
                    fid = f"{session_id}:{singleton}-{idx}"
                    break
            rows.append((
                fid,
                session_id,
                idx,
                finding.get("severity"),
                finding.get("category"),
                finding.get("title"),
                # Evidence quotes the event, and so any secret in it.
                _truncate(_recloak_event({"e": finding.get("evidence", "")})["e"]),
                json.dumps({
                    "ruleId": finding.get("ruleId") or finding.get("rule_id"),
                    "action": finding.get("action"),
                    "mode": finding.get("mode"),
                    "remediation": finding.get("remediation"),
                    # Which line of the rule fired. The engine works it out on
                    # the match path already; dropping it here left every
                    # blocked row saying only that some rule said no.
                    "pattern": finding.get("pattern"),
                    "when": finding.get("when"),
                    # Matched text that never runs: reported, not blocked.
                    **({"contextInert": True} if finding.get("contextInert") else {}),
                    **({"matchedText": finding["matchedText"]} if finding.get("matchedText") else {}),
                    # A call a bash cloak hook stopped has no event row to look it up in.
                    **({"call": _recloak_event(finding["call"])} if finding.get("call") else {}),
                    # Same id as the console's event row (see runtime.py).
                    "eventId": finding.get("eventId"),
                    "source": "runtime",
                }),
            ))
        cursor.executemany(
            """
            INSERT OR REPLACE INTO findings (
                finding_id, session_id, event_index, severity, category,
                title, evidence, enrichment_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            rows,
        )
        summary_raw = cursor.execute(
            "SELECT summary_json FROM sessions WHERE session_id = ?", (session_id,)
        ).fetchone()
        try:
            summary = json.loads(summary_raw[0]) if summary_raw and summary_raw[0] else {}
        except ValueError:
            summary = {}
        _sync_session_summary(cursor, session_id, summary)
        connection.commit()
    finally:
        connection.close()


def list_sessions(workspace: Path, limit: int = 20, *, all_workspaces: bool = False) -> List[Dict[str, Any]]:
    """Sessions for ``workspace`` (newest first). The runtime DB is shared by
    every workspace on the machine, so this filters on ``workspace_path``;
    pass ``all_workspaces=True`` for the machine-wide view (`sessions --global`,
    `status --all`). Rows with no recorded workspace are always included."""
    db_path = initialize_database(workspace)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    try:
        if all_workspaces:
            rows = connection.execute(
                """
                SELECT session_id, agent, source, workspace_path, repo_url, started_at, updated_at, risk_score, findings_count, summary_json
                FROM sessions
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        else:
            ws_key = canonical_workspace_path(workspace)
            ws_raw = str(workspace)
            rows = connection.execute(
                """
                SELECT session_id, agent, source, workspace_path, repo_url, started_at, updated_at, risk_score, findings_count, summary_json
                FROM sessions
                WHERE workspace_path = ? OR workspace_path = ? OR workspace_path IS NULL OR workspace_path = ''
                ORDER BY updated_at DESC
                LIMIT ?
                """,
                (ws_key, ws_raw, limit),
            ).fetchall()
            if len(rows) < limit:
                seen_ids = {r["session_id"] for r in rows}
                candidates = connection.execute(
                    """
                    SELECT session_id, agent, source, workspace_path, repo_url, started_at, updated_at, risk_score, findings_count, summary_json
                    FROM sessions
                    WHERE workspace_path IS NOT NULL AND workspace_path != '' AND workspace_path != ? AND workspace_path != ?
                    ORDER BY updated_at DESC
                    LIMIT 20000
                    """,
                    (ws_key, ws_raw),
                ).fetchall()
                extra_rows = []
                for cand in candidates:
                    if cand["session_id"] in seen_ids:
                        continue
                    wp = cand["workspace_path"]
                    if canonical_workspace_path(wp) == ws_key:
                        extra_rows.append(cand)
                        seen_ids.add(cand["session_id"])
                        if len(rows) + len(extra_rows) >= limit:
                            break
                if extra_rows:
                    rows = sorted(list(rows) + extra_rows, key=lambda r: r["updated_at"] or "", reverse=True)[:limit]
    finally:
        connection.close()
    return [_session_from_row(row) for row in rows]


def get_session(workspace: Path, session_id: str) -> Optional[Dict[str, Any]]:
    db_path = initialize_database(workspace)
    connection = sqlite3.connect(db_path)
    connection.row_factory = sqlite3.Row
    try:
        session_row = connection.execute(
            """
            SELECT session_id, agent, source, workspace_path, repo_url, started_at, updated_at, risk_score, findings_count, summary_json
            FROM sessions
            WHERE session_id = ?
            LIMIT 1
            """,
            (session_id,),
        ).fetchone()
        if session_row is None:
            return None

        event_rows = connection.execute(
            """
            SELECT ts, type, agent_event, command_text, path_text, url_text, content_text, raw_json
            FROM events
            WHERE session_id = ?
            ORDER BY id ASC
            """,
            (session_id,),
        ).fetchall()

        finding_rows = connection.execute(
            """
            SELECT finding_id, event_index, severity, category, title, evidence, enrichment_json
            FROM findings
            WHERE session_id = ?
            ORDER BY
              CASE severity
                WHEN 'CRITICAL' THEN 5
                WHEN 'HIGH' THEN 4
                WHEN 'MEDIUM' THEN 3
                WHEN 'LOW' THEN 2
                ELSE 1
              END DESC,
              event_index ASC
            """,
            (session_id,),
        ).fetchall()
    finally:
        connection.close()

    session = _session_from_row(session_row)
    session["events"] = [
        {
            "ts": row["ts"],
            "type": row["type"],
            "agentEvent": row["agent_event"],
            "command": row["command_text"],
            "path": row["path_text"],
            "url": row["url_text"],
            "content": row["content_text"],
            "raw": json.loads(row["raw_json"]),
        }
        for row in event_rows
    ]
    session["findings"] = [
        {
            "id": row["finding_id"],
            "eventIndex": row["event_index"],
            "severity": row["severity"],
            "category": row["category"],
            "title": row["title"],
            "evidence": row["evidence"],
            "enrichment": json.loads(row["enrichment_json"]) if row["enrichment_json"] else None,
        }
        for row in finding_rows
    ]
    return session


def _session_from_row(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "sessionId": row["session_id"],
        "agent": row["agent"],
        "source": row["source"],
        "workspacePath": row["workspace_path"],
        "repoUrl": row["repo_url"],
        "startedAt": row["started_at"],
        "updatedAt": row["updated_at"],
        "riskScore": row["risk_score"],
        "findingsCount": row["findings_count"],
        "summary": json.loads(row["summary_json"]) if row["summary_json"] else None,
    }


def _truncate(value: Any, max_length: int = 4000) -> str:
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value
    elif isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False, sort_keys=True)
    else:
        text = str(value)
    if len(text) <= max_length:
        return text
    return f"{text[: max_length - 3]}..."


# ── Dashboard aggregate stats ─────────────────────────────────────────────────

_CATEGORY_MAP: Dict[str, str] = {
    "prompt_injection":        "prompt_injection",
    "prompt_injection_semantic": "prompt_injection",  # the same finding, made by the judge
    "jailbreak":               "jailbreak_attempt",
    "remote_execution":        "tool_call_abuse",
    "privilege_escalation":    "tool_call_abuse",
    "db_modification":         "tool_call_abuse",
    "rce_canary":              "tool_call_abuse",
    "secret_exfiltration":     "secret_exfil",
    "secret_access":           "secret_exfil",
    "skill_risk":              "malicious_mcp",
    "malicious_mcp":           "malicious_mcp",
    "destructive_command":     "dangerous_command",
    "dos_resource_exhaustion": "dangerous_command",
    "persistence":             "dangerous_command",
    "security_bypass":         "dangerous_command",
    "dependency_risk":         "dangerous_command",
}

_DASH_CATEGORIES = [
    "prompt_injection", "jailbreak_attempt", "tool_call_abuse",
    "secret_exfil", "malicious_mcp", "dangerous_command",
]

_TYPE_LABEL: Dict[str, str] = {
    "shell":        "bash",
    "file_read":    "file_read",
    "file_write":   "file_write",
    "network":      "network",
    "prompt":       "prompt",
    "tool_result":  "tool_result",
}


# ── Session trail artefacts ──────────────────────────────────────────────────
#: How much of any one captured string the trail carries. The session view is a
#: reading surface, not the audit trail -- the full record is the event log, and
#: shipping an unbounded stdout to the browser makes the page the slow part.
_ARTIFACT_CHARS = 4000
_ARTIFACT_LIST = 40

#: Event type -> the lane it belongs to in the session tree. Anything unmapped
#: lands in "other" rather than being dropped, so a new event type shows up in
#: the UI the day it is emitted instead of the day someone updates this table.
_EVENT_LANES = {
    "prompt": "prompt",
    "memory": "context",
    "shell": "shell",
    "file_read": "files",
    "file_write": "files",
    "network": "network",
    "tool_result": "tools",
    "mcp_call": "mcp",
    "assistant_response": "assistant",
}


def _clip(value: Any, limit: int = _ARTIFACT_CHARS) -> str:
    """One captured string, bounded, with the truncation made visible."""
    text = value if isinstance(value, str) else ("" if value is None else str(value))
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n… [{len(text) - limit} more characters]"


def event_lane(event_type: str, meta: Optional[Dict[str, Any]] = None) -> str:
    """Which lane of the session tree an event belongs to."""
    if (meta or {}).get("subagent_id"):
        # A subagent's work is still shown in its own lane's tree; the caller
        # groups by subagent first, so this only decides the inner lane.
        pass
    return _EVENT_LANES.get(str(event_type or ""), "other")


def event_artifacts(raw: Dict[str, Any]) -> Dict[str, Any]:
    """Everything a session view can show about one event.

    The event log has always held far more than the trail exposed -- the prompt
    text, a command's stdout and stderr, the path written, the instruction
    files read at session start -- and the session view rendered a type name
    and nothing else, so "what did this agent actually do" could only be
    answered by reading JSONL by hand.
    """
    if not isinstance(raw, dict):
        return {}
    meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
    out: Dict[str, Any] = {}

    for key in ("prompt", "command", "description", "stdout", "stderr", "response", "content", "path", "url", "query",
                "reasoning"):
        value = raw.get(key)
        if value not in (None, "", [], {}):
            out[key] = _clip(value)
    # An unmapped tool's `response` is the whole hook envelope (policy screens
    # all of it); the view shows the tool's own output, else its input.
    hook = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
    if meta.get("unmapped_tool") and hook:
        body = hook.get("tool_response")
        if body in (None, "", {}, []):
            body = hook.get("tool_input")
        if body not in (None, "", {}, []):
            out["response"] = _clip(body if isinstance(body, str) else json.dumps(body, default=str))
    # A reply's `response` is what the model said, not what a tool returned.
    if raw.get("type") == "assistant_response" and "response" in out:
        out["reply"] = out.pop("response")

    for key in ("mcp_server", "mcp_tool"):
        if raw.get(key):
            out[key] = str(raw[key])[:200]

    # user_message and system are the prompt taken apart again: what the person
    # typed, and the instructions the workflow wraps around it.
    # Codex events recorded before its adapter promoted agent_id still carry
    # it in the raw hook payload; read it there so old sessions group too.
    hook = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
    if not meta.get("subagent_id") and hook.get("agent_id"):
        meta = {**meta, "subagent_id": hook["agent_id"], "subagent_type": hook.get("agent_type")}
    for key in ("user_message", "system", "model", "provider", "surface", "cwd",
                "subagent_id", "subagent_type", "agent_name", "tool_name"):
        if meta.get(key):
            out[key] = (_clip(meta[key]) if key in ("user_message", "system")
                        else str(meta[key])[:200])

    # SessionStart carries the instruction files that were already in context
    # before the agent did anything -- the "what was here already" half.
    files = meta.get("memory_files")
    if isinstance(files, list) and files:
        out["memory_files"] = [str(f)[:300] for f in files[:_ARTIFACT_LIST]]
    findings = raw.get("integrity_findings")
    if isinstance(findings, list) and findings:
        out["integrity_findings"] = [
            {"title": str(f.get("title") or "")[:200], "severity": str(f.get("severity") or "")}
            for f in findings[:_ARTIFACT_LIST] if isinstance(f, dict)
        ]
    # Who started the turn: a person, a parent session's brief, an app wrapper,
    # or a Stop hook that sent the agent back to work (attribution.py). Prompts
    # recorded before the hook tagged them are worked out here, and so is a
    # stored "user": older releases tagged peer messages and "Background (from
    # the session …)" briefs that way.
    if raw.get("type") == "prompt" and meta.get("origin") in (None, "", "user") and isinstance(raw.get("prompt"), str):
        from prismor.runtime.attribution import prompt_origin
        origin, said = prompt_origin(raw["prompt"])
        meta = {**meta, "origin": origin}
        if said and said != raw["prompt"].strip() and "user_message" not in out:
            out["user_message"] = _clip(said)
    if meta.get("origin"):
        out["origin"] = str(meta["origin"])[:20]
    # A message another desktop session sent: who sent it, linked when the app
    # still knows which Claude session that was. Older rows are read from the text.
    if out.get("origin") == "peer":
        from prismor.runtime.attribution import claude_session_for, peer_sender
        sender = ({"session": meta.get("from_session") or "", "name": meta.get("from_session_name") or ""}
                  if meta.get("from_session") else peer_sender(str(raw.get("prompt") or "")) or {})
        if sender.get("session"):
            out["from_session"] = {"app_id": str(sender["session"])[:80], "name": str(sender.get("name") or "")[:200],
                                   "session": claude_session_for(str(sender["session"]))}
    if isinstance(meta.get("triggered_by"), dict):
        out["triggered_by"] = {k: str(v)[:500] for k, v in meta["triggered_by"].items()}
    if meta.get("has_invisible_controls"):
        out["has_invisible_controls"] = True
    if meta.get("truncated"):
        out["truncated"] = True
    # A base64 image reads as noise and is clipped mid-way; the Logs drawer
    # draws it, so here it is only named.
    for key, value in out.items():
        if isinstance(value, str) and len(value) > 200:
            out[key] = _strip_images(value, keep=False)[0]
    return out


def _relative_time_store(ts: str) -> str:
    """Return a human-readable relative time string from an ISO timestamp."""
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        now = datetime.now(timezone.utc)
        diff = int((now - dt).total_seconds())
        if diff < 60:
            return f"{diff}s ago"
        if diff < 3600:
            return f"{diff // 60}m ago"
        if diff < 86400:
            return f"{diff // 3600}h ago"
        return f"{diff // 86400}d ago"
    except Exception:
        return ts


def _absolute_time_store(ts: str) -> str:
    """Return a compact absolute UTC timestamp (YYYY-MM-DD HH:MM:SS) for tooltips."""
    if not ts:
        return ""
    try:
        from datetime import datetime, timezone
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return ts


def _extract_mcp_or_tool(raw_json: str) -> Optional[Dict[str, str]]:
    """Identify whether an event was an MCP server call or a skill/tool call.

    Returns ``None`` for hook-event noise (Pre/PostToolUse without an MCP
    server or a recognised tool name).  Otherwise returns
    ``{"kind": "mcp"|"skill"|"tool", "name": str}``.
    """
    if not raw_json:
        return None
    try:
        raw = json.loads(raw_json)
    except Exception:
        return None
    meta = raw.get("metadata") or {}

    mcp_server = raw.get("mcp_server") or meta.get("mcp_server")
    if mcp_server:
        return {"kind": "mcp", "name": str(mcp_server)}

    tool_name = meta.get("tool_name") or (raw.get("metadata", {}) or {}).get("tool_name") or ""
    if isinstance(tool_name, str) and tool_name.startswith("mcp__"):
        server = tool_name[len("mcp__"):].split("__", 1)[0]
        return {"kind": "mcp", "name": server}
    if tool_name == "Skill":
        # The skill name lives inside the raw payload's tool_input.
        skill_name = ""
        try:
            skill_name = (raw.get("metadata", {}).get("raw", {})
                          .get("tool_input", {}).get("skill", ""))
        except Exception:
            pass
        return {"kind": "skill", "name": skill_name or "Skill"}
    if tool_name in {"Bash", "Read", "Edit", "MultiEdit", "Write",
                     "WebFetch", "WebSearch", "Grep", "Glob", "Task"}:
        return {"kind": "tool", "name": tool_name}
    return None


# Tracks DBs already migrated this process, so the read-paths only pay the
# write-open cost on first touch.
_MIGRATED_PATHS: set = set()


def ensure_read_indexes() -> None:
    """Indexes only the dashboard's reads need, built from the dashboard and
    never from a hook: on a large store the first build takes seconds, and a
    hook that waited on it would stall the agent.

    events(ts, type) lets the tool-call breakdown count from the index
    instead of reading every event row (7 s -> 30 ms on a 500 MB store).
    The partial prompt index does the same for the Sessions search, which
    otherwise reads every event to find the prompts (8 s -> 50 ms, 2.9 GB).
    The partial findings index holds only findings that stopped a call, so the
    blocked counts stop parsing every finding's JSON. SQLite keeps it right
    whichever path writes a finding, which a stored counter would not be."""
    for ws in _state_query_workspaces():
        db_path = get_db_path(ws)
        if not db_path.exists():
            continue
        try:
            conn = sqlite3.connect(db_path, timeout=30)
            try:
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts_type ON events(ts, type)")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_events_prompt ON events(session_id) "
                             "WHERE type = 'prompt'")
                conn.commit()
                # Its WHERE must stay the text of _ENFORCED_SQL, or SQLite ignores it;
                # a changed predicate needs a new index name.
                conn.execute("DROP INDEX IF EXISTS idx_findings_enforced")
                conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_stopped "
                             "ON findings(session_id, event_index, finding_id) "
                             "WHERE " + _ENFORCED_SQL.replace("f.", ""))
                conn.commit()
            finally:
                conn.close()
        except sqlite3.Error:
            pass


def _connect_ro(db_path: Path):
    """Open a SQLite DB read-only; returns None if unavailable.

    On first touch per process, opens a write connection to apply any pending
    column migrations so stale v1.5.8-era DBs don't crash read queries.
    """
    p = str(db_path)
    if p not in _MIGRATED_PATHS and db_path.exists():
        try:
            wc = sqlite3.connect(db_path)
            try:
                _migrate_schema(wc)
                wc.commit()
            finally:
                wc.close()
        except Exception:
            pass
        _MIGRATED_PATHS.add(p)
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        conn.row_factory = sqlite3.Row
        return conn
    except Exception:
        return None


class StoreReadError(RuntimeError):
    """The database is there but could not be read."""


_reads = threading.local()


def _read_failed(db_path: Path, exc: Optional[Exception] = None) -> None:
    """Note, for the reader that is running, that this database could not be
    read (``exc`` None: not even opened). A missing file, and a table, column
    or index an older version did not have, are not failures."""
    if exc is None and not db_path.exists():
        return
    if isinstance(exc, sqlite3.OperationalError) and str(exc).startswith("no such "):
        return
    failed = getattr(_reads, "failed", None)
    if failed is not None:
        failed.setdefault(str(db_path), str(exc or "it could not be opened"))


def _reports_failed_reads(read):
    """For the dashboard's readers. Zeros from a database that could not be
    read look like a quiet week: raise when none could be, and name the ones
    left out under ``unreadable`` when others could. A short lock never gets
    here, sqlite3 waits 5 s for it."""
    @functools.wraps(read)
    def wrapper(*args, **kwargs):
        outer, failed = getattr(_reads, "failed", None), {}
        _reads.failed = failed
        try:
            out = read(*args, **kwargs)
        finally:
            _reads.failed = outer
        if failed and len(failed) >= len(_state_query_workspaces()):
            raise StoreReadError("; ".join(f"Could not read {p}: {why}" for p, why in failed.items()))
        if failed:
            out["unreadable"] = sorted(failed)
        return out
    return wrapper


def _state_query_workspaces() -> List[Path]:
    """Return a single logical source for dashboard queries.

    Queries read ``~/.prismor/prismor.db`` exactly once. Migration from older
    per-workspace stores happens at write/startup time, not in request handlers,
    so dashboard reads stay fast and independent of launch directory.
    """
    home = prismor_home()
    if (home / "prismor.db").exists():
        return [home]
    return []


def get_hook_latency_ms(limit: int = 5000) -> List[int]:
    """Recent per-call hook durations (ms) across every registered workspace.

    Feeds the /metrics latency summary. The hook dispatcher is a separate
    short-lived process from the dashboard server, so the timings it stamps on
    exit are readable only through the store. Returns [] on DBs written before
    the hook_timings table existed.
    """
    samples: List[int] = []
    for ws in _state_query_workspaces():
        conn = _connect_ro(get_db_path(ws))
        if conn is None:
            continue
        try:
            rows = conn.execute(
                "SELECT hook_ms FROM hook_timings WHERE hook_ms IS NOT NULL "
                "ORDER BY rowid DESC LIMIT ?",
                (limit,),
            ).fetchall()
            samples.extend(int(r[0]) for r in rows)
        except Exception:
            pass
        finally:
            conn.close()
    return samples


def pct_change(current: int, prior: Optional[int]) -> Optional[float]:
    """None when there is nothing to compare with: 0% would say "no change"."""
    return round((current - prior) / prior * 100, 1) if prior else None


@_reports_failed_reads
def get_aggregate_stats(hours: int = 24) -> Dict[str, Any]:
    """Query all registered workspace DBs and return dashboard-shaped data.

    Returns empty/zero structures if no workspaces are registered or all DBs
    are unavailable.
    """
    from collections import Counter
    from datetime import datetime, timezone, timedelta

    workspaces = _state_query_workspaces()

    # Accumulators
    active_sessions = 0
    tool_calls_24h = 0
    dangerous_prevented_24h = 0
    tool_calls_prev = 0      # prior 24h window (for delta)
    dangerous_prev = 0
    active_prev = 0

    threats_by_category: Counter = Counter()
    threats_prev_acc = [0]  # boxed so nested scopes can mutate
    agent_blocks: Counter = Counter()
    tool_breakdown: Counter = Counter()

    # keyed by date string → [total, flagged]
    timeseries_acc: Dict[str, List[int]] = {}

    patterns_acc: Dict[str, Dict[str, Any]] = {}  # key = title

    live_events_raw: List[Dict[str, Any]] = []
    top_users_acc: Dict[str, Dict[str, Any]] = {}
    severity_breakdown: Counter = Counter()
    last_event_ts = ""

    for ws in workspaces:
        db_path = get_db_path(ws)
        conn = _connect_ro(db_path)
        if conn is None:
            _read_failed(db_path)
            continue
        try:
            row = conn.execute("SELECT MAX(ts) FROM events").fetchone()
            last_event_ts = max(last_event_ts, row[0] or "")

            # ── KPIs ──────────────────────────────────────────────────────
            row = conn.execute(
                f"SELECT COUNT(*) FROM sessions s "  # nosec B608
                f"WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) "
                f"AND NOT ({_MCP_HANDSHAKE_SESSION_SQL})",
                (f"-{hours} hours",),
            ).fetchone()
            active_sessions += (row[0] or 0)

            row = conn.execute(
                f"SELECT COUNT(*) FROM sessions s "  # nosec B608
                f"WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) "
                f"AND s.updated_at < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) "
                f"AND NOT ({_MCP_HANDSHAKE_SESSION_SQL})",
                (f"-{hours * 2} hours", f"-{hours} hours"),
            ).fetchone()
            active_prev += (row[0] or 0)

            from prismor.runtime import event_facts
            counted = event_facts.count_calls(db_path, conn, hours)
            if counted is None:  # not read into memory yet
                counted = tuple(conn.execute(
                    f"SELECT COALESCE(SUM(ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)), 0), "  # nosec B608
                    f"COALESCE(SUM(ts < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)), 0) FROM events e "
                    f"WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) AND {_ONE_ROW_PER_CALL_SQL}",  # module constant
                    (f"-{hours} hours", f"-{hours} hours", f"-{hours * 2} hours"),
                ).fetchone())
            tool_calls_24h += counted[0]
            tool_calls_prev += counted[1]

            row = conn.execute(
                f"""
                SELECT {_BLOCKED_CALLS_SQL} FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE {_ENFORCED_SQL}
                  AND s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                """,  # _ENFORCED_SQL is a module constant  # nosec B608
                (f"-{hours} hours",),
            ).fetchone()
            dangerous_prevented_24h += (row[0] or 0)

            row = conn.execute(
                f"""
                SELECT {_BLOCKED_CALLS_SQL} FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE {_ENFORCED_SQL}
                  AND s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                  AND s.updated_at < strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                """,  # _ENFORCED_SQL is a module constant  # nosec B608
                (f"-{hours * 2} hours", f"-{hours} hours"),
            ).fetchone()
            dangerous_prev += (row[0] or 0)

            # ── Threats by category (24h) ─────────────────────────────────
            # Join findings to their triggering event so we filter on the
            # event's actual timestamp.  For supply-chain findings (which
            # have no event_index), fall back to the session's updated_at.
            for row in conn.execute(
                """
                SELECT f.category, COUNT(*) as cnt
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                GROUP BY f.category
                """,
                (f"-{hours} hours",),
            ):
                dash_cat = _dash_category(row["category"])
                threats_by_category[dash_cat] += row["cnt"]

            # Prior 24h window — for delta calculation.
            for row in conn.execute(
                """
                SELECT COUNT(*) as cnt
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                  AND s.updated_at <  strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                """,
                (f"-{hours * 2} hours", f"-{hours} hours"),
            ):
                threats_prev_acc[0] += row["cnt"] or 0

            # ── Block rate timeseries (30 days) ───────────────────────────
            for row in conn.execute(
                """
                SELECT date(ts) as day, COUNT(*) as total_events
                FROM events e
                WHERE e.ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-30 days')
                GROUP BY day
                """
            ):
                day = row["day"] or ""
                if day not in timeseries_acc:
                    timeseries_acc[day] = [0, 0]
                timeseries_acc[day][0] += row["total_events"] or 0
            for row in conn.execute(
                f"""
                SELECT date(s.updated_at) as day, {_BLOCKED_CALLS_SQL} as flagged_events
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-30 days') AND {_ENFORCED_SQL}
                GROUP BY day
                """  # _ENFORCED_SQL is a module constant  # nosec B608
            ):
                day = row["day"] or ""
                if day not in timeseries_acc:
                    timeseries_acc[day] = [0, 0]
                timeseries_acc[day][1] += row["flagged_events"] or 0

            # ── Agent blocked commands (24h, per-finding event) ───────────
            # Counts each finding once by joining to its specific event via
            # event_index — older join double-counted across the session.
            for row in conn.execute(
                f"""
                SELECT s.agent, {_BLOCKED_CALLS_SQL} as blocked
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) AND {_ENFORCED_SQL}
                GROUP BY s.agent
                """,  # _ENFORCED_SQL is a module constant  # nosec B608
                (f"-{hours} hours",),
            ):
                agent = row["agent"] or "unknown"
                agent_blocks[agent] += row["blocked"] or 0

            # ── Tool call breakdown (built-in tools only; MCP/skills below) ──
            # Skip supply_chain events so they don't show up next to Bash/Read.
            for row in conn.execute(
                "SELECT type, COUNT(*) as count FROM events "
                "WHERE type != 'supply_chain' "
                "AND ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) GROUP BY type",
                (f"-{hours} hours",),
            ):
                label = _TYPE_LABEL.get(row["type"] or "", row["type"] or "other")
                tool_breakdown[label] += row["count"] or 0

            # ── Top patterns (last_seen = finding's specific event) ──────
            # Use event_index to find the finding's event, then read its ts.
            for row in conn.execute(
                """
                SELECT f.title, f.category, f.severity,
                       COUNT(*) as count,
                       MAX(s.updated_at) as last_seen_ts
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                GROUP BY f.title, f.category, f.severity
                ORDER BY count DESC LIMIT 30
                """,
                (f"-{hours} hours",),
            ):
                title = row["title"] or "Unknown"
                if title not in patterns_acc:
                    patterns_acc[title] = {
                        "pattern": title,
                        "category": _dash_category(row["category"]),
                        "severity": (row["severity"] or "low").lower(),
                        "count": 0,
                        "lastSeen": "",
                        "lastSeenAbs": "",
                        "lastSeenTs": "",
                    }
                patterns_acc[title]["count"] += row["count"] or 0
                ts = row["last_seen_ts"] or ""
                if ts > patterns_acc[title]["lastSeenTs"]:
                    patterns_acc[title]["lastSeenTs"] = ts
                    patterns_acc[title]["lastSeen"] = _relative_time_store(ts) if ts else ""
                    patterns_acc[title]["lastSeenAbs"] = _absolute_time_store(ts) if ts else ""

            # ── Live events ───────────────────────────────────────────────
            for row in conn.execute(
                f"""
                SELECT e.ts, s.agent, e.type as action_type,
                       e.command_text, e.path_text, e.url_text,
                       f.severity,
                       CASE WHEN f.finding_id IS NULL THEN 'allowed'
                            WHEN {_ENFORCED_SQL} THEN 'blocked'
                            ELSE 'warned' END as verdict
                FROM events e
                JOIN sessions s ON s.session_id = e.session_id
                LEFT JOIN findings f ON f.session_id = e.session_id
                                    AND f.event_index = (
                                      SELECT COUNT(*) FROM events e2
                                      WHERE e2.session_id = e.session_id
                                        AND e2.id < e.id
                                    )
                WHERE e.ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', '-24 hours')
                ORDER BY e.ts DESC LIMIT 100
                """  # _ENFORCED_SQL is a module constant  # nosec B608
            ):
                action_parts = []
                if row["action_type"]:
                    action_parts.append(row["action_type"])
                detail = row["command_text"] or row["path_text"] or row["url_text"] or ""
                if detail:
                    action_parts.append(detail[:60])
                ts_raw = row["ts"] or ""
                live_events_raw.append({
                    "ts": _relative_time_store(ts_raw) or "—",
                    "tsAbs": _absolute_time_store(ts_raw),
                    "agent": row["agent"] or "unknown",
                    "action": ": ".join(action_parts) if action_parts else "event",
                    "verdict": row["verdict"] or "allowed",
                    "severity": (row["severity"] or "low").lower(),
                })

            # ── Top sessions by blocks (full ID, agent, source) ──────────
            for row in conn.execute(
                f"""
                SELECT f.session_id as sid, s.agent, s.source,
                       {_BLOCKED_CALLS_SQL} as blocked,
                       MAX(s.updated_at) as last_seen_ts
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE {_ENFORCED_SQL}
                  AND s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                GROUP BY f.session_id
                ORDER BY blocked DESC LIMIT 10
                """,  # _ENFORCED_SQL is a module constant  # nosec B608
                (f"-{hours} hours",),
            ):
                sid = row["sid"] or "unknown"
                if sid not in top_users_acc:
                    top_users_acc[sid] = {
                        "sessionId": sid,
                        "agent": row["agent"] or "unknown",
                        "source": row["source"] or "agent",
                        "blocked": 0,
                        "lastSeen": "", "lastSeenAbs": "", "lastSeenTs": "",
                    }
                top_users_acc[sid]["blocked"] += row["blocked"] or 0
                ts = row["last_seen_ts"] or ""
                if ts > top_users_acc[sid]["lastSeenTs"]:
                    top_users_acc[sid]["lastSeenTs"] = ts
                    top_users_acc[sid]["lastSeen"] = _relative_time_store(ts) if ts else ""
                    top_users_acc[sid]["lastSeenAbs"] = _absolute_time_store(ts) if ts else ""

            # ── Severity breakdown (24h, gated on the finding's event ts) ─
            for row in conn.execute(
                """
                SELECT f.severity, COUNT(*) as cnt
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                WHERE s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                GROUP BY f.severity
                """,
                (f"-{hours} hours",),
            ):
                sev = (row["severity"] or "low").lower()
                # Any other word (info) counts as low, so the four add up to every match.
                severity_breakdown[sev if sev in ("critical", "high", "medium") else "low"] += row["cnt"]

        except Exception as exc:
            _read_failed(db_path, exc)
        finally:
            conn.close()

    # ── Deltas ────────────────────────────────────────────────────────────────
    # ── Block rate timeseries — fill 30-day window ────────────────────────────
    today = datetime.now(timezone.utc).date()
    timeseries: List[Dict[str, Any]] = []
    for i in range(29, -1, -1):
        day_date = today - timedelta(days=i)
        day_str = day_date.isoformat()
        total, flagged = timeseries_acc.get(day_str, [0, 0])
        timeseries.append({
            "date": day_str,
            "intercepted": flagged,
            "passed": max(0, total - flagged),
        })

    # ── Every category, plus the 6 usual ones at zero when absent ────────────
    threats_out = {**dict.fromkeys(_DASH_CATEGORIES, 0), **threats_by_category}

    # ── Sort and trim ─────────────────────────────────────────────────────────
    top_patterns = sorted(patterns_acc.values(), key=lambda x: x["count"], reverse=True)[:20]
    for p in top_patterns:
        p.pop("lastSeenTs", None)

    top_users = sorted(top_users_acc.values(), key=lambda x: x["blocked"], reverse=True)[:10]
    for u in top_users:
        u.pop("lastSeenTs", None)

    # Deduplicate live events (same ts+agent+action), keep 50
    seen = set()
    live_events_deduped = []
    for ev in live_events_raw:
        key = (ev["ts"], ev["agent"], ev["action"][:30])
        if key not in seen:
            seen.add(key)
            live_events_deduped.append(ev)
        if len(live_events_deduped) >= 50:
            break

    now_utc = datetime.now(timezone.utc)
    window_from = now_utc - timedelta(hours=hours)
    return {
        "window": {
            "from": window_from.isoformat(),
            "to": now_utc.isoformat(),
            "hours": hours,
        },
        # Newest screened call, for the page's live dot.
        "lastEventAbs": _absolute_time_store(last_event_ts),
        "kpis": {
            "activeSessions": active_sessions,
            "toolCallsInspected24h": tool_calls_24h,
            "dangerousCommandsPrevented24h": dangerous_prevented_24h,
            "deltas": {
                "threats": pct_change(sum(threats_out.values()), threats_prev_acc[0]),
                "tools": pct_change(tool_calls_24h, tool_calls_prev),
                "dangerous": pct_change(dangerous_prevented_24h, dangerous_prev),
            },
        },
        "threatsByCategory": threats_out,
        "blockRateTimeseries": timeseries,
        "agentBlockedCommands": [
            {"agent": agent, "blocked": count}
            for agent, count in agent_blocks.most_common(10)
        ],
        "toolCallBreakdown": [
            {"tool": tool, "count": count}
            for tool, count in tool_breakdown.most_common(10)
        ],
        "topPatterns": top_patterns,
        "liveEvents": live_events_deduped,
        "topSessionsByBlocks": top_users,
        "severityBreakdown": {
            "critical": severity_breakdown.get("critical", 0),
            "high": severity_breakdown.get("high", 0),
            "medium": severity_breakdown.get("medium", 0),
            "low": severity_breakdown.get("low", 0),
        },
    }


# ── Reverse category map (dashboard cat → list of raw DB cats) ────────────────
def _dash_category(raw: Optional[str]) -> str:
    """Dashboard category for a rule's raw category. One not in the map passes
    through unchanged: folding the rest into "dangerous_command" labelled
    lethal-trifecta, PII and memory-poisoning findings "Dangerous Cmd"."""
    return _CATEGORY_MAP.get(raw or "", raw or "dangerous_command")


_REVERSE_CATEGORY_MAP: Dict[str, List[str]] = {}
for _raw_cat, _dash_cat in _CATEGORY_MAP.items():
    _REVERSE_CATEGORY_MAP.setdefault(_dash_cat, []).append(_raw_cat)

_VALID_SESSION_SORTS: Dict[str, str] = {
    "sessionId": "session_id",
    "agent": "agent",
    "workspace": "workspace_path",
    "riskScore": "risk_score",
    "findingsCount": "findings_count",
    "startedAt": "started_at",
    "updatedAt": "updated_at",
}
# Sorted as numbers: NULL counts as 0, never "" (mixing "" with ints breaks the sort).
_NUMERIC_SESSION_SORTS = frozenset({"risk_score", "findings_count"})

# An idle MCP gateway startup handshake: an ``mcp-gateway`` session with zero
# findings whose recorded events are *only* ``mcp__*__connect`` network checks
# (or no events at all). Historically written on every IDE reconnect/health-check
# even when no MCP tool was ever invoked.
_MCP_HANDSHAKE_SESSION_SQL = (
    "s.agent = 'mcp-gateway' AND COALESCE(s.findings_count, 0) = 0 "
    "AND NOT EXISTS ("
    "  SELECT 1 FROM events e "
    "  WHERE e.session_id = s.session_id "
    "    AND (e.type != 'network' OR COALESCE(e.raw_json, '') NOT LIKE '%__connect\"%')"
    ")"
)


def _since_filter(since_hours: int):
    """A predicate keeping ISO timestamps from the last ``since_hours`` (all when 0)."""
    from datetime import datetime, timezone, timedelta
    if not since_hours or since_hours <= 0:
        return lambda raw: True
    cutoff = datetime.now(timezone.utc) - timedelta(hours=since_hours)

    def keep(raw: str) -> bool:
        try:
            dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt >= cutoff
        except Exception:
            return False
    return keep


@_reports_failed_reads
def get_sessions_page(
    page: int = 1,
    limit: int = 20,
    sort: str = "updatedAt",
    direction: str = "desc",
    agent: str = "",
    workspace: str = "",
    search: str = "",
    findings: str = "",
    min_risk: int = 0,
    since_hours: int = 0,
    include_mcp_handshakes: bool = False,
) -> Dict[str, Any]:
    """Return a paginated list of sessions across all registered workspaces.

    Filters apply before paging: ``agent`` and ``workspace`` match exactly,
    ``search`` is a substring of the session id or of any prompt in it,
    ``findings`` is ``with`` or ``clean``, ``min_risk`` is a floor on the risk score and ``since_hours``
    keeps sessions active within that window. Idle MCP gateway connect-only
    handshakes are excluded unless ``include_mcp_handshakes`` is True; their
    count is returned as ``hiddenMcpHandshakes`` so the UI can offer a toggle.
    ``facets`` lists the agents and workspaces of the unfiltered set so a
    picker can offer every value.
    """
    sort_col = _VALID_SESSION_SORTS.get(sort, "updated_at")
    reverse = direction.lower() != "asc"
    workspaces = _state_query_workspaces()
    rows: List[Dict[str, Any]] = []

    for ws in workspaces:
        db_path = get_db_path(ws)
        conn = _connect_ro(db_path)
        if conn is None:
            _read_failed(db_path)
            continue
        try:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(sessions)")}
            name_col = "s.agent_name" if "agent_name" in cols else "s.agent"
            for row in conn.execute(
                f"SELECT s.session_id, s.agent, {name_col} as agent_name, s.source, s.risk_score, s.findings_count, "  # nosec B608
                f"s.started_at, s.updated_at, s.workspace_path, "
                f"CASE WHEN {_MCP_HANDSHAKE_SESSION_SQL} THEN 1 ELSE 0 END AS is_mcp_handshake "
                f"FROM sessions s"
            ):
                workspace_path = row["workspace_path"] or str(ws)
                rows.append({
                    "sessionId": row["session_id"] or "",
                    "agent": row["agent"] or "unknown",
                    "agentName": row["agent_name"] or row["agent"] or "unknown",
                    "source": row["source"] or "agent",
                    "riskScore": row["risk_score"] or 0,
                    "findingsCount": row["findings_count"] or 0,
                    "startedAt": _relative_time_store(row["started_at"]) if row["started_at"] else "",
                    "startedAtAbs": _absolute_time_store(row["started_at"] or ""),
                    "updatedAt": _relative_time_store(row["updated_at"]) if row["updated_at"] else "",
                    "updatedAtAbs": _absolute_time_store(row["updated_at"] or ""),
                    "_sortRaw": row[sort_col] or (0 if sort_col in _NUMERIC_SESSION_SORTS else ""),
                    "_updatedRaw": row["updated_at"] or "",
                    "isMcpHandshake": bool(row["is_mcp_handshake"]),
                    "workspace": workspace_path,
                    "workspaceName": Path(workspace_path).name if workspace_path else "",
                })
        except Exception as exc:
            _read_failed(db_path, exc)
        finally:
            conn.close()

    facets = {
        "agents": sorted({r["agent"] for r in rows}),
        "workspaces": sorted(
            {(r["workspace"], r["workspaceName"]) for r in rows}, key=lambda w: (w[1].lower(), w[0])
        ),
    }
    facets["workspaces"] = [{"path": p, "name": n} for p, n in facets["workspaces"]]

    _active_since = _since_filter(since_hours)

    needle = (search or "").strip().lower()
    rows = [
        r for r in rows
        if (not agent or agent in (r["agent"], r["agentName"]))
        and (not workspace or r["workspace"] == workspace)
        and (findings != "with" or r["findingsCount"] > 0)
        and (findings != "clean" or r["findingsCount"] == 0)
        and (not min_risk or r["riskScore"] >= min_risk)
        and _active_since(r["_updatedRaw"])
    ]

    if needle:
        # Search the id or anything the session was asked; people remember
        # "fix the login bug", not a uuid.
        hits = _sessions_with_prompt(needle, workspaces)
        rows = [r for r in rows if needle in r["sessionId"].lower() or r["sessionId"] in hits]

    hidden_mcp_handshakes = sum(1 for r in rows if r["isMcpHandshake"])
    if not include_mcp_handshakes:
        rows = [r for r in rows if not r["isMcpHandshake"]]

    rows.sort(key=lambda x: x["_sortRaw"], reverse=reverse)
    total = len(rows)
    findings_total = sum(r["findingsCount"] for r in rows)
    limit = max(1, min(limit, 200))
    pages = max(1, (total + limit - 1) // limit)
    page = max(1, min(page, pages))
    offset = (page - 1) * limit
    items = rows[offset: offset + limit]
    for r in items:
        r.pop("_sortRaw", None)
        r.pop("_updatedRaw", None)
    titles = _first_prompts([r["sessionId"] for r in items], workspaces)
    for r in items:
        r["title"] = titles.get(r["sessionId"], "")

    return {
        "items": items,
        "total": total,
        "page": page,
        "pages": pages,
        "limit": limit,
        "facets": facets,
        "findingsTotal": findings_total,
        "hiddenMcpHandshakes": hidden_mcp_handshakes,
    }


def _sessions_with_prompt(needle: str, workspaces: List[Path]) -> set:
    """Session ids with any prompt containing ``needle`` (lowercased), not
    just the first one: people search for something they asked mid-session."""
    out: set = set()
    for ws in workspaces:
        conn = _connect_ro(get_db_path(ws))
        if conn is None:
            _read_failed(get_db_path(ws))
            continue
        try:
            out.update(sid for (sid,) in conn.execute(
                "SELECT DISTINCT session_id FROM events WHERE type = 'prompt' "
                "AND instr(lower(content_text), ?) > 0",
                (needle,),
            ))
        except sqlite3.Error as exc:
            _read_failed(get_db_path(ws), exc)
        finally:
            conn.close()
    return out


def _first_prompts(session_ids: List[str], workspaces: List[Path]) -> Dict[str, str]:
    """What each session was started to do: its first real prompt, one line.
    A person recognises "fix the login bug" where a session id says nothing.
    Slash-command wrappers and pasted tags are skipped."""
    from prismor.runtime.attribution import prompt_label
    want, out = set(session_ids), {}
    for ws in workspaces:
        if not want:
            break
        conn = _connect_ro(get_db_path(ws))
        if conn is None:
            continue
        try:
            for sid in list(want):
                for (text,) in conn.execute(
                    "SELECT substr(content_text, 1, 20000) FROM events WHERE session_id = ? "
                    "AND type = 'prompt' ORDER BY id LIMIT 20",
                    (sid,),
                ):
                    # A finished background task or a subagent's hand-back is
                    # a prompt row too; nobody typed it.
                    if (text or "").lstrip().startswith(("<task-notification", "<agent-message")):
                        continue
                    # An app wrapper (<system-reminder>…) can fill the first KBs;
                    # the title is what the person typed after it.
                    line = re.sub(r"<[^>]+>", " ", prompt_label(text or ""))
                    # Rows stored before patterned masking still hold raw keys.
                    line = " ".join(mask_secret_patterns(line).split())
                    if line and not line.startswith("/") and not line.lower().startswith(("caveat:", "clear")):
                        out[sid] = line[:140]
                        want.discard(sid)
                        break
        except sqlite3.Error:
            pass
        finally:
            conn.close()
    return out


# What each event row called, by row id: ("mcp"|"skill"|"tool"|"", name), or
# None for a row that names no MCP server or skill. Finding out means reading and
# parsing its JSON, but a stored row never changes and AUTOINCREMENT never
# reuses an id, so each row is read once per dashboard run (event_facts.calls).
_MCP_ROWS = 20000


@_reports_failed_reads
def get_top_mcp_and_skills(hours: int = 24) -> Dict[str, Any]:
    """The busiest MCP servers and skills. Reads the newest ``_MCP_ROWS``
    calls in the window; ``capped`` says when that left some out."""
    from prismor.runtime.event_facts import facts_for
    acc: Dict[Tuple[str, str], Dict[str, Any]] = {}
    matched = 0
    for ws in _state_query_workspaces():
        db_path = get_db_path(ws)
        conn = _connect_ro(db_path)
        if conn is None:
            _read_failed(db_path)
            continue
        seen = facts_for(db_path).calls
        try:
            ids = [r[0] for r in conn.execute(
                "SELECT id FROM events WHERE type != 'supply_chain' "
                "AND ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) ORDER BY ts DESC", (f"-{hours} hours",))]
            # findings.event_index is the event's position in its whole session.
            blocked = {r[0] for r in conn.execute(
                f"""
                WITH stopped AS (
                    SELECT f.session_id, f.event_index FROM findings f
                    WHERE {_ENFORCED_SQL} AND f.event_index IS NOT NULL
                ), numbered AS (
                    SELECT id, session_id, ROW_NUMBER() OVER (PARTITION BY session_id ORDER BY id) - 1 AS rn
                    FROM events WHERE session_id IN (SELECT session_id FROM stopped)
                )
                SELECT n.id FROM numbered n
                WHERE (n.session_id, n.rn) IN (SELECT session_id, event_index FROM stopped)
                """)}  # _ENFORCED_SQL is a module constant  # nosec B608
            for at in range(0, len(ids), 500):
                if matched >= _MCP_ROWS:
                    break
                chunk = ids[at:at + 500]
                new = [i for i in chunk if i not in seen]
                if new:
                    found = {r[0]: r[1] for r in conn.execute(
                        "SELECT id, raw_json FROM events WHERE id IN (" + ",".join("?" * len(new)) + ") "  # nosec B608
                        "AND (instr(raw_json, 'mcp__') > 0 OR instr(raw_json, 'mcp_server') > 0 "
                        "OR instr(raw_json, '\"Skill\"') > 0)", new)}
                    for i in new:
                        info = _extract_mcp_or_tool(found[i]) if i in found else None
                        seen[i] = (info["kind"], info["name"]) if info else ("", "") if i in found else None
                for i in chunk:
                    call = seen.get(i)
                    if call is None or matched >= _MCP_ROWS:
                        continue
                    matched += 1
                    if call[0] in ("mcp", "skill"):
                        row = acc.setdefault(call, {"name": call[1], "type": call[0], "calls": 0, "blocked": 0})
                        row["calls"] += 1
                        row["blocked"] += i in blocked
        except Exception as exc:
            _read_failed(db_path, exc)
        finally:
            conn.close()
    # MCP first (typically higher signal), then skills.
    items = sorted(acc.values(), key=lambda x: (x["type"] != "mcp", -x["calls"]))[:15]
    return {"items": items, "capped": matched >= _MCP_ROWS}


def get_mcp_usage(hours: int = 24 * 7) -> Dict[str, Dict[str, Any]]:
    """Per-MCP-server usage over the window: calls, blocked calls, distinct
    sessions, last call, and the same per tool. Keyed by server name as the
    agent saw it (``mcp__<server>__<tool>``)."""
    usage: Dict[str, Dict[str, Any]] = {}
    for ws in _state_query_workspaces():
        conn = _connect_ro(get_db_path(ws))
        if conn is None:
            continue
        try:
            for row in conn.execute(
                """
                SELECT e.raw_json, e.ts, e.session_id, f.finding_id IS NOT NULL as blocked
                FROM events e
                LEFT JOIN findings f ON f.session_id = e.session_id
                                    AND f.event_index = (
                                      SELECT COUNT(*) FROM events e2
                                      WHERE e2.session_id = e.session_id AND e2.id < e.id
                                    )
                WHERE e.type != 'supply_chain' AND e.ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                LIMIT 20000
                """,
                (f"-{hours} hours",),
            ):
                info = _extract_mcp_or_tool(row["raw_json"] or "")
                if not info or info["kind"] != "mcp":
                    continue
                tool = ""
                try:
                    meta = (json.loads(row["raw_json"]).get("metadata") or {})
                    tn = str(meta.get("tool_name") or "")
                    if tn.startswith("mcp__") and "__" in tn[5:]:
                        tool = tn[5:].split("__", 1)[1]
                except Exception:
                    tool = ""
                srv = usage.setdefault(info["name"], {
                    "calls": 0, "blocked": 0, "sessions": set(), "last_ts": "", "tools": {}})
                srv["calls"] += 1
                srv["blocked"] += 1 if row["blocked"] else 0
                srv["sessions"].add(row["session_id"])
                ts = row["ts"] or ""
                if ts > srv["last_ts"]:
                    srv["last_ts"] = ts
                if tool:
                    t = srv["tools"].setdefault(tool, {"calls": 0, "blocked": 0, "last_ts": ""})
                    t["calls"] += 1
                    t["blocked"] += 1 if row["blocked"] else 0
                    if ts > t["last_ts"]:
                        t["last_ts"] = ts
        except Exception:
            pass
        finally:
            conn.close()
    for srv in usage.values():
        srv["sessions"] = len(srv["sessions"])
        srv["last"] = _relative_time_store(srv["last_ts"]) if srv["last_ts"] else ""
        srv["lastAbs"] = _absolute_time_store(srv["last_ts"]) if srv["last_ts"] else ""
        for t in srv["tools"].values():
            t["last"] = _relative_time_store(t["last_ts"]) if t["last_ts"] else ""
    return usage


# ── Network calls: every destination a recorded session reached ──────────────
#
# `extract_destinations` is the same extractor the egress rule screens with, so
# this table and that verdict can never disagree about what a call was aimed at.
# The finding join is narrowed to network decisions: an event can carry a
# finding about something else entirely (a secret in the command, say), and
# counting that as a blocked network call would overstate the number.
#
# `findings.event_index` is an event's position in its WHOLE session, so the
# numbering must not be windowed: filtering by ts first restarts it at 0 and
# silently joins a session's findings onto the wrong events whenever that
# session began before the cutoff.
_NET_VERDICT_SQL = """
WITH decided AS (
    SELECT session_id, event_index, enrichment_json FROM findings
    WHERE event_index IS NOT NULL
      AND (category = 'network_isolation' OR enrichment_json LIKE '%egressHost%')
), numbered AS (
    SELECT id, session_id, ROW_NUMBER() OVER (PARTITION BY session_id ORDER BY id) - 1 AS rn
    FROM events WHERE session_id IN (SELECT session_id FROM decided)
)
SELECT n.id, d.enrichment_json FROM numbered n
JOIN decided d ON d.session_id = n.session_id AND d.event_index = n.rn
"""


@_reports_failed_reads
def get_network_calls(hours: int = 24 * 7, limit: int = 50) -> Dict[str, Any]:
    """Destinations the recorded sessions reached, busiest first.

    ``private`` marks loopback / RFC1918 / link-local hosts, so the dashboard
    can lead with real egress and keep a local dev server from topping the
    table. ``blocked`` counts calls a network rule actually stopped; ``warned``
    counts ones it only flagged.
    """
    from datetime import datetime, timedelta, timezone

    from prismor.runtime.event_facts import network_calls

    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    hosts: Dict[str, Dict[str, Any]] = {}
    total = 0

    for workspace in _state_query_workspaces():
        db_path = get_db_path(workspace)
        conn = _connect_ro(db_path)
        if conn is None:
            _read_failed(db_path)
            continue
        try:
            agents = {r["session_id"]: (r["agent"] or "unknown")
                      for r in conn.execute("SELECT session_id, agent FROM sessions")}
            verdicts: Dict[int, str] = {}
            for event_id, enrichment in conn.execute(_NET_VERDICT_SQL):
                try:
                    stopped = not enrichment or _enforced(json.loads(enrichment))
                except ValueError:
                    stopped = True
                if stopped or event_id not in verdicts:
                    verdicts[event_id] = "blocked" if stopped else "warned"
            for event_id, session, ts, destinations in network_calls(db_path, conn, cutoff, 40000):
                verdict = verdicts.get(event_id, "")
                for host, private in destinations:
                    entry = hosts.get(host)
                    if entry is None:
                        entry = hosts[host] = {
                            "host": host, "calls": 0, "blocked": 0, "warned": 0,
                            "sessions": set(), "agents": set(), "lastTs": ts,
                            "private": private,
                        }
                    total += 1
                    entry["calls"] += 1
                    if verdict:
                        entry[verdict] += 1
                    entry["sessions"].add(session)
                    entry["agents"].add(agents.get(session, "unknown"))
                    entry["lastTs"] = max(entry["lastTs"] or ts, ts)
        except Exception as exc:
            _read_failed(db_path, exc)
        finally:
            conn.close()

    out = sorted(hosts.values(), key=lambda h: (-h["calls"], h["host"]))[:limit]
    for entry in out:
        entry["sessions"] = len(entry["sessions"])
        entry["agents"] = sorted(entry["agents"])
        entry["last"] = _relative_time_store(entry["lastTs"]) if entry["lastTs"] else ""
    return {"hosts": out, "hours": hours, "calls": total,
            "hostCount": len(hosts), "externalCount": sum(1 for h in hosts.values() if not h["private"])}

# ── External dependencies: what an agent reached outside itself for ──────────
#
# Four parts, all recoverable from the event store so the view spans every
# session on the machine rather than the last few an agent config remembers:
#   secret   a service a cloaked credential opened (never which one)
#   mcp      an MCP server, and the tool called on it
#   skill    a skill the agent loaded
#   package  a supply-chain install
#
# One row per (part, name, target, session) is the grain the dashboard needs:
# grouping it by dependency, session, agent or project is then a client-side
# sum, so the same payload answers all four views.

_SECRET_RE = re.compile(r"@@SECRET:([A-Za-z0-9_-]+)@@")
_PKG_NAME_RE = re.compile(r"^(?:@[a-z0-9._-]+/)?[A-Za-z][A-Za-z0-9._-]{1,100}$")

# Narrow the scan in SQL: a dependency always leaves one of these marks, and
# the alternative is a json.loads() of every tool call ever recorded.
# Pinned to the ts index: left to itself SQLite walks the id
# order for the ORDER BY and reads the whole table (8s vs 1.6s on a 3GB store).
_DEP_SQL = """
    SELECT session_id, ts, raw_json, command_text, url_text
    FROM events e INDEXED BY idx_events_ts
    WHERE ts >= ? AND {one_row_per_call} AND (
        raw_json LIKE '%mcp__%' OR raw_json LIKE '%"Skill"%'
        OR command_text LIKE '%@@SECRET:%' OR url_text LIKE '%@@SECRET:%'
        OR command_text LIKE '%install%' OR command_text LIKE '%add %'
        OR command_text LIKE '% get %'
        OR command_text LIKE '%npm i%' OR command_text LIKE '%npm up%'
        OR command_text LIKE '%yarn up%' OR command_text LIKE '%bun %')
    ORDER BY id DESC
    LIMIT 40000
""".replace("{one_row_per_call}", _ONE_ROW_PER_CALL_SQL)  # constant splice  # nosec B608


def _installed_packages(command: str) -> List[Tuple[str, str, str]]:
    """``(ecosystem, name, version)`` for every registry install in a shell
    command. Reuses the parser the supply-chain rule gates installs with, so
    this view and that verdict always agree on what counts as an install.
    A tool run once (`npx jest`) is left out: it may be the project's own copy."""
    try:
        from prismor.runtime.policy_engine import _iter_install_argvs
        from supplychain.ecosystems.detector import detect_install
    except Exception:
        return []
    out: List[Tuple[str, str, str]] = []
    for argv in _iter_install_argvs(command)[:12]:
        try:
            event = detect_install(argv)
        except Exception:
            continue
        for spec in (event.packages if event and not event.run_once else []):
            # A redirection or a log path parses as an argument; only a
            # registry name with a plausible shape is a dependency.
            if spec.source == "registry" and _PKG_NAME_RE.match(spec.name):
                out.append((event.ecosystem, spec.name, spec.version))
    return out


# Shell plumbing that can precede the command which actually reached the
# service, so none of these is ever the answer to "connected to what".
_SHELL_PLUMBING = frozenset({
    "cd", "then", "do", "if", "while", "echo", "printf", "time", "env",
    "set", "unset", "export", "source", ".", "command", "builtin",
    "sudo", "exec", "eval", "nohup", "xargs",
})


def _service_of(command: str, hosts: List[str]) -> List[str]:
    """What a secret connected to: the hosts named in the command, or failing
    that the binary it ran (`stripe`, `psql`, `gh` — a service with no URL)."""
    if hosts:
        return hosts
    for token in command.split():
        # Skip env assignments and flags; a shell continuation or quote is not
        # part of the name, so keep only what can spell a binary.
        if "=" in token or token.startswith("-"):
            continue
        binary = re.sub(r"[^A-Za-z0-9._-]", "", token.rsplit("/", 1)[-1])[:40]
        # `cd /app && stripe ...` names stripe, not cd: plumbing is what runs on
        # the way to the command that actually reached the service.
        if binary and binary not in _SHELL_PLUMBING:
            return [binary]
    return ["(local)"]


@_reports_failed_reads
def get_dependency_usage(hours: int = 24 * 30, limit: int = 5000) -> Dict[str, Any]:
    """Every external dependency an agent used in the window, one row per
    (part, name, target, session). See the block comment above for the grain."""
    from datetime import datetime, timedelta, timezone

    from prismor.runtime.extensions import _hosts  # lazy: extensions imports store

    # The cutoff is built here, not by SQLite's datetime(), which renders
    # "2026-10-02 03:18:32" while events store "2026-10-02T03:18:32+00:00".
    # Those compare lexically, and 'T' > ' ', so a SQLite-rendered cutoff
    # admits every event from its own calendar day whatever the hour.
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()

    registered: Set[str] = set()
    try:
        from prismor.runtime.cloaking.secrets_store import list_secrets
        registered = {str(s.get("name")) for s in list_secrets()}
    except Exception:
        pass

    rows: Dict[Tuple[str, str, str, str], Dict[str, Any]] = {}

    def add(part: str, name: str, target: str, session: str,
            who: Tuple[str, str], ts: str, note: str = "") -> None:
        row = rows.get((part, name, target, session))
        if row is None:
            row = rows[(part, name, target, session)] = {
                "part": part, "name": name, "target": target, "session": session,
                "agent": who[0] or "unknown", "workspace": who[1],
                "calls": 0, "firstTs": ts, "lastTs": ts, "note": note,
            }
        row["calls"] += 1
        if ts:
            row["firstTs"] = min(row["firstTs"] or ts, ts)
            row["lastTs"] = max(row["lastTs"] or ts, ts)
        if note and not row["note"]:
            row["note"] = note

    for workspace in _state_query_workspaces():
        conn = _connect_ro(get_db_path(workspace))
        if conn is None:
            _read_failed(get_db_path(workspace))
            continue
        try:
            who_by_session = {
                r["session_id"]: (r["agent"] or "", r["workspace_path"] or str(workspace))
                for r in conn.execute("SELECT session_id, agent, workspace_path FROM sessions")
            }
            for row in conn.execute(_DEP_SQL, (cutoff,)):
                session, ts = row["session_id"], row["ts"] or ""
                who = who_by_session.get(session, ("", str(workspace)))
                raw = row["raw_json"] or ""

                info = _extract_mcp_or_tool(raw)
                if info and info["kind"] in ("mcp", "skill"):
                    tool = ""
                    if info["kind"] == "mcp":
                        try:
                            name = str((json.loads(raw).get("metadata") or {}).get("tool_name") or "")
                            if name.startswith("mcp__") and "__" in name[5:]:
                                tool = name[5:].split("__", 1)[1]
                        except Exception:
                            tool = ""
                    add(info["kind"], info["name"], tool, session, who, ts)

                text = " ".join(filter(None, (row["command_text"], row["url_text"])))
                if not text:
                    continue
                placeholders = set(_SECRET_RE.findall(text))
                if placeholders:
                    # Which credential it was does not belong in a usage view, so
                    # the service is the row and the placeholder name is dropped
                    # here: this answers "a cloaked secret opened what", nothing
                    # more. A name with no vault entry is still worth saying --
                    # unresolvable means the decloak hook denied that call -- and
                    # saying so needs no name.
                    note = "" if placeholders <= registered else "placeholder not in vault"
                    for service in _service_of(text, _hosts(text)):
                        add("secret", service, "", session, who, ts, note)
                if "install" in text or " add " in text or " get " in text:
                    for ecosystem, package, version in _installed_packages(text):
                        add("package", package, ecosystem, session, who, ts, version)

            # Installs the supply-chain CLI gated carry a verdict the shell
            # text cannot show, so they are merged in rather than re-parsed.
            for row in conn.execute(
                "SELECT ts, ecosystem, package_name, package_version, verdict, session_id "
                "FROM supply_chain_events WHERE ts >= ?",
                (cutoff,),
            ):
                session = row["session_id"] or ""
                add("package", row["package_name"] or "?", row["ecosystem"] or "unknown",
                    session, who_by_session.get(session, ("", str(workspace))), row["ts"] or "",
                    " ".join(filter(None, (row["package_version"], row["verdict"]))))
        except Exception as exc:
            _read_failed(get_db_path(workspace), exc)
        finally:
            conn.close()

    out = sorted(rows.values(), key=lambda r: r["lastTs"] or "", reverse=True)
    for row in out[:limit]:
        row["last"] = _relative_time_store(row["lastTs"]) if row["lastTs"] else ""
    return {"rows": out[:limit], "hours": hours, "truncated": len(out) > limit}


@_reports_failed_reads
def get_findings_page(
    page: int = 1,
    limit: int = 25,
    agent: str = "",
    severity: str = "",
    category: str = "",
    search: str = "",
    since_hours: int = 0,
) -> Dict[str, Any]:
    """Return a paginated, filtered list of findings across all registered workspaces,
    limited to the last ``since_hours`` when set (the dashboard's time window)."""
    severity_filter = severity.lower() if severity else ""
    # The name itself too: a rule can store a dashboard category as its own.
    raw_cats = [*_REVERSE_CATEGORY_MAP.get(category, []), category] if category else []
    workspaces = _state_query_workspaces()
    rows: List[Dict[str, Any]] = []

    for ws in workspaces:
        db_path = get_db_path(ws)
        conn = _connect_ro(db_path)
        if conn is None:
            _read_failed(db_path)
            continue
        try:
            where_clauses: List[str] = []
            params: List[Any] = []
            if severity_filter:
                where_clauses.append("LOWER(f.severity) = ?")
                params.append(severity_filter)
            if raw_cats:
                placeholders = ",".join("?" * len(raw_cats))
                where_clauses.append(f"f.category IN ({placeholders})")
                params.extend(raw_cats)
            if agent:
                where_clauses.append("s.agent = ?")
                params.append(agent)
            if search:
                where_clauses.append("(LOWER(f.title) LIKE ? OR LOWER(COALESCE(f.evidence,'')) LIKE ?)")
                params.extend([f"%{search.lower()}%"] * 2)
            if since_hours and since_hours > 0:
                # A session is updated at or after each of its findings, so this
                # narrows the scan without dropping anything the exact filter keeps.
                where_clauses.append("s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)")
                params.append(f"-{int(since_hours)} hours")
            where = ("WHERE " + " AND ".join(where_clauses)) if where_clauses else ""
            # The triggering event for a finding is identified by event_index
            # (its 0-based position in the session's event list). SQLite does
            # not support correlating an outer column inside a subquery's
            # OFFSET clause, so number each session's events with
            # ROW_NUMBER() and join on equality -- see PrismorSec/prismor#129.
            # Only ids are numbered (a covering index answers it) and only the
            # trigger's timestamp is read here: event rows carry the raw hook
            # payload, so reading them all made this take ~30 s on a 500 MB
            # store. The page's own rows get their trigger detail below.
            for row in conn.execute(
                f"""
                WITH numbered AS (
                    SELECT id, session_id, ROW_NUMBER() OVER (
                        PARTITION BY session_id ORDER BY id
                    ) - 1 AS rn
                    FROM events
                    WHERE session_id IN (SELECT session_id FROM findings)
                )
                SELECT f.finding_id, f.session_id, f.title, f.category,
                       f.severity, substr(f.evidence, 1, 800) as evidence, s.agent,
                       n.id            as trig_id,
                       te.ts           as trig_ts,
                       s.updated_at    as session_updated
                FROM findings f
                JOIN sessions s ON s.session_id = f.session_id
                LEFT JOIN numbered n
                    ON n.session_id = f.session_id
                    AND n.rn = COALESCE(f.event_index, 0)
                LEFT JOIN events te ON te.id = n.id
                {where}
                ORDER BY COALESCE(te.ts, s.updated_at) DESC
                LIMIT 20000
                """,  # nosec B608
                params,
            ):
                ts_raw = row["trig_ts"] or row["session_updated"] or ""
                rows.append({
                    "id": (row["finding_id"] or "")[:20],
                    "sessionId": row["session_id"] or "",
                    "title": row["title"] or "Unknown",
                    "category": _dash_category(row["category"]),
                    "severity": (row["severity"] or "low").lower(),
                    "evidence": row["evidence"] or "",
                    "agent": row["agent"] or "unknown",
                    "ts": _relative_time_store(ts_raw) if ts_raw else "",
                    "tsAbs": _absolute_time_store(ts_raw),
                    "_tsRaw": ts_raw,
                    "_db": db_path,
                    "_trigId": row["trig_id"],
                })
        except Exception as exc:
            _read_failed(db_path, exc)
        finally:
            conn.close()

    keep = _since_filter(since_hours)
    rows = [r for r in rows if keep(r["_tsRaw"])]
    rows.sort(key=lambda x: x["_tsRaw"] or "", reverse=True)
    all_agents = sorted({r["agent"] for r in rows})
    all_cats = sorted({r["category"] for r in rows})
    total = len(rows)
    limit = max(1, min(limit, 200))
    pages = max(1, (total + limit - 1) // limit)
    page = max(1, min(page, pages))
    offset = (page - 1) * limit
    items = rows[offset: offset + limit]
    # Trigger detail for this page only, one lookup by id per store.
    by_db: Dict[Any, List[Dict[str, Any]]] = {}
    for r in items:
        by_db.setdefault(r["_db"], []).append(r)
    for db_path, page_rows in by_db.items():
        ids = [r["_trigId"] for r in page_rows if r["_trigId"] is not None]
        found: Dict[int, Any] = {}
        conn = _connect_ro(db_path) if ids else None
        if conn is not None:
            try:
                for ev in conn.execute(
                    "SELECT id, type, agent_event, command_text, path_text, url_text, content_text "
                    f"FROM events WHERE id IN ({','.join('?' * len(ids))})",  # nosec B608
                    ids,
                ):
                    found[ev["id"]] = ev
            except Exception as exc:
                _read_failed(db_path, exc)
            finally:
                conn.close()
        for r in page_rows:
            ev = found.get(r["_trigId"])
            detail = (ev["command_text"] or ev["path_text"] or ev["url_text"] or ev["content_text"] or "") if ev else ""
            r["trigger"] = {"kind": ((ev["type"] or "").strip() or ev["agent_event"] or "") if ev else "",
                            "detail": detail[:1200]}
    for r in rows:
        for k in ("_tsRaw", "_db", "_trigId"):
            r.pop(k, None)

    return {
        "items": items, "total": total, "page": page, "pages": pages, "limit": limit,
        "agents": all_agents, "categories": all_cats,
    }


_HOOK_TIMINGS_DDL = (
    "CREATE TABLE IF NOT EXISTS hook_timings ("
    "session_id TEXT NOT NULL, ts TEXT NOT NULL, hook_event TEXT, hook_ms INTEGER, "
    "agent TEXT, detail_json TEXT, "
    "PRIMARY KEY (session_id, ts))"
)
_HOOK_TIMINGS_MIGRATED: Set[Path] = set()


def record_hook_timing(workspace: Path, session_id: str, ts: str, hook_event: str, hook_ms: int,
                       agent: str = "", detail: Optional[Dict[str, Any]] = None,
                       timeout: float = 2.0) -> None:
    """How long one hook process took, keyed to the event it screened.

    ``detail`` is prismor.runtime.perf.snapshot(): per-stage ms, per-rule
    counters and degradations (#494).

    Kept out of events.raw_json on purpose: every snapshot rewrites the events
    table from the session JSONL, and that JSONL line is appended before policy
    runs, so nothing in it can hold the total. Best-effort: a failure here must
    never surface in the agent's hook output.
    """
    if not session_id or not ts:
        return
    db_path = get_db_path(workspace)
    try:
        conn = sqlite3.connect(db_path, timeout=timeout)
        try:
            conn.execute(_HOOK_TIMINGS_DDL)
            if db_path not in _HOOK_TIMINGS_MIGRATED:
                for col in ("agent", "detail_json"):  # tables created before #494
                    try:
                        conn.execute(f"ALTER TABLE hook_timings ADD COLUMN {col} TEXT")  # constant identifiers  # nosec B608
                    except sqlite3.OperationalError:
                        pass
                _HOOK_TIMINGS_MIGRATED.add(db_path)
            conn.execute(
                "INSERT OR REPLACE INTO hook_timings (session_id, ts, hook_event, hook_ms, agent, detail_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, ts, hook_event or "", int(hook_ms), agent or "",
                 json.dumps(detail) if detail else None),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


def get_hook_perf(limit: int = 500) -> Dict[str, Any]:
    """Latency summary of the last ``limit`` hook calls per workspace (#494).

    p50/p95 by agent and event, the slowest stages and rules by total time,
    rules that raised, and how many calls ran degraded.
    """
    calls: List[tuple] = []
    for ws in _state_query_workspaces():
        conn = _connect_ro(get_db_path(ws))
        if conn is None:
            continue
        try:
            calls.extend(conn.execute(
                "SELECT agent, hook_event, hook_ms, detail_json FROM hook_timings "
                "WHERE hook_ms IS NOT NULL ORDER BY rowid DESC LIMIT ?", (limit,)))
        except sqlite3.OperationalError:
            pass  # no table, or one from before the agent/detail columns
        finally:
            conn.close()

    def pct(xs: List[int], q: float) -> int:
        xs = sorted(xs)
        return xs[min(len(xs) - 1, int(q * len(xs)))]

    groups: Dict[tuple, List[int]] = {}
    stages: Dict[str, List[float]] = {}
    rules: Dict[str, List[float]] = {}
    degraded = 0
    for agent, event, ms, raw in calls:
        groups.setdefault((agent or "?", event or "?"), []).append(int(ms))
        try:
            d = json.loads(raw) if raw else {}
        except ValueError:
            d = {}
        for name, v in (d.get("stages") or {}).items():
            stages.setdefault(name, []).append(float(v))
        for rid, c in (d.get("rules") or {}).items():
            acc = rules.setdefault(rid, [0, 0, 0.0, 0])
            for i in range(4):
                acc[i] += c[i]
        degraded += bool(d.get("degraded"))
    return {
        "calls": len(calls),
        "degraded": degraded,
        "byAgentEvent": [
            {"agent": a, "event": e, "calls": len(xs), "p50": pct(xs, 0.5), "p95": pct(xs, 0.95)}
            for (a, e), xs in sorted(groups.items())
        ],
        "slowestStages": sorted(
            ({"stage": k, "totalMs": round(sum(v), 1), "p95": round(pct(v, 0.95), 1)} for k, v in stages.items()),
            key=lambda r: -r["totalMs"])[:5],
        "slowestRules": sorted(
            ({"rule": k, "evals": int(c[0]), "matches": int(c[1]), "totalMs": round(c[2], 1), "errors": int(c[3])}
             for k, c in rules.items()), key=lambda r: -r["totalMs"])[:5],
        "ruleErrors": sorted(k for k, c in rules.items() if c[3]),
    }


def _hook_timings(conn, session_id: str = "", limit: int = 5000) -> Dict[tuple, Dict[str, Any]]:
    """(session_id, ts) -> {hookEvent, hookMs}; {} on a DB written before the table existed."""
    try:
        if session_id:
            rows = conn.execute(
                "SELECT session_id, ts, hook_event, hook_ms FROM hook_timings WHERE session_id = ?",
                (session_id,),
            )
        else:
            rows = conn.execute(
                "SELECT session_id, ts, hook_event, hook_ms FROM hook_timings ORDER BY rowid DESC LIMIT ?",
                (limit,),
            )
        return {(r[0], r[1]): {"hookEvent": r[2] or "", "hookMs": r[3]} for r in rows}
    except sqlite3.OperationalError:
        return {}


@_reports_failed_reads
def get_events_page(
    page: int = 1,
    limit: int = 30,
    verdict: str = "",
    agent: str = "",
    since_hours: int = 0,
    rule: str = "",
) -> Dict[str, Any]:
    """Return a paginated, filtered list of events across all registered workspaces,
    limited to the last ``since_hours`` when set. ``rule`` narrows to events whose
    ``policy.ruleId`` matches; ``rules`` lists the rule ids (with counts) among the
    verdict-filtered events, for the dashboard's rule dropdown."""
    workspaces = _state_query_workspaces()
    rows: List[Dict[str, Any]] = []
    limit = max(1, min(limit, 200))
    page = max(1, page)

    for ws in workspaces:
        db_path = get_db_path(ws)
        conn = _connect_ro(db_path)
        if conn is None:
            _read_failed(db_path)
            continue
        try:
            timings = _hook_timings(conn)
            scoped_rules: Dict[Tuple[str, str], Any] = {}  # one file read per session, not per event
            agent_where = ""
            event_where_clauses: List[str] = []
            params: List[Any] = []
            if agent:
                by_agent = "session_id IN (SELECT session_id FROM sessions WHERE agent = ?)"
                agent_where = f"WHERE {by_agent}"
                event_where_clauses.append(by_agent)
                params += [agent, agent]
            if since_hours and since_hours > 0:
                # Pad by 24 h in SQL so non-UTC ISO-8601 offsets are never
                # dropped early; _since_filter() below enforces the exact cutoff.
                event_where_clauses.append("ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)")
                params.append(f"-{int(since_hours) + 24} hours")
            event_where = ("WHERE " + " AND ".join(event_where_clauses)) if event_where_clauses else ""
            # verdict/severity must reflect THIS event, not the session as a
            # whole — the previous `s.findings_count > 0` check plus an
            # unscoped `LEFT JOIN findings ON session_id` marked every event
            # in a flagged session as "blocked", including ones that were
            # actually allowed. Number events across each full session before
            # time-window filtering so findings.event_index still lines up, and
            # avoid page-dependent pre-slicing so agent filters and totals stay
            # accurate across pages — see PrismorSec/prismor#130 and #1290.
            # Only ids are numbered (a covering index answers it), and event rows
            # are read for the newest 20000 alone: they carry the raw hook payload,
            # and numbering whole rows took ~14 s on a 5.5 GB store.
            for row in conn.execute(
                f"""
                WITH numbered AS (
                    SELECT id, ROW_NUMBER() OVER (
                        PARTITION BY session_id ORDER BY id
                    ) - 1 AS rn
                    FROM events
                    {agent_where}
                ),
                recent AS (
                    SELECT id
                    FROM events
                    {event_where}
                    ORDER BY ts DESC, id DESC
                    LIMIT 20000
                )
                SELECT e.id as event_id, e.ts, e.session_id, s.agent, s.workspace_path,
                       n.rn as event_index,
                       e.type as action_type,
                       e.command_text, e.path_text, e.url_text, e.raw_json,
                       f.finding_id, f.severity, f.category, f.title,
                       f.evidence, f.enrichment_json,
                       CASE WHEN f.finding_id IS NOT NULL THEN 'blocked' ELSE 'allowed' END as verdict
                FROM recent r
                CROSS JOIN events e ON e.id = r.id
                JOIN numbered n ON n.id = e.id
                JOIN sessions s ON s.session_id = e.session_id
                LEFT JOIN findings f ON f.session_id = e.session_id AND f.event_index = n.rn
                ORDER BY e.ts DESC, e.id DESC
                """,  # nosec B608
                params,
            ):
                action_parts = []
                if row["action_type"]:
                    action_parts.append(row["action_type"])
                detail = row["command_text"] or row["path_text"] or row["url_text"] or ""
                tool_tag = ""
                raw_json = row["raw_json"] or ""
                raw = {}
                if raw_json:
                    try:
                        raw = json.loads(raw_json)
                    except Exception:
                        raw = {}
                    meta = raw.get("metadata", {}) if isinstance(raw, dict) else {}
                    tag = meta.get("tool_name")
                    if isinstance(tag, str) and tag.strip():
                        tool_tag = tag.strip()
                finding_id = row["finding_id"]
                severity = row["severity"]
                category = row["category"]
                title = row["title"]
                evidence = row["evidence"]
                enrichment = {}
                if row["enrichment_json"]:
                    try:
                        enrichment = json.loads(row["enrichment_json"])
                    except Exception:
                        enrichment = {}
                verdict_value = row["verdict"] or "allowed"
                if not finding_id and isinstance(raw, dict):
                    try:
                        from prismor.runtime.scoped_agent import load_scoped_rules, check_scoped_rules
                        key = (row["workspace_path"] or str(ws), row["session_id"] or "")
                        if key not in scoped_rules:
                            scoped_rules[key] = load_scoped_rules(Path(key[0]), key[1])
                        scoped = scoped_rules[key]
                        if scoped:
                            inferred = check_scoped_rules(scoped, raw, session_id=row["session_id"] or "")
                            if inferred:
                                finding_id = inferred.get("id") or "scoped-agent"
                                severity = inferred.get("severity") or "HIGH"
                                category = inferred.get("category") or "scoped_agent"
                                title = inferred.get("title") or "Scoped agent policy blocked this event"
                                evidence = inferred.get("evidence") or ""
                                enrichment = {
                                    "ruleId": inferred.get("ruleId"),
                                    "action": inferred.get("action"),
                                    "mode": inferred.get("mode"),
                                    "source": "inferred-scoped",
                                }
                                verdict_value = "blocked"
                    except Exception:
                        pass
                if verdict_value == "blocked" and not _enforced(enrichment):
                    verdict_value = "warned"
                if detail:
                    action_parts.append(detail[:80])
                ts_raw = row["ts"] or ""
                timing = timings.get((row["session_id"], ts_raw)) or {}
                rows.append({
                    "ts": _relative_time_store(ts_raw) if ts_raw else "",
                    "tsAbs": _absolute_time_store(ts_raw),
                    "_tsRaw": ts_raw,
                    "_eventId": row["event_id"],
                    "agent": row["agent"] or "unknown",
                    "action": ": ".join(action_parts) if action_parts else "event",
                    "toolTag": tool_tag,
                    "agentEvent": (raw.get("agent_event") if isinstance(raw, dict) else "") or "",
                    "hookMs": timing.get("hookMs"),
                    "actionType": row["action_type"] or "",
                    "verdict": verdict_value,
                    "severity": (severity or "low").lower(),
                    "sessionId": row["session_id"] or "",
                    "workspace": row["workspace_path"] or str(ws),
                    "eventIndex": row["event_index"],
                    "policy": {
                        "id": finding_id or "",
                        "ruleId": enrichment.get("ruleId") or finding_id or "",
                        "category": category or "",
                        "title": title or "",
                        "evidence": evidence or "",
                        "action": enrichment.get("action") or ("block" if verdict_value == "blocked" else ""),
                        "mode": enrichment.get("mode") or "",
                        "source": enrichment.get("source") or ("finding" if finding_id else ""),
                    },
                })
        except Exception as exc:
            _read_failed(db_path, exc)
        finally:
            conn.close()

    # Deduplicate then sort
    seen: set = set()
    deduped: List[Dict[str, Any]] = []
    for ev in rows:
        key = (ev["_tsRaw"], ev["agent"], ev["action"][:40])
        if key not in seen:
            seen.add(key)
            deduped.append(ev)
    keep = _since_filter(since_hours)
    deduped = [e for e in deduped if keep(e["_tsRaw"])]
    deduped.sort(key=lambda x: (x["_tsRaw"] or "", x.get("_eventId", 0)), reverse=True)
    if verdict == "blocked":
        deduped = [ev for ev in deduped if ev.get("verdict") == "blocked"]
    elif verdict == "warned":
        deduped = [ev for ev in deduped if ev.get("verdict") == "warned"]
    elif verdict == "allowed":
        deduped = [ev for ev in deduped if ev.get("verdict") == "allowed"]

    rule_counts: Dict[str, int] = {}
    for ev in deduped:
        rid = ev["policy"]["ruleId"]
        if rid:
            rule_counts[rid] = rule_counts.get(rid, 0) + 1
    if rule:
        deduped = [ev for ev in deduped if ev["policy"]["ruleId"] == rule]

    all_agents = sorted({ev["agent"] for ev in deduped})
    total = len(deduped)
    pages = max(1, (total + limit - 1) // limit)
    page = max(1, min(page, pages))
    offset = (page - 1) * limit
    items = deduped[offset: offset + limit]
    for r in items:
        r.pop("_tsRaw", None)
        r.pop("_eventId", None)

    return {
        "items": items, "total": total, "page": page, "pages": pages, "limit": limit,
        "agents": all_agents,
        "rules": [{"id": k, "count": v} for k, v in sorted(rule_counts.items(), key=lambda kv: (-kv[1], kv[0]))],
    }


# ── Supply chain store ────────────────────────────────────────────────────────

def write_supply_chain_event(
    *,
    workspace: Path,
    session_id: str,
    ts: str,
    ecosystem: str,
    install_cmd: str,
    verdicts: list,
    recommendations: Optional[Dict[str, str]] = None,
) -> None:
    """Record prismor CLI scoring results into the prismor DB. Fail-open.

    ``recommendations`` maps ``spec.raw`` → safe version string so the
    dashboard can show "blocked X, suggested Y" instead of just "blocked X".
    """
    import uuid as _uuid
    recommendations = recommendations or {}
    try:
        db_path = initialize_database(workspace)
        conn = sqlite3.connect(db_path)
        try:
            cursor = conn.cursor()

            n_blocked = sum(1 for v in verdicts if v.verdict == "block")
            n_warned = sum(1 for v in verdicts if v.verdict == "warn")
            n_allowed = sum(1 for v in verdicts if v.verdict == "allow")
            n_findings = n_blocked + n_warned
            max_score = max((v.score for v in verdicts), default=0)
            cursor.execute(
                """
                INSERT OR IGNORE INTO sessions (
                    session_id, agent, source, workspace_path,
                    started_at, updated_at, risk_score, findings_count, summary_json
                ) VALUES (?, 'immunity-cli', 'supply_chain', ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id, canonical_workspace_path(workspace), ts, ts,
                    max_score, n_findings,
                    json.dumps({
                        "ecosystem": ecosystem,
                        "installCmd": install_cmd,
                        "allowed": n_allowed,
                        "blocked": n_blocked,
                        "warned": n_warned,
                    }),
                ),
            )

            for event_index, v in enumerate(verdicts):
                ioc_id = next(
                    (s.id[len("ioc_"):] for s in v.signals if s.id.startswith("ioc_")),
                    None,
                )
                recommended = recommendations.get(v.spec.raw, "") or ""
                cursor.execute(
                    """
                    INSERT INTO events (
                        session_id, ts, type, agent_event, command_text, raw_json
                    ) VALUES (?, ?, 'supply_chain', ?, ?, ?)
                    """,
                    (
                        session_id, ts, ecosystem, install_cmd,
                        json.dumps({
                            "package": v.spec.raw,
                            "ecosystem": ecosystem,
                            "verdict": v.verdict,
                            "score": v.score,
                            "recommended": recommended,
                        }),
                    ),
                )
                cursor.execute(
                    """
                    INSERT INTO supply_chain_events (
                        ts, workspace_path, ecosystem, package_name, package_version,
                        install_cmd, verdict, score, signals_json, ioc_id,
                        recommended_version, session_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ts, canonical_workspace_path(workspace), ecosystem,
                        v.spec.name,
                        getattr(v.spec, "version", None) or getattr(v.meta, "version", None) or "",
                        install_cmd,
                        v.verdict,
                        v.score,
                        json.dumps([
                            {"id": s.id, "points": s.points, "description": s.description}
                            for s in v.signals
                        ]),
                        ioc_id,
                        recommended,
                        session_id,
                    ),
                )

                if v.verdict in ("block", "warn"):
                    has_ioc = any(s.id.startswith("ioc_") for s in v.signals)
                    severity = "CRITICAL" if has_ioc else ("HIGH" if v.score >= 60 else "MEDIUM")
                    title = f"{v.verdict.upper()}: {v.spec.raw} [{ecosystem}] score {v.score}"
                    evidence_parts = ["; ".join(s.description for s in v.signals[:3])]
                    if recommended:
                        evidence_parts.append(f"Suggested safe version: {recommended}")
                    evidence_parts.append(f"Triggered by: {install_cmd}")
                    cursor.execute(
                        """
                        INSERT INTO findings (
                            finding_id, session_id, event_index, severity, category, title, evidence
                        ) VALUES (?, ?, ?, ?, 'supply_chain_block', ?, ?)
                        """,
                        (
                            str(_uuid.uuid4()),
                            session_id,
                            event_index,
                            severity,
                            title,
                            " | ".join(evidence_parts),
                        ),
                    )

            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass


_ADVISORY_RE = re.compile(r"(GHSA-[0-9a-z-]+|CVE-\d{4}-\d{4,}|MAL-\d{4}-\d+|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+)", re.IGNORECASE)


def _extract_advisory_ids(signals_json: str) -> List[str]:
    """Pull GHSA/CVE/MAL/PYSEC/RUSTSEC IDs out of a signals_json blob."""
    if not signals_json:
        return []
    ids: List[str] = []
    seen: set = set()
    try:
        for sig in json.loads(signals_json) or []:
            for match in _ADVISORY_RE.findall(str(sig.get("description", ""))):
                up = match.upper()
                if up not in seen:
                    seen.add(up)
                    ids.append(up)
    except Exception:
        pass
    return ids


# "Risky npm install: lodash@4.17.4 (score 75/100)" -- the hook's install finding
# title (older rows end in ", block)" / ", warn)").
_HOOK_INSTALL_TITLE = re.compile(r"(\w+) install: (\S+) \(score (\d+)/100")


@_reports_failed_reads
def get_supply_chain_stats(hours: int = 24) -> Dict[str, Any]:
    """Aggregate supply chain enforcement data across all registered workspaces."""
    from collections import Counter

    workspaces = _state_query_workspaces()

    checked_24h = 0
    allowed_24h = 0
    blocked_24h = 0
    warned_24h = 0
    ecosystem_total: Counter = Counter()
    ecosystem_blocked: Counter = Counter()
    pkg_blocks: Counter = Counter()
    pkg_ecosystem: Dict[str, str] = {}
    pkg_ioc: Dict[str, str] = {}
    recent_rows: List[Dict[str, Any]] = []   # raw rows for later sort/format
    session_acc: Dict[str, Dict[str, Any]] = {}

    for ws in workspaces:
        db_path = get_db_path(ws)
        conn = _connect_ro(db_path)
        if conn is None:
            _read_failed(db_path)
            continue
        try:
            for row in conn.execute(
                "SELECT verdict, COUNT(*) as cnt FROM supply_chain_events "
                "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) GROUP BY verdict",
                (f"-{hours} hours",),
            ):
                v = row["verdict"] or "allow"
                if v == "block":
                    blocked_24h += row["cnt"]
                elif v == "warn":
                    warned_24h += row["cnt"]
                elif v == "allow":
                    allowed_24h += row["cnt"]
                checked_24h += row["cnt"]

            # Every panel uses the window the KPIs use, so the counts above
            # and the rows below agree.
            for row in conn.execute(
                "SELECT ecosystem, verdict, COUNT(*) as cnt "
                "FROM supply_chain_events WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) GROUP BY ecosystem, verdict",
                (f"-{hours} hours",),
            ):
                eco = row["ecosystem"] or "unknown"
                ecosystem_total[eco] += row["cnt"]
                if row["verdict"] == "block":
                    ecosystem_blocked[eco] += row["cnt"]

            for row in conn.execute(
                "SELECT package_name, ecosystem, ioc_id, COUNT(*) as cnt "
                "FROM supply_chain_events WHERE verdict='block' AND ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) "
                "GROUP BY package_name ORDER BY cnt DESC LIMIT 20",
                (f"-{hours} hours",),
            ):
                name = row["package_name"] or ""
                pkg_blocks[name] += row["cnt"]
                pkg_ecosystem[name] = row["ecosystem"] or ""
                if row["ioc_id"] and name not in pkg_ioc:
                    pkg_ioc[name] = row["ioc_id"]

            # Recent blocks + warnings with full enrichment.
            for row in conn.execute(
                """
                SELECT ts, package_name, package_version, ecosystem, score,
                       signals_json, verdict, install_cmd,
                       COALESCE(recommended_version, '') as recommended,
                       COALESCE(session_id, '') as session_id, ioc_id
                FROM supply_chain_events
                WHERE verdict IN ('block','warn') AND ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                ORDER BY ts DESC
                LIMIT 20000
                """,
                (f"-{hours} hours",),
            ):
                try:
                    sigs = json.loads(row["signals_json"] or "[]")
                except Exception:
                    sigs = []
                # The "reason" is the highest-impact signal — the original
                # code just took sigs[0] which often was a low-weight
                # informational signal like "maintainer data unavailable".
                top_sig = max(sigs, key=lambda s: s.get("points", 0), default=None)
                recent_rows.append({
                    "tsRaw": row["ts"] or "",
                    "package": row["package_name"] or "",
                    "version": row["package_version"] or "",
                    "ecosystem": row["ecosystem"] or "",
                    "score": row["score"] or 0,
                    "verdict": row["verdict"] or "block",
                    "reason": (top_sig.get("description", "")[:120] if top_sig else ""),
                    "installCmd": row["install_cmd"] or "",
                    "recommended": row["recommended"] or "",
                    "advisoryIds": _extract_advisory_ids(row["signals_json"] or ""),
                    "iocId": row["ioc_id"] or "",
                    "sessionId": row["session_id"] or "",
                })

            # Installs the hooks screened (an agent's plain `npm install x`)
            # never pass through write_supply_chain_event; they are findings.
            # Only flagged installs are on record, so they add to blocked /
            # warned / checked but never to allowed.
            for row in conn.execute(
                f"""
                SELECT f.title, f.evidence, s.updated_at AS ts, f.session_id,
                       {_ENFORCED_SQL} AS enforced
                FROM findings f JOIN sessions s ON s.session_id = f.session_id
                WHERE json_valid(f.enrichment_json)
                  AND json_extract(f.enrichment_json, '$.ruleId') = 'pkg-install-vulnerable-version'
                  AND s.updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                """,  # _ENFORCED_SQL is a module constant  # nosec B608
                (f"-{hours} hours",),
            ):
                m = _HOOK_INSTALL_TITLE.search(row["title"] or "")
                if not m:
                    continue
                eco, pkg, score = m.group(1), m.group(2), int(m.group(3))
                verdict = "block" if row["enforced"] else "warn"
                checked_24h += 1
                ecosystem_total[eco] += 1
                if verdict == "block":
                    blocked_24h += 1
                    ecosystem_blocked[eco] += 1
                    pkg_blocks[pkg] += 1
                    pkg_ecosystem[pkg] = eco
                else:
                    warned_24h += 1
                recent_rows.append({
                    "tsRaw": row["ts"] or "", "package": pkg, "version": "", "ecosystem": eco,
                    "score": score, "verdict": verdict,
                    "reason": (row["evidence"] or "").partition(": ")[2][:120],
                    "installCmd": "(agent shell command)", "recommended": "",
                    "advisoryIds": [a.upper() for a in _ADVISORY_RE.findall(row["evidence"] or "")],
                    "iocId": "", "sessionId": row["session_id"] or "",
                })

            # Per-session install activity in the 24h window.
            for row in conn.execute(
                """
                SELECT session_id,
                       ecosystem,
                       MAX(install_cmd) as install_cmd,
                       MIN(ts) as started,
                       MAX(ts) as last_seen,
                       SUM(CASE WHEN verdict='allow' THEN 1 ELSE 0 END) as allowed,
                       SUM(CASE WHEN verdict='block' THEN 1 ELSE 0 END) as blocked,
                       SUM(CASE WHEN verdict='warn'  THEN 1 ELSE 0 END) as warned,
                       COUNT(*) as total
                FROM supply_chain_events
                WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                  AND session_id IS NOT NULL AND session_id != ''
                GROUP BY session_id, install_cmd
                ORDER BY last_seen DESC
                LIMIT 20000
                """,
                (f"-{hours} hours",),
            ):
                sid = row["session_id"] or "—"
                key = (sid, row["install_cmd"] or "")
                if key in session_acc:
                    continue
                session_acc[key] = {
                    "sessionId": sid,
                    "ecosystem": row["ecosystem"] or "",
                    "installCmd": row["install_cmd"] or "",
                    "allowed": row["allowed"] or 0,
                    "blocked": row["blocked"] or 0,
                    "warned": row["warned"] or 0,
                    "total": row["total"] or 0,
                    "lastSeen": _relative_time_store(row["last_seen"]) if row["last_seen"] else "",
                    "lastSeenAbs": _absolute_time_store(row["last_seen"] or ""),
                    "_tsRaw": row["last_seen"] or "",
                }
        except Exception as exc:
            _read_failed(db_path, exc)
        finally:
            conn.close()

    # Sort recent rows by raw ts (the old code sorted by relative-time string
    # which interleaved "12m ago" with "2h ago" arbitrarily) then format.
    recent_rows.sort(key=lambda r: r["tsRaw"], reverse=True)
    recent_blocks = [
        {
            "ts": _relative_time_store(r["tsRaw"]) if r["tsRaw"] else "",
            "tsAbs": _absolute_time_store(r["tsRaw"]),
            "package": r["package"],
            "version": r["version"],
            "ecosystem": r["ecosystem"],
            "score": r["score"],
            "verdict": r["verdict"],
            "reason": r["reason"],
            "installCmd": r["installCmd"],
            "recommended": r["recommended"],
            "advisoryIds": r["advisoryIds"],
            "iocId": r["iocId"],
            "sessionId": r["sessionId"],
        }
        for r in recent_rows[:30]
    ]

    by_session = sorted(
        session_acc.values(),
        key=lambda s: s.get("_tsRaw") or "",
        reverse=True,
    )[:15]
    for s in by_session:
        s.pop("_tsRaw", None)

    top_blocked = sorted(pkg_blocks, key=lambda k: pkg_blocks[k], reverse=True)[:10]

    return {
        "kpis": {
            "checkedPackages24h": checked_24h,
            "allowedPackages24h": allowed_24h,
            "blockedPackages24h": blocked_24h,
            "warnedPackages24h": warned_24h,
        },
        "ecosystemBreakdown": [
            {
                "ecosystem": eco,
                "total": ecosystem_total[eco],
                "blocked": ecosystem_blocked.get(eco, 0),
            }
            for eco in sorted(ecosystem_total, key=lambda k: ecosystem_total[k], reverse=True)
        ],
        "topBlockedPackages": [
            {
                "name": name,
                "ecosystem": pkg_ecosystem.get(name, ""),
                "count": pkg_blocks[name],
                "iocId": pkg_ioc.get(name, ""),
            }
            for name in top_blocked
        ],
        "recentBlocks": recent_blocks,
        "installsBySession": by_session,
    }


def _insert_fail_open(workspace: Path, sql: str, params: tuple) -> int:
    """Rows written (0 on any failure, or when INSERT OR IGNORE hit a duplicate)."""
    try:
        connection = sqlite3.connect(initialize_database(workspace))
        try:
            written = connection.execute(sql, params).rowcount
            connection.commit()
            return max(0, written)
        finally:
            connection.close()
    except Exception:
        return 0


_TOKEN_UPSERT = """
    INSERT INTO token_usage (
        message_id, session_id, workspace_path, ts, model,
        input_tokens, output_tokens, cache_read_tokens, cache_creation_tokens, cache_1h_tokens,
        reported_cost_usd, agent, subject, latency_ms, tier, reasoning_tokens
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(message_id) DO UPDATE SET
        reported_cost_usd = COALESCE(excluded.reported_cost_usd, reported_cost_usd),
        tier = COALESCE(excluded.tier, tier),
        reasoning_tokens = MAX(COALESCE(reasoning_tokens, 0), excluded.reasoning_tokens),
        agent = COALESCE(agent, excluded.agent),
        subject = COALESCE(subject, excluded.subject),
        latency_ms = COALESCE(latency_ms, excluded.latency_ms),
        input_tokens = MAX(COALESCE(input_tokens, 0), excluded.input_tokens),
        output_tokens = MAX(COALESCE(output_tokens, 0), excluded.output_tokens),
        cache_read_tokens = MAX(COALESCE(cache_read_tokens, 0), excluded.cache_read_tokens),
        cache_creation_tokens = MAX(COALESCE(cache_creation_tokens, 0), excluded.cache_creation_tokens),
        cache_1h_tokens = MAX(COALESCE(cache_1h_tokens, 0), excluded.cache_1h_tokens)
    WHERE excluded.input_tokens > COALESCE(input_tokens, 0) OR excluded.output_tokens > COALESCE(output_tokens, 0)
       OR excluded.cache_read_tokens > COALESCE(cache_read_tokens, 0)
       OR excluded.cache_creation_tokens > COALESCE(cache_creation_tokens, 0)
       OR excluded.cache_1h_tokens > COALESCE(cache_1h_tokens, 0)
       OR (excluded.reported_cost_usd IS NOT NULL AND reported_cost_usd IS NOT excluded.reported_cost_usd)
"""


def record_token_usages(
    workspace: Path,
    session_id: str,
    rows: List[Dict[str, Any]],
    *,
    raise_on_error: bool = False,
) -> List[bool]:
    """Record assistant turns' token usage in one connection. Fail-open by default.

    Deduped on ``message_id`` -- a single assistant turn can trigger several
    PostToolUse hooks (parallel tool calls), which would otherwise count the
    same turn's usage multiple times. A repeat keeps the larger count per
    bucket: subagent transcripts write one line per content block with
    output_tokens still growing, so the first line seen undercounts.
    Returns, per row, True for a new row or one whose counts grew.
    Pass ``raise_on_error=True`` when the caller needs to distinguish a
    transient write failure from an all-duplicate no-op (e.g. backfill stamps).
    """
    rows = [r for r in rows if r.get("message_id")]
    if not rows:
        return []
    ws = canonical_workspace_path(workspace)
    try:
        connection = sqlite3.connect(initialize_database(workspace))
        try:
            changed = [connection.execute(_TOKEN_UPSERT, (
                r["message_id"], session_id, ws, r.get("ts") or "", r.get("model") or "",
                r.get("input_tokens") or 0, r.get("output_tokens") or 0, r.get("cache_read_tokens") or 0,
                r.get("cache_creation_tokens") or 0, r.get("cache_1h_tokens") or 0,
                r.get("reported_cost_usd"), r.get("agent") or None, r.get("subject") or None,
                r.get("latency_ms"), r.get("tier") or None, r.get("reasoning_tokens") or 0,
            )).rowcount > 0 for r in rows]
            connection.commit()
            return changed
        finally:
            connection.close()
    except (sqlite3.Error, OSError):
        # A lock or a full disk passes; a caller that stamps what it read
        # must not stamp this.
        if raise_on_error:
            raise
        return [False] * len(rows)
    except Exception:
        # Bad data (a count past SQLite's INTEGER) fails the same way on every
        # retry: stay fail-open, or one transcript breaks a whole report.
        return [False] * len(rows)


def record_token_usage(*, workspace: Path, session_id: str, **row: Any) -> bool:
    """One turn; see :func:`record_token_usages`."""
    return any(record_token_usages(workspace, session_id, [row]))


def record_tool_output_size(
    *,
    workspace: Path,
    session_id: str,
    ts: str,
    agent: str,
    tool_name: str,
    label: str,
    size_chars: int,
) -> None:
    """Record the size of one tool call's output, as a proxy for context cost.

    Works for every agent — unlike real usage, this needs nothing beyond what
    is already in the normalized hook event. Fail-open.
    """
    _insert_fail_open(
        workspace,
        """
        INSERT INTO tool_output_size (
            session_id, workspace_path, ts, agent, tool_name, label, size_chars, approx_tokens
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (session_id, canonical_workspace_path(workspace), ts, agent, tool_name, label, size_chars, size_chars // 4),
    )


def get_sessions_token_usage(session_ids: List[str]) -> Dict[str, Dict[str, Any]]:
    """Per-session, per-model token sums plus each request's buckets:
    {session_id: {"by_model": {...}, "requests": {model: [...]}, "turns": n}}.

    Requests stay separate because long-context tiers are chosen per request;
    pricing a SUM would put ten 50k requests in the >200k tier. Sessions with
    no rows are absent from the result (caller decides "unknown" vs "$0").
    Reads the shared home DB, which every workspace writes to.
    """
    if not session_ids:
        return {}
    conn = _connect_ro(prismor_home() / "prismor.db")
    if conn is None:
        return {}
    out: Dict[str, Dict[str, Any]] = {}
    try:
        marks = ",".join("?" * len(session_ids))
        for r in conn.execute(
            "SELECT session_id, model, COALESCE(input_tokens,0) as input,"  # nosec B608 - only placeholders are interpolated
            "       COALESCE(output_tokens,0) as output, COALESCE(cache_read_tokens,0) as cache_read,"
            "       COALESCE(cache_creation_tokens,0) - COALESCE(cache_1h_tokens,0) as cache_5m,"
            "       COALESCE(cache_1h_tokens,0) as cache_1h, reported_cost_usd as reported, tier"
            f"  FROM token_usage WHERE session_id IN ({marks})"
            "   AND COALESCE(input_tokens,0) + COALESCE(output_tokens,0) + COALESCE(cache_read_tokens,0)"
            "       + COALESCE(cache_creation_tokens,0) > 0",  # older rows from zero-usage placeholder turns
            list(session_ids),
        ):
            entry = out.setdefault(r["session_id"], {"by_model": {}, "requests": {}, "turns": 0})
            model = r["model"] or "unknown"
            req = {k: r[k] for k in ("input", "output", "cache_read", "cache_5m", "cache_1h")}
            entry["turns"] += 1
            # provider-reported USD, when the response carried one; tier = fast/priority/flex
            entry["requests"].setdefault(model, []).append({**req, "reported": r["reported"], "tier": r["tier"]})
            totals = entry["by_model"].setdefault(model, dict.fromkeys(req, 0))
            for k, v in req.items():
                totals[k] += v
    finally:
        conn.close()
    return out


def get_window_token_requests(hours: int, workspace: Optional[Path] = None) -> Dict[str, List[Dict[str, int]]]:
    """{model: [per-request buckets]} for turns in the last ``hours``, so each
    request can be priced at its own long-context tier."""
    conn = _connect_ro(prismor_home() / "prismor.db")
    if conn is None:
        return {}
    sql = ("SELECT model, COALESCE(input_tokens,0) as input, COALESCE(output_tokens,0) as output,"
           "       COALESCE(cache_read_tokens,0) as cache_read,"
           "       COALESCE(cache_creation_tokens,0) - COALESCE(cache_1h_tokens,0) as cache_5m,"
           "       COALESCE(cache_1h_tokens,0) as cache_1h, reported_cost_usd as reported, tier"
           "  FROM token_usage WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)")
    args: List[Any] = [f"-{hours} hours"]
    if workspace:
        sql += " AND workspace_path IN (?, ?)"
        args += [canonical_workspace_path(workspace), str(workspace)]
    out: Dict[str, List[Dict[str, int]]] = {}
    try:
        for r in conn.execute(sql, args):
            req = {k: r[k] for k in ("input", "output", "cache_read", "cache_5m", "cache_1h")}
            if any(req.values()):
                out.setdefault(r["model"] or "unknown", []).append({**req, "reported": r["reported"], "tier": r["tier"]})
    except sqlite3.Error:
        return {}
    finally:
        conn.close()
    return out


def get_token_rows(since: str, until: str, workspace: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Every recorded turn with ``since <= ts < until`` (UTC, ISO seconds),
    with the columns ``token_usage.token_breakdown`` groups on."""
    conn = _connect_ro(prismor_home() / "prismor.db")
    if conn is None:
        return []
    # Rows stored before the agent column existed have none: take the session's.
    sql = ("SELECT ts, model, workspace_path, session_id,"
           "       COALESCE(agent, (SELECT s.agent FROM sessions s WHERE s.session_id = token_usage.session_id LIMIT 1)) as agent,"
           "       COALESCE(input_tokens,0) as input, COALESCE(output_tokens,0) as output,"
           "       COALESCE(cache_read_tokens,0) as cache_read,"
           "       COALESCE(cache_creation_tokens,0) - COALESCE(cache_1h_tokens,0) as cache_5m,"
           "       COALESCE(cache_1h_tokens,0) as cache_1h, reported_cost_usd as reported, tier"
           "  FROM token_usage WHERE ts >= ? AND ts < ?")
    args: List[Any] = [since, until]
    if workspace:
        sql += " AND workspace_path IN (?, ?)"
        args += [canonical_workspace_path(workspace), str(workspace)]
    try:
        return [{"ts": r["ts"], "model": r["model"], "workspace": r["workspace_path"], "agent": r["agent"],
                 "session": r["session_id"], "input": r["input"], "output": r["output"],
                 "cache_read": r["cache_read"], "cache_5m": r["cache_5m"], "cache_1h": r["cache_1h"],
                 "reported": r["reported"], "tier": r["tier"]} for r in conn.execute(sql, args)]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def get_active_sessions(hours: int) -> List[tuple]:
    """(session_id, workspace_path) for sessions updated in the last ``hours``."""
    conn = _connect_ro(prismor_home() / "prismor.db")
    if conn is None:
        return []
    try:
        return [(r[0], r[1]) for r in conn.execute(
            "SELECT session_id, workspace_path FROM sessions"
            " WHERE updated_at >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)",
            (f"-{hours} hours",),
        )]
    except sqlite3.Error:
        return []
    finally:
        conn.close()


def get_token_stats(workspace: Optional[Path] = None, hours: int = 24, limit: int = 8) -> Dict[str, Any]:
    """Token-usage summary + tool-output breakdown, dashboard-shaped.

    Every workspace writes to the single home DB, so scoping is just a
    ``workspace_path`` filter — ``workspace=None`` aggregates everything.
    """
    db_path = get_db_path(workspace) if workspace else prismor_home() / "prismor.db"
    conn = _connect_ro(db_path)
    if conn is None:
        return {
            "inputTokens": 0, "outputTokens": 0, "cacheReadTokens": 0,
            "cacheCreationTokens": 0, "cacheHitRate": 0.0, "totalTokens": 0,
            "byTool": [], "topOffenders": [],
        }
    ws_key = canonical_workspace_path(workspace) if workspace else ""
    raw_key = str(workspace) if workspace else ""
    if workspace:
        if ws_key and raw_key and ws_key != raw_key:
            scope_sql = " AND (workspace_path = ? OR workspace_path = ?)"
            ws_args = [ws_key, raw_key]
        else:
            scope_sql = " AND workspace_path = ?"
            ws_args = [ws_key or raw_key]
    else:
        scope_sql = ""
        ws_args = []
    window_args = [f"-{hours} hours"] + ws_args
    try:
        row = conn.execute(
            "SELECT COALESCE(SUM(input_tokens),0) as inp,"  # nosec B608
            "       COALESCE(SUM(output_tokens),0) as out,"
            "       COALESCE(SUM(cache_read_tokens),0) as cread,"
            "       COALESCE(SUM(cache_creation_tokens),0) as ccreate"
            "  FROM token_usage WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)" + scope_sql,
            window_args,
        ).fetchone()
        by_tool = [
            {"tool": r["tool_name"] or "unknown", "approxTokens": r["tok"] or 0, "calls": r["cnt"] or 0}
            for r in conn.execute(
                "SELECT tool_name, SUM(approx_tokens) as tok, COUNT(*) as cnt"  # nosec B608
                "  FROM tool_output_size WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)" + scope_sql +
                "  GROUP BY tool_name ORDER BY tok DESC LIMIT ?",
                window_args + [limit],
            )
        ]
        top_offenders = [
            {"tool": r["tool_name"] or "unknown", "label": r["label"] or "", "approxTokens": r["approx_tokens"] or 0}
            for r in conn.execute(
                "SELECT tool_name, label, approx_tokens FROM tool_output_size"  # nosec B608
                "  WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?) AND label != ''" + scope_sql +
                "  ORDER BY approx_tokens DESC LIMIT ?",
                window_args + [limit],
            )
        ]
    finally:
        conn.close()
    inp, out, cread, ccreate = row["inp"], row["out"], row["cread"], row["ccreate"]
    input_side = inp + cread + ccreate
    return {
        "inputTokens": inp, "outputTokens": out,
        "cacheReadTokens": cread, "cacheCreationTokens": ccreate,
        "cacheHitRate": round(cread / input_side * 100, 1) if input_side else 0.0,
        "totalTokens": inp + out + cread + ccreate,
        "byTool": by_tool, "topOffenders": top_offenders,
    }


def get_agent_tools(name: str, days: int = 7, limit: int = 40) -> List[Dict[str, Any]]:
    """Tools an agent (instance label or framework id) called in the last
    ``days``, busiest first, so its permissions grid lists what it really uses."""
    from collections import Counter
    counts: Counter = Counter()
    for ws in _state_query_workspaces():
        conn = _connect_ro(get_db_path(ws))
        if conn is None:
            continue
        try:
            cols = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
            name_expr = "COALESCE(NULLIF(s.agent_name, ''), s.agent)" if "agent_name" in cols else "s.agent"
            for row in conn.execute(
                f"""
                SELECT json_extract(e.raw_json, '$.metadata.tool_name') AS tool, COUNT(*) AS n
                FROM events e JOIN sessions s ON s.session_id = e.session_id
                WHERE {name_expr} = ? AND e.agent_event = 'PreToolUse'
                  AND e.ts >= strftime('%Y-%m-%dT%H:%M:%S', 'now', ?)
                GROUP BY tool
                """,  # name_expr is one of two literals  # nosec B608
                (name, f"-{max(1, int(days))} days"),
            ):
                if row["tool"]:
                    counts[row["tool"]] += row["n"]
        except Exception:
            pass
        finally:
            conn.close()
    return [{"tool": t, "calls": n} for t, n in counts.most_common(limit)]


def get_agents_overview(days: int = 0) -> List[Dict[str, Any]]:
    """Return per-agent-name stats: framework, last_seen, total_calls, blocked_calls.

    Despite the names, ``total_calls`` counts sessions and ``blocked_calls``
    sessions with at least one finding. With ``days`` both cover only sessions
    active in that window; ``last_seen`` is always all-time.

    Groups across all registered workspace DBs. Falls back gracefully when
    the agent_name column doesn't exist yet (pre-migration DBs).
    """
    workspaces = _state_query_workspaces()

    # agent_name → {framework, last_seen, total_calls, blocked_calls}
    acc: Dict[str, Dict[str, Any]] = {}

    for ws in workspaces:
        db_path = get_db_path(ws)
        conn = _connect_ro(db_path)
        if conn is None:
            continue
        try:
            # Check column exists (pre-migration DBs won't have it)
            cols = {row[1] for row in conn.execute("PRAGMA table_info(sessions)")}
            # Most adapters (codex, cursor, copilot, …) only set ``agent``;
            # ``agent_name`` is the optional instance label. Group on the
            # label when present, falling back to the framework id, so
            # sessions without a label still show up in the overview.
            name_expr = (
                "COALESCE(NULLIF(agent_name, ''), agent)"
                if "agent_name" in cols
                else "agent"
            )
            in_window = (f"julianday(updated_at) >= julianday('now', '-{int(days)} days')"
                         if days and days > 0 else "1")

            for row in conn.execute(
                f"""
                SELECT
                    COALESCE({name_expr}, 'unknown') as agent_name,
                    agent as framework,
                    MAX(updated_at) as last_seen,
                    SUM(CASE WHEN {in_window} THEN 1 ELSE 0 END) as total_calls,
                    SUM(CASE WHEN {in_window} AND findings_count > 0 THEN 1 ELSE 0 END) as blocked_calls
                FROM sessions
                WHERE {name_expr} IS NOT NULL AND {name_expr} != ''
                GROUP BY {name_expr}
                """  # nosec B608
            ):
                name = row["agent_name"] or "unknown"
                existing = acc.get(name)
                if existing is None:
                    acc[name] = {
                        "name": name,
                        "framework": row["framework"] or "",
                        "last_seen": row["last_seen"] or "",
                        "total_calls": row["total_calls"] or 0,
                        "blocked_calls": row["blocked_calls"] or 0,
                    }
                else:
                    existing["total_calls"] += row["total_calls"] or 0
                    existing["blocked_calls"] += row["blocked_calls"] or 0
                    if (row["last_seen"] or "") > existing["last_seen"]:
                        existing["last_seen"] = row["last_seen"] or ""
                    if row["framework"] and not existing["framework"]:
                        existing["framework"] = row["framework"]
        except Exception:
            pass
        finally:
            conn.close()

    return sorted(acc.values(), key=lambda x: x["last_seen"] or "", reverse=True)
# ── Policy management helpers ─────────────────────────────────────────────────

def _global_policy_path() -> Path:
    from prismor.runtime import system_install
    return system_install.policy_home() / "policy.yaml"


def _project_policy_path(workspace: Path) -> Path:
    return workspace / ".prismor" / "policy.yaml"


def get_enrollment() -> Optional[Dict[str, Any]]:
    """Return active enterprise enrollment info, or None if unenrolled/revoked."""
    from prismor.runtime.enterprise import identity as _identity
    if _identity.revoked_info():
        return None
    identity = prismor_home() / "identity.json"
    if not identity.exists():
        return None
    try:
        data = json.loads(identity.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data.get("device_key"):
            return None
        return {
            "enrolled": True,
            "org_id": data.get("org_id"),
            "device_id": data.get("device_id"),
            "api_base": data.get("api_base", "https://www.prismor.dev"),
        }
    except Exception:
        return None


def _read_org_policy(workspace: Optional[Path]) -> Dict[str, Any]:
    """The signed org policy, by the runtime's own tests (``PolicyEngine._load``):
    it counts only when it verifies and this workspace is managed. ``status``
    says why a policy that is on this device is not in use."""
    from prismor.runtime.enterprise import identity, remote_policy, workspace_scope
    enrollment = get_enrollment()
    layer: Dict[str, Any] = {"exists": False, "yaml": "", "enrollment": enrollment,
                             "readonly": enrollment is not None}
    if identity.revoked_info() or not remote_policy.cached_policy_path().exists():
        return layer
    policy = remote_policy.verify_and_load()
    if policy is None:
        return {**layer, "status": "Not valid"}
    layer["version"] = (policy.pop("_remote_meta", None) or {}).get("version")
    if not workspace_scope.is_managed(workspace):
        return {**layer, "status": "Not used here"}
    import yaml
    # An output can carry a webhook token, and this text goes to a page.
    text = yaml.safe_dump(policy, sort_keys=False, default_flow_style=False, allow_unicode=True, width=1000)
    return {**layer, "exists": True, "yaml": mask_secret_patterns(text)}


def read_policy_layer(scope: str, workspace: Optional[Path] = None) -> Dict[str, Any]:
    """Read one policy layer.  scope: 'global' | 'project' | 'enterprise'"""
    if scope == "global":
        path = _global_policy_path()
        if not path.exists():
            return {"exists": False, "yaml": "", "path": str(path)}
        try:
            return {
                "exists": True,
                "yaml": path.read_text(encoding="utf-8"),
                "path": str(path),
                "mtime": path.stat().st_mtime,
            }
        except Exception as exc:
            return {"exists": False, "yaml": "", "path": str(path), "error": str(exc)}

    if scope == "project":
        if not workspace:
            return {"exists": False, "yaml": "", "path": ""}
        path = _project_policy_path(workspace)
        if not path.exists():
            return {"exists": False, "yaml": "", "path": str(path)}
        try:
            return {
                "exists": True,
                "yaml": path.read_text(encoding="utf-8"),
                "path": str(path),
                "mtime": path.stat().st_mtime,
            }
        except Exception as exc:
            return {"exists": False, "yaml": "", "path": str(path), "error": str(exc)}

    if scope == "enterprise":
        return _read_org_policy(workspace)

    return {"exists": False, "yaml": "", "error": "unknown scope"}


def _policy_default_mode(yaml_text: str) -> str:
    """The mode badge for a policy layer.

    `default_mode` is the fallback for rules that do not set their own, so on a
    policy that names its blocking set rule by rule it describes the rules
    nobody selected — reading "observe" beside a summary saying three rules
    enforce. Any rule pinned to enforce makes the layer an enforcing one.
    """
    text = yaml_text or ""
    if re.search(r"^\s*mode\s*:\s*enforce\s*$", text, re.MULTILINE):
        return "enforce"
    match = re.search(r"^\s*default_mode\s*:\s*([A-Za-z0-9_-]+)\s*$", text, re.MULTILINE)
    return (match.group(1).strip().lower() if match else "observe")


def _policy_rule_override_count(yaml_text: str) -> int:
    return len(re.findall(r"^\s*-\s*id\s*:\s*.+$", yaml_text or "", re.MULTILINE))


def _session_scope_summary(scoped: Dict[str, Any]) -> str:
    if not scoped:
        return "No session scope. This session follows the base policy chain below."
    if scoped.get("paused"):
        return "Scoped rules are paused for this session. Policy and floor rules still apply."
    parts: List[str] = []
    allowed = scoped.get("allowed_tools") or []
    denied = scoped.get("deny_tools") or []
    if allowed:
        parts.append(f"{len(allowed)} allowed tool tag{'s' if len(allowed) != 1 else ''}")
    if denied:
        parts.append(f"{len(denied)} denied tool tag{'s' if len(denied) != 1 else ''}")
    if scoped.get("deny_network"):
        parts.append("network denied")
    if scoped.get("allowed_paths"):
        parts.append("path allowlist active")
    if not parts:
        return "Session scope file exists but does not override tools or network."
    return "Session scope overlays the base policy with " + ", ".join(parts) + "."


def _policy_layer_summary(scope: str, layer: Dict[str, Any]) -> str:
    if scope == "default":
        return "Built-in Prismor defaults apply when no higher layer overrides them."
    if scope == "enterprise":
        name = "Organization policy" + (f" v{layer['version']}" if layer.get("version") is not None else "")
        if layer.get("status") == "Not valid":
            return ("The organization policy saved on this device could not be verified, so it is not in use. "
                    "Prismor fetches it again on its next check. See `prismor enroll-status`.")
        if layer.get("status"):
            return (f"{name} is on this device, but your organization does not manage this workspace, "
                    "so it does not apply here.")
        if layer.get("exists"):
            return (
                f"{name} is active. Default mode: {_policy_default_mode(layer.get('yaml') or '')}. "
                f"{_policy_rule_override_count(layer.get('yaml') or '')} explicit rule override(s)."
            )
        if layer.get("enrollment"):
            return "This device is enrolled, but no organization policy has reached it yet."
        return "No enterprise policy. Enroll this device to receive org-managed controls."
    if scope == "project":
        if layer.get("exists"):
            text = layer.get("yaml") or ""
            # An explicit-selection policy names its blocking set rule by rule,
            # so quoting `default_mode` alone would describe it as "observe"
            # while it blocks — the same confusion the header chip had.
            if re.search(r"^\s*selection\s*:\s*explicit\s*$", text, re.MULTILINE):
                # Count rules, not every `mode: enforce` in the file —
                # settings.egress has one too, and counting it reported one
                # more blocking rule than the policy has.
                enforcing = 0
                try:
                    import yaml as _yaml
                    parsed = _yaml.safe_load(text) or {}
                    enforcing = sum(
                        1 for r in (parsed.get("rules") or [])
                        if isinstance(r, dict) and str(r.get("mode") or "").lower() == "enforce"
                    )
                except Exception:
                    enforcing = len(re.findall(r"^\s{2,}mode\s*:\s*enforce\s*$", text, re.MULTILINE))
                return (
                    f"Project policy names its blocking set: {enforcing} rule(s) enforce, "
                    "everything else is reported. Written by `prismor setup --mode enforce`."
                )
            return (
                f"Project overrides are active for this workspace. Default mode: "
                f"{_policy_default_mode(text)}. "
                f"{_policy_rule_override_count(text)} explicit rule override(s)."
            )
        return "No project override file for this workspace."
    if scope == "global":
        # Merge order in PolicyEngine._load: defaults, packs, this file, project, org.
        if layer.get("exists"):
            text = layer.get("yaml") or ""
            return (
                f"Applies to every project on this computer. Default mode: {_policy_default_mode(text)}. "
                f"{_policy_rule_override_count(text)} explicit rule override(s). "
                "A project or organization policy comes after it and wins where they differ."
            )
        return "No Global policy on this computer. If you add one, it applies to every project."
    return ""


def get_policy_precedence(workspace: Optional[Path] = None, scoped: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    global_layer = read_policy_layer("global")
    project_layer = read_policy_layer("project", workspace)
    enterprise_layer = read_policy_layer("enterprise", workspace)

    winner = "default"
    for scope, layer in (
        ("enterprise", enterprise_layer),
        ("project", project_layer),
        ("global", global_layer),
    ):
        if layer.get("exists"):
            winner = scope
            break

    chain: List[Dict[str, Any]] = []
    if scoped is not None:
        has_scope = bool(
            scoped.get("paused")
            or scoped.get("allowed_tools")
            or scoped.get("deny_tools")
            or scoped.get("allowed_paths")
            or scoped.get("deny_network")
        )
        chain.append({
            "scope": "session",
            "label": "Session scope",
            "exists": has_scope,
            "winning": has_scope,
            "mode": "paused" if scoped.get("paused") else "scoped",
            "path": "",
            "summary": _session_scope_summary(scoped),
        })

    for scope, label, layer in (
        ("enterprise", "Enterprise policy", enterprise_layer),
        ("project", "Project policy", project_layer),
        ("global", "Global policy", global_layer),
    ):
        chain.append({
            "scope": scope,
            "label": label,
            "exists": bool(layer.get("exists")),
            "winning": winner == scope,
            "mode": _policy_default_mode(layer.get("yaml") or ""),
            "path": layer.get("path") or "",
            "summary": _policy_layer_summary(scope, layer),
            "status": layer.get("status") or "",
        })

    chain.append({
        "scope": "default",
        "label": "Built-in defaults",
        "exists": True,
        "winning": winner == "default",
        "mode": "observe",
        "path": "",
        "summary": _policy_layer_summary("default", {}),
    })

    return {"winner": winner, "chain": chain}


def is_policy_editable(workspace: Optional[Path] = None) -> Dict[str, Any]:
    """Whether local policy edits are worth offering here.

    Where an org's signed policy governs, it merges after the project layer, so
    a local edit either does nothing or reverts on the next pull. Saying so
    beats letting someone edit a file that gets overwritten — the dashboard
    greys its controls on this and the CLI writers refuse on it.

    This is a usability guard, not a security control — the org overlay merges
    after the local layers either way, so it still wins on anything it
    specifies. That is why every uncertain case below resolves to *editable*:
    refusing is only worth it when we can positively show an org policy is
    live, and a read-only screen nobody can explain is worse than an edit that
    a later pull overwrites.

    Two things must hold: the workspace is org-managed, and a cached signed
    policy exists to govern it. Enrollment alone is not enough — an org that
    has not configured repo scoping manages every workspace by default
    (workspace_scope.resolve_scope, reason "default_all"), so keying on
    management would take local policy away from an enrolled solo developer in
    their own side project for an org policy that does not exist.

    ``is_managed`` already returns False once the device is revoked, so a
    device removed from its org unlocks as soon as any authenticated call has
    seen the 401 — which is also what the refusal message points at, for the
    window before that has happened.
    """
    try:
        from prismor.runtime.enterprise import workspace_scope as _scope
        if not _scope.is_managed(workspace):
            return {"editable": True, "reason": "", "error": ""}
    except Exception:
        return {"editable": True, "reason": "", "error": ""}

    try:
        from prismor.runtime.enterprise import remote_policy as _remote
        if not _remote.cached_policy_path().exists():
            return {"editable": True, "reason": "", "error": ""}
    except Exception:
        return {"editable": True, "reason": "", "error": ""}

    return {
        "editable": False,
        "reason": "org_managed",
        # Deliberately does not mention `prismor workspace personal`. On an org
        # that has not configured repo patterns every workspace is managed by
        # default (reason "default_all"), and that override sits *below*
        # default_all in resolve_scope — so it detaches the workspace from org
        # policy and org telemetry entirely. Telling someone that in the same
        # breath as "you may not edit this" is handing them the way out of
        # governance. It stays available for genuinely personal repos; it is
        # not the answer to "the org policy is in my way".
        "error": "This workspace's policy is managed by your organization — "
                 "edit it in the Prismor console if you administer the org, or "
                 'request an exemption with `prismor exempt request --reason "<why>"`.\n'
                 "If you think this device was removed from the org, check with "
                 "`prismor enroll-status`.",
    }


def write_policy_layer(scope: str, content: str, workspace: Optional[Path] = None) -> Dict[str, Any]:
    """Write a policy layer.  Returns {ok, path?, error?}"""
    if scope == "enterprise":
        return {"ok": False, "error": "Enterprise policy is managed by org admin — edit it in the Prismor web dashboard."}

    editable = is_policy_editable(workspace)
    if not editable["editable"]:
        return {"ok": False, "error": editable["error"], "reason": editable["reason"]}

    if scope == "global":
        path = _global_policy_path()
    elif scope == "project":
        if not workspace:
            return {"ok": False, "error": "workspace path required for project scope"}
        path = _project_policy_path(workspace)
    else:
        return {"ok": False, "error": f"unknown scope: {scope}"}

    # The engine skips a layer it cannot load and only says so on stderr, so a
    # broken save would read "Saved" while the old policy kept applying.
    from prismor.runtime.policy_engine import policy_layer_error
    problem = policy_layer_error(content) if content.strip() else None
    if problem:
        return {"ok": False, "error": f"Not saved: the policy is invalid ({problem})"}

    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return {"ok": True, "path": str(path)}
    except Exception as exc:
        return {"ok": False, "error": str(exc)}


# ── network egress config ────────────────────────────────────────────────────
#
# `prismor egress ...` edits settings.egress in the project policy, but its
# helpers print and sys.exit, so they cannot be called from the dashboard. These
# are the same operations as data: they validate with the same EgressEntry the
# runtime compiles with, and they save through write_policy_layer, which is what
# makes the org-managed refusal apply here too.

def _egress_settings_block(data: Dict[str, Any]) -> Dict[str, Any]:
    """The project's egress block, for editing. A project without one starts
    from the settings in force there, not from nothing."""
    settings = data.setdefault("settings", {})
    if not isinstance(settings, dict):
        settings = {}
        data["settings"] = settings
    block = settings.get("egress")
    if not isinstance(block, dict):
        block = settings["egress"] = _inherited_egress(settings)
    return block


def _inherited_egress(project_settings: Dict[str, Any]) -> Dict[str, Any]:
    """The egress settings that apply to a project with no block of its own.

    The engine takes ``settings.egress`` whole from the last layer that sets
    it, so a new project block has to repeat what the user's (or, on a system
    install, the machine's) policy says. Empty when egress is off. Raises
    ValueError when that policy can't be read: there is nothing to repeat.
    """
    from prismor.runtime.policy_engine import _load_yaml, _read_policy_text, policy_layer_error
    path = _global_policy_path()
    raw: Dict[str, Any] = {}
    if path.exists():
        problem = policy_layer_error(_read_policy_text(path))
        if problem:
            raise ValueError(f"Not saved: {path} is invalid ({problem}). Fix it first.")
        raw = _load_yaml(path) or {}
    lower = raw.get("settings") or {}
    block = lower.get("egress")
    if isinstance(block, dict) and block.get("enabled"):
        return block  # _load_yaml hands out a copy
    # The deprecated flat list, as EgressPolicy.from_settings reads it.
    legacy = {**lower, **project_settings}.get("egress_allowlist")
    if legacy and isinstance(legacy, (list, tuple)):
        return {"enabled": True, "mode": "observe", "default": "deny", "allow": list(legacy)}
    return {}


def _entry_to_dict(entry: Any) -> Dict[str, Any]:
    if isinstance(entry, str):
        return {"host": entry, "reason": ""}
    if isinstance(entry, dict):
        return {
            "host": str(entry.get("host") or entry.get("domain") or entry.get("cidr") or ""),
            "reason": str(entry.get("reason") or ""),
        }
    return {"host": str(entry), "reason": ""}


def get_egress_config(workspace: Optional[Path] = None) -> Dict[str, Any]:
    """The effective egress policy plus the project-local block that edits write.

    Two views because they can differ: the effective one is what devices apply
    after the org layer merges, and the editable one is this workspace's file.
    Showing only the first would invite edits that appear to do nothing.
    """
    effective: Dict[str, Any] = {}
    try:
        from prismor.runtime.policy_engine import PolicyEngine
        engine = PolicyEngine(workspace=workspace) if workspace else PolicyEngine()
        pol = engine.egress
        effective = {
            "enabled": bool(pol.enabled),
            # None means "inherit the policy's default_mode", which is what the
            # runtime does; spell it out rather than showing a blank.
            "mode": pol.mode or engine.default_mode,
            "modeInherited": pol.mode is None,
            "default": pol.default,
            "allowPrivate": bool(pol.allow_private),
            "allow": [_entry_to_dict(e.raw) for e in pol.allow],
            "deny": [_entry_to_dict(e.raw) for e in pol.deny],
            "source": pol.source or "default",
            "legacy": bool(pol.legacy),
            "errors": list(pol.errors or []),
        }
    except Exception as exc:
        effective = {"error": str(exc)}

    local: Dict[str, Any] = {}
    if workspace:
        try:
            from prismor.runtime.policy_engine import _load_yaml
            ppath = _project_policy_path(workspace)
            if ppath.exists():
                raw = _load_yaml(ppath) or {}
                block = ((raw.get("settings") or {}).get("egress") or {})
                if isinstance(block, dict):
                    local = {
                        "enabled": bool(block.get("enabled", False)),
                        "mode": block.get("mode"),
                        "default": block.get("default", "allow"),
                        "allowPrivate": bool(block.get("allow_private", True)),
                        "allow": [_entry_to_dict(e) for e in (block.get("allow") or [])],
                        "deny": [_entry_to_dict(e) for e in (block.get("deny") or [])],
                    }
        except Exception:
            local = {}

    return {
        "effective": effective,
        "project": local,
        "editable": is_policy_editable(workspace),
        "path": str(_project_policy_path(workspace)) if workspace else "",
    }


def _save_egress(workspace: Path, data: Dict[str, Any]) -> Dict[str, Any]:
    try:
        import yaml
        content = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    except ImportError:
        return {"ok": False, "error": "PyYAML is required to edit the egress policy"}
    return write_policy_layer("project", content, workspace)


def _load_project_policy(workspace: Path) -> Dict[str, Any]:
    from prismor.runtime.policy_engine import _load_yaml
    ppath = _project_policy_path(workspace)
    if not ppath.exists():
        return {"version": "1.0"}
    loaded = _load_yaml(ppath) or {"version": "1.0"}
    if not isinstance(loaded, dict):  # saving would replace all of it
        raise ValueError(f"Not saved: {ppath} is invalid (the top level must be a mapping). Fix it first.")
    return loaded


def set_egress_option(workspace: Path, field: str, value: Any) -> Dict[str, Any]:
    """Set enabled / mode / default / allow_private on the project egress block."""
    allowed = {"enabled", "mode", "default", "allow_private"}
    if field not in allowed:
        return {"ok": False, "error": f"unknown egress field '{field}'"}
    if field == "mode" and str(value) not in ("observe", "enforce"):
        return {"ok": False, "error": "mode must be observe or enforce"}
    if field == "default" and str(value) not in ("allow", "deny"):
        return {"ok": False, "error": "default must be allow or deny"}

    data = _load_project_policy(workspace)
    block = _egress_settings_block(data)
    block[field] = value
    # Setting anything other than the switch itself on a disabled policy is a
    # silent no-op, which is how `prismor egress` behaves too.
    if field != "enabled":
        block.setdefault("enabled", True)
    result = _save_egress(workspace, data)
    if result.get("ok"):
        result["egress"] = get_egress_config(workspace)
    return result


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$",
    re.IGNORECASE,
)


def validate_egress_host(host: str) -> Optional[str]:
    """Why this is not a usable egress entry, or None if it is.

    EgressEntry accepts any non-empty string, because to the matcher an
    unparseable host is simply one that never matches — harmless at evaluation
    time, useless as an entry. Typed into a form that is a silent mistake: the
    rule saves, looks right, and never fires. So the shape is checked here.
    """
    host = (host or "").strip()
    if not host:
        return "host required"
    if host == "*":
        return None
    if "://" in host:
        return "enter a host, not a URL — e.g. api.github.com"
    candidate = host[2:] if host.startswith("*.") else host
    if host.startswith("*.") and not candidate:
        return "wildcard needs a domain, e.g. *.example.com"
    if "/" in host:
        import ipaddress
        try:
            ipaddress.ip_network(host, strict=False)
            return None
        except ValueError as exc:
            return f"not a valid CIDR: {exc}"
    import ipaddress
    try:
        ipaddress.ip_address(candidate)
        return None
    except ValueError:
        pass
    if not _HOSTNAME_RE.match(candidate):
        return "not a hostname, wildcard (*.example.com), IP, or CIDR"
    return None


def add_egress_host(workspace: Path, host: str, list_name: str = "allow",
                    reason: str = "") -> Dict[str, Any]:
    """Add a host/wildcard/CIDR to settings.egress.allow or .deny."""
    if list_name not in ("allow", "deny"):
        return {"ok": False, "error": "list must be allow or deny"}
    host = (host or "").strip()
    problem = validate_egress_host(host)
    if problem:
        return {"ok": False, "error": f"{host!r}: {problem}" if host else problem}
    try:
        from prismor.runtime.egress import EgressEntry
        EgressEntry(host, list_name)  # compile it the way the runtime will
    except Exception as exc:
        return {"ok": False, "error": f"invalid host {host!r}: {exc}"}

    data = _load_project_policy(workspace)
    block = _egress_settings_block(data)
    current = block.setdefault(list_name, [])
    if not isinstance(current, list):
        current = []
        block[list_name] = current
    existing = {_entry_to_dict(e)["host"] for e in current}
    if host in existing:
        return {"ok": False, "error": f"{host} is already in {list_name}"}
    current.append({"host": host, "reason": reason} if reason else host)
    if not block.get("enabled"):
        block["enabled"] = True
        block.setdefault("mode", "observe")
    result = _save_egress(workspace, data)
    if result.get("ok"):
        result["egress"] = get_egress_config(workspace)
    return result


def remove_egress_host(workspace: Path, host: str) -> Dict[str, Any]:
    """Remove a host from both egress lists."""
    data = _load_project_policy(workspace)
    block = _egress_settings_block(data)
    removed: List[str] = []
    for key in ("allow", "deny"):
        current = block.get(key)
        if not isinstance(current, list):
            continue
        kept = []
        for item in current:
            if _entry_to_dict(item)["host"] == host:
                removed.append(f"{key}:{host}")
            else:
                kept.append(item)
        block[key] = kept
    if not removed:
        return {"ok": False, "error": f"no entry for {host}"}
    result = _save_egress(workspace, data)
    if result.get("ok"):
        result["removed"] = removed
        result["egress"] = get_egress_config(workspace)
    return result


def _rules_below_project(engine: Any, workspace: Optional[Path]) -> Dict[str, Dict[str, Any]]:
    """Every rule as it stands before this project's own policy file."""
    from prismor.runtime.policy_engine import PolicyEngine
    if workspace and _project_policy_path(workspace).resolve() == _global_policy_path().resolve():
        return engine._pre_local  # opened in the home folder: one file is both layers
    return PolicyEngine().merged_rules


def get_policy_rule_catalog(workspace: Optional[Path] = None) -> List[Dict[str, Any]]:
    """Return every rule the engine merged for this workspace (built-in, from a
    pack, or defined in a policy layer) with its current state — the data behind
    the dashboard's per-rule list.

    Two different states, and the difference matters: a rule is *off* when a
    layer says ``enabled: false`` (``offBy`` names it), and separately it either
    *blocks* or only *reports*, which is what the merged policy's resolved mode
    decides. Reporting only the first would show 78 identical green toggles for
    a policy where three rules actually stop anything.
    """
    from prismor.runtime.policy_engine import PolicyEngine, is_floor_protected_rule, is_self_protection_rule

    # All of it straight from the engine that decides at dispatch — never
    # recomputed here, or the dashboard would drift from enforcement the first
    # time the resolution rules change.
    engine = PolicyEngine(workspace=workspace) if workspace else PolicyEngine()
    compiled = {c.id: c for c in engine.rules}
    below = _rules_below_project(engine, workspace)
    floor_off = engine.floor_off
    # Same condition the engine uses: the floor is local to waive only off-org.
    floor_off_allowed = not engine.workspace_managed and not engine.remote_policy_meta
    layer_names = {"user": "global", "remote": "org"}

    rules: List[Dict[str, Any]] = []
    for rid, r in engine.merged_rules.items():
        builtin = bool(r.get("_builtin"))
        locked = is_floor_protected_rule(rid, below.get(rid))
        self_protect = is_self_protection_rule(rid)
        requested_enabled = bool(r.get("enabled", True))
        enabled = requested_enabled and rid not in floor_off
        rule = compiled.get(rid)
        mode = engine._resolve_mode(rule) if rule else ""
        off_by = "" if requested_enabled else str(r.get("_enabled_layer") or "")
        first = "" if builtin else "pack" if r.get("_pack") else str((below.get(rid) or r).get("_layer") or "")
        rules.append({
            "id": rid,
            "severity": r.get("severity", "MEDIUM"),
            "category": r.get("category", ""),
            "title": r.get("title", rid),
            "action": r.get("action", ""),
            "enabled": enabled,
            "locked": locked,
            "selfProtect": self_protect,
            # Pinned, but turned off with the unlock password (floor_off.py).
            "floorOff": rid in floor_off,
            "floorOffAllowed": bool(locked and builtin and not self_protect and floor_off_allowed),
            "requestedEnabled": requested_enabled,
            # Which layer switched it off, set its mode, and defined it when it is not built in.
            "offBy": layer_names.get(off_by, off_by),
            "modeBy": engine.decision_layer(rule) if rule else "",
            "origin": layer_names.get(first, first),
            # What this rule does right now: stop the call, or report it.
            "mode": mode,
            "blocks": bool(enabled and mode == "enforce"),
            "lockReason": (
                "Prismor guards its own configuration with this rule — it always blocks."
                if self_protect else
                "This rule is in a core safety category, so a project cannot switch it off. Change it in the Global policy."
                if locked and not builtin else
                "Pinned by Prismor's core safety floor and cannot be disabled at the project level."
                if locked else ""
            ),
        })
    return rules


def set_project_rule_states(workspace: Path, disabled_ids: List[str]) -> Dict[str, Any]:
    """Persist per-rule enable/disable to the project policy, preserving any
    other settings (mode, allowlists) already in the file. ``disabled_ids`` is
    the list of rule ids to turn off; everything else stays enabled.

    Only a rule whose state changes is written, and only the difference from
    the layers below: a rule the Global policy switched off is not copied into
    the project, and turning it on here takes an explicit ``enabled: true``."""
    if not workspace:
        return {"ok": False, "error": "workspace required"}
    from prismor.runtime.policy_engine import PolicyEngine, is_floor_protected_rule

    try:
        data = _load_project_policy(workspace)
    except Exception as exc:
        # Saving now would replace the file with only these switches.
        return {"ok": False, "error": f"Not saved: the project policy is not valid YAML. Fix it in the Project tab first. ({exc})"}

    data.setdefault("version", "1.0")
    engine = PolicyEngine(workspace=workspace)
    below = _rules_below_project(engine, workspace)
    wanted_off = {rid for rid in disabled_ids or [] if rid}
    ignored = [rid for rid in dict.fromkeys(disabled_ids or [])
               if rid and is_floor_protected_rule(rid, below.get(rid))]

    # Merge into the existing entries rather than replacing them. The rules
    # block also carries the per-rule `mode` that `prismor setup --mode enforce`
    # writes to record which rules were chosen to block, and rewriting the block
    # from the enable/disable list alone would silently discard that selection.
    by_id = {str(r["id"]): dict(r) for r in (data.get("rules") or []) if isinstance(r, dict) and r.get("id")}
    for rid, rule in engine.merged_rules.items():
        want = rid not in wanted_off
        if want == bool(rule.get("enabled", True)) or is_floor_protected_rule(rid, below.get(rid)):
            continue
        entry = by_id.setdefault(rid, {"id": rid})
        if want == bool((below.get(rid) or {}).get("enabled", True)):
            entry.pop("enabled", None)  # what the layers below already say
        else:
            entry["enabled"] = want
    rules_block = [r for r in by_id.values() if len(r) > 1]
    data["rules"] = rules_block

    try:
        import yaml
        content = yaml.safe_dump(data, sort_keys=False, default_flow_style=False)
    except Exception:
        lines = [f'version: "{data.get("version", "1.0")}"', "", "rules:"]
        if rules_block:
            for r in rules_block:
                lines.append(f"  - id: {r['id']}")
                lines.append(f"    enabled: {str(r.get('enabled', True)).lower()}")
        else:
            lines[-1] = "rules: []"
        content = "\n".join(lines) + "\n"

    result = write_policy_layer("project", content, workspace)
    if result.get("ok"):
        result["ignored"] = ignored
    return result


#: How many trail rows a session view ships after the Pre/Post merge below.
#: Enough for a whole session's subagents to show up as cards; only the newest
#: _TRAIL_FULL rows keep the raw hook input and full tool output (most of the
#: payload), so a long session stays a few MB instead of ~14.
_TRAIL_ROWS = 2000
_TRAIL_FULL = 250
_TRAIL_CLIP = 600


#: Two hook processes firing for one action land within a second of each other;
#: a legitimate repeat of the same command is slower than this.
_DUPLICATE_WINDOW_S = 10.0


def _drop_duplicate_events(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Collapse the same event logged more than once.

    A hook registered in two settings scopes -- the user's and the project's --
    runs twice for one action, and Claude Code offers no way to tell the copies
    apart at dispatch time. Left alone, one prompt became three turns in the
    session view, each identical, which reads as the agent having said the same
    thing three times.

    Same type and same content within a few seconds is one action. A real
    repeat (the agent running `ls` twice) is either slower than the window or
    genuinely worth showing twice.
    """
    seen: Dict[Tuple[Any, ...], float] = {}
    out: List[Dict[str, Any]] = []
    for ev in events:
        # The phase is part of the key: a fast command's Pre and Post rows land
        # inside the window too, and collapsing them dropped the Pre row -- the
        # one carrying the verdict -- before _merge_tool_phases could fold them.
        key = (str(ev.get("type") or ""), str(ev.get("agentEvent") or ""), str(ev.get("action") or "")[:400],
               # Antigravity numbers its calls: two quick edits to one file are
               # two calls, and both copies of one call carry the same number.
               ev.pop("_agStep", None))
        stamp = _epoch_of(ev.get("_tsRaw"))
        previous = seen.get(key)
        if previous is not None and stamp is not None and abs(previous - stamp) <= _DUPLICATE_WINDOW_S:
            continue
        if stamp is not None:
            seen[key] = stamp
        out.append(ev)
    return out


def _epoch_of(value: Any) -> Optional[float]:
    if not value:
        return None
    from datetime import datetime as _dt
    try:
        return _dt.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except Exception:
        return None


def _fold_antigravity_results(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Put an Antigravity result on the row of the call it belongs to.

    The result is read from the transcript later, as a ``tool_result`` with no
    tool name, so ``_merge_tool_phases`` cannot match it. A result a rule
    flagged keeps its own row: the finding is about the output, not the call."""
    from prismor.runtime.replies import pair_antigravity
    calls = [e for e in events if e.get("_agStep") is not None]
    results = [e for e in events if e.get("_agOutcome")]
    results.sort(key=lambda e: e.get("_tsRaw") or "")  # a background finish goes last
    pairs = pair_antigravity([(_epoch_of(e.get("_tsRaw")), e["_agStep"]) for e in calls],
                             [(e["_agOutcome"]["at"], e["_agOutcome"]["step"]) for e in results])
    folded = set()
    for i, n in pairs.items():
        post, call = results[i], calls[n]
        outcome = post["_agOutcome"]
        arts = call.setdefault("artifacts", {})
        shell = call.get("type") == "shell"
        arts["stdout" if shell else "response"] = _clip(outcome["output"])
        if shell and outcome["exit_code"] is not None:
            arts["exit_code"] = outcome["exit_code"]
        if outcome["failed"]:
            arts["failed"] = True
        call["phases"] = ["PreToolUse", "PostToolUse"]
        if post.get("verdict") == "allowed":
            folded.add(id(post))
        else:
            post["toolTag"] = post.get("toolTag") or call.get("toolTag") or ""
    for ev in events:
        ev.pop("_agOutcome", None)
    return [e for e in events if id(e) not in folded]


def _merge_tool_phases(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Fold a tool call's PreToolUse and PostToolUse rows into one.

    A hooked agent logs both phases of every call, so a session view listing
    raw events showed each command twice -- an unbroken column of pairs that
    reads as a rendering bug and buries anything else. One call is one row:
    the pre-call row carries the verdict (the point of a pre-call check), and
    the post-call row contributes what came back.

    Events arrive newest-first, so the Post phase is seen before its Pre.
    """
    merged: List[Dict[str, Any]] = []
    pending: Dict[Any, Dict[str, Any]] = {}
    for ev in events:
        phase = ev.get("agentEvent") or ""
        key = (ev.get("type"), ev.get("toolTag"), (ev.get("action") or "")[:200])
        if phase == "PostToolUse":
            pending[key] = ev
            continue
        if phase == "PreToolUse" and key in pending:
            post = pending.pop(key)
            for field in ("stdout", "stderr", "response", "content"):
                value = (post.get("artifacts") or {}).get(field)
                if value and field not in (ev.get("artifacts") or {}):
                    ev.setdefault("artifacts", {})[field] = value
            ev["phases"] = ["PreToolUse", "PostToolUse"]
            ev["postHookMs"] = post.get("hookMs")
            ev["postHookInput"] = post.get("hookInput")
        merged.append(ev)
    # A Post with no Pre in this window is still something that happened.
    for leftover in pending.values():
        merged.append(leftover)
    merged.sort(key=lambda e: e.get("tsAbs") or "", reverse=True)
    return merged[:_TRAIL_ROWS]


_EDIT_DIFF_LINES = 400


def _attach_edit_diffs(events: List[Dict[str, Any]]) -> None:
    """Give each file write a unified diff (``diff`` lines, ``diffTruncated``):
    Claude's own patch from the tool result when present, else old/new text
    from the tool input. Same rendering as the session's Changes summary."""
    from prismor.runtime.devlog import _call_diff
    for ev in events:
        inp = ev.pop("_toolInput", None)
        if ev.get("type") != "file_write" or not isinstance(inp, dict):
            continue
        result = None
        resp = (ev.get("artifacts") or {}).get("response")
        if isinstance(resp, str) and resp.startswith("{"):
            try:
                result = json.loads(resp)
            except ValueError:
                result = None
        try:
            lines = _call_diff({"tool": ev.get("toolTag") or "", "input": inp}, result)
        except Exception:
            continue
        if lines:
            ev["diff"] = lines[:_EDIT_DIFF_LINES]
            ev["diffTruncated"] = len(lines) > _EDIT_DIFF_LINES


def _fill_hook_input(conn: sqlite3.Connection, events: List[Dict[str, Any]]) -> None:
    """The JSON every hook of an event got on stdin, for the rows that still
    carry it after ``_slim_old_trail``. A payload can hold a whole screenshot, so
    writing out every row only to trim most of them was the slowest step."""
    for ev in events[:_TRAIL_FULL]:
        for field in ("hookInput", "postHookInput"):
            if not isinstance(ev.get(field), int):
                continue
            row = conn.execute("SELECT raw_json FROM events WHERE id = ?", (ev[field],)).fetchone()
            payload = json.loads(row[0])["metadata"]["raw"] if row else {}
            ev[field] = _strip_images(json.dumps(payload, indent=1, default=str), keep=False)[0][:6000]


def _slim_old_trail(events: List[Dict[str, Any]]) -> None:
    """Rows past the newest _TRAIL_FULL keep what a summary needs (when, what,
    verdict, which subagent) and lose the raw hook payloads and long output."""
    for ev in events[_TRAIL_FULL:]:
        ev.pop("hookInput", None)
        ev.pop("postHookInput", None)
        for run in ev.get("hookRuns") or []:
            for field in ("stdout", "stderr", "content"):
                run.pop(field, None)
        arts = ev.get("artifacts") or {}
        # Prompts stay whole: there are few of them, and a subagent's finish
        # notice arrives as one and carries its final report.
        for field in ("response", "stdout", "stderr", "content", "command"):
            if isinstance(arts.get(field), str) and len(arts[field]) > _TRAIL_CLIP:
                arts[field] = _clip(arts[field], _TRAIL_CLIP)
        if len(ev.get("action") or "") > _TRAIL_CLIP:
            ev["action"] = ev["action"][:_TRAIL_CLIP]


def _attach_matched_patterns(events: List[Dict[str, Any]], workspace: Optional[Path]) -> None:
    """Quote the pattern that fired and the text it hit.

    A finding names its rule but not the line inside it that matched, which
    leaves a blocked row saying "policy said no" over a 400-character command.
    Findings carry their pattern; older blocked rows are re-derived by
    re-running the rule over the event's own text. The stored evidence is cut
    short, so the full command is searched first.
    Guards that are code rather than policy rules (the vault, egress and
    semantic guards) have no pattern to quote and keep none.
    """
    missing = []
    for item in events:
        policy = item.get("policy") or {}
        if policy.get("pattern"):
            _quote_match(item, policy)
        elif item.get("verdict") == "blocked":
            missing.append(item)
    if not missing:
        return
    try:
        from prismor.runtime.policy_engine import PolicyEngine

        engine = PolicyEngine(workspace=workspace) if workspace else PolicyEngine()
        rules = {rule.id: rule for rule in engine.rules}
    except Exception:
        return
    # A finding id carries its rule id with a session prefix and an event index
    # around it ("<session>:dos-resource-exhaustion-136"), so a row whose
    # enrichment lost the rule id is still attributable.
    by_length = sorted(rules, key=len, reverse=True)

    for item in missing:
        policy = item.get("policy") or {}
        raw_id = policy.get("ruleId") or ""
        rule = rules.get(raw_id) or next(
            (rules[rid] for rid in by_length if rid and rid in raw_id), None
        )
        if not rule:
            continue
        pattern = next(filter(None, map(rule.matched_pattern, _checked_texts(item, policy))), None)
        if pattern:
            policy["pattern"] = pattern
            _quote_match(item, policy)


def _checked_texts(item: Dict[str, Any], policy: Dict[str, Any]) -> List[str]:
    artifacts = item.get("artifacts") or {}
    texts = [artifacts.get(k) for k in ("command", "path", "url", "prompt")]
    return [str(t) for t in (*texts, policy.get("evidence")) if t]


def _quote_match(item: Dict[str, Any], policy: Dict[str, Any]) -> None:
    """Set ``matched`` to the words the pattern hit. It stays unset when the
    rule matched a rewritten copy (quotes removed, variables filled in)."""
    for text in _checked_texts(item, policy):
        try:
            hit = re.search(policy["pattern"], text, re.IGNORECASE | re.DOTALL)
        except re.error:
            return
        if hit and hit.group(0).strip():
            policy["matched"] = hit.group(0).strip()[:300]
            return


def _format_duration(seconds: float) -> str:
    if seconds >= 10:
        seconds = round(seconds)  # before splitting, so 119.6s is not "1m 60s"
    if seconds < 60:
        return f"{seconds:.1f}s" if seconds < 10 else f"{round(seconds)}s"
    minutes = int(seconds // 60)
    if minutes < 60:
        return f"{minutes}m {round(seconds % 60)}s"
    return f"{minutes // 60}h {minutes % 60}m"


# How Claude Code logs one hook command's run. Context and system-message
# attachments are not runs: they carry what an earlier run of the same event
# printed, so they are folded into that run.
_HOOK_RUN_OUTCOMES = {"hook_success": "ok", "hook_non_blocking_error": "error",
                      "hook_blocking_error": "blocked", "hook_cancelled": "cancelled"}


def _transcript_hook_runs(transcript: str) -> List[Dict[str, Any]]:
    """Every hook the agent ran, as Claude Code logs it in the transcript: one
    attachment per hook command, with its duration and exit code. Prismor only
    sees its own hook, so this is the one place the third-party ones show up.
    A run's outcome is ok, error, blocked (exit 2: the hook said no), timeout
    (the agent killed it) or cancelled (the turn stopped first)."""
    runs: List[Dict[str, Any]] = []
    try:
        with open(transcript, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if '"hook_' not in line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                att = rec.get("attachment") if isinstance(rec, dict) else None
                kind = str(att.get("type") or "") if isinstance(att, dict) else ""
                if not kind.startswith("hook_"):
                    continue
                if kind not in _HOOK_RUN_OUTCOMES:
                    text = att.get("content")
                    text = "\n".join(map(str, text)) if isinstance(text, list) else str(text or "")
                    owner = next((r for r in reversed(runs) if r["event"] == att.get("hookEvent")), None)
                    if owner is not None and text:
                        owner["content"] = (owner["content"] + "\n" + text if owner["content"] else text)[:4000]
                    continue
                if not att.get("command"):
                    continue  # cancelled before it started: nothing to attribute
                try:
                    ms = int(att.get("durationMs"))
                except (TypeError, ValueError):
                    ms = None
                outcome = "timeout" if att.get("timedOut") else _HOOK_RUN_OUTCOMES[kind]
                runs.append({"toolUseId": att.get("toolUseID") or "", "event": att.get("hookEvent") or "",
                             "name": att.get("hookName") or "", "command": str(att.get("command") or "")[:400],
                             "ms": ms, "exit": str(att.get("exitCode") if att.get("exitCode") is not None else ""),
                             "ok": outcome in ("ok", "blocked"), "outcome": outcome, "ts": rec.get("timestamp") or "",
                             # What the hook sent back: stdout/stderr as printed,
                             # content as the agent put it in the model's context.
                             **{k: str(att.get(k) or "")[:4000] for k in ("stdout", "stderr", "content")}})
    except OSError:
        return []
    return runs


def _hook_identity(command: str) -> str:
    """One hook however it was launched: the same command run from another
    venv or home folder, or with a PYTHONPATH prefix, is the same hook."""
    c = re.sub(r'^(?:[A-Za-z_]\w*=(?:"[^"]*"|\'[^\']*\'|\S+)\s+)+', "", command.strip())
    c = re.sub(r'(["\']?)(?:/|~/|\$\{?\w+\}?/)[^"\'\s]*/([^"\'/\s]+)\1', r"\2", c)
    return re.sub(r"\bpython3?(?:\.\d+)?\b", "python", c)


_HOOK_SCAN_CACHE: Dict[str, Tuple[float, str, List[Dict[str, Any]]]] = {}


def get_hook_stats(hours: int = 24 * 7, root: Optional[Path] = None) -> Dict[str, Any]:
    """Every hook that ran across recent Claude Code sessions: how often, how
    long it made the agent wait, how often it failed, and in which sessions.
    Read from the transcripts (the only record of third-party hooks), each one
    cached by mtime so a refresh re-reads only what changed."""
    import time
    root = root or Path.home() / ".claude" / "projects"
    cutoff = time.time() - hours * 3600
    hooks: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for path in root.glob("*/*.jsonl"):
        try:
            mtime = path.stat().st_mtime
        except OSError:
            continue
        if mtime < cutoff:
            continue
        key = str(path)
        cached = _HOOK_SCAN_CACHE.get(key)
        if not cached or cached[0] != mtime:
            cwd = ""
            try:
                with open(path, encoding="utf-8", errors="replace") as fh:
                    for _, line in zip(range(20), fh):
                        m = re.search(r'"cwd":\s*"([^"]*)"', line)
                        if m:
                            cwd = m.group(1)
                            break
            except OSError:
                pass
            cached = (mtime, cwd, _transcript_hook_runs(key))
            _HOOK_SCAN_CACHE[key] = cached
        _, cwd, runs = cached
        for run in runs:
            hook = hooks.setdefault((run["event"], _hook_identity(run["command"])), {
                "event": run["event"], "name": run["name"], "commands": {},
                "ms": [], "outcomes": {}, "last": "", "sessions": {}})
            hook["commands"][run["command"]] = hook["commands"].get(run["command"], 0) + 1
            sess = hook["sessions"].setdefault(path.stem, {
                "sessionId": path.stem, "cwd": cwd, "runs": 0, "totalMs": 0, "failures": 0, "last": ""})
            sess["runs"] += 1
            if run["ms"] is not None:
                hook["ms"].append(run["ms"])
                sess["totalMs"] += run["ms"]
            hook["outcomes"][run["outcome"]] = hook["outcomes"].get(run["outcome"], 0) + 1
            if run["outcome"] in ("error", "timeout"):
                sess["failures"] += 1
            hook["last"] = max(hook["last"], run["ts"])
            sess["last"] = max(sess["last"], run["ts"])

    def pct(xs: List[int], q: float) -> Optional[int]:
        return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None

    out = []
    for hook in hooks.values():
        ms = sorted(hook.pop("ms"))
        sessions = sorted(hook.pop("sessions").values(), key=lambda x: x["last"], reverse=True)
        runs = sum(x["runs"] for x in sessions)
        # The variant run most often names the hook; the rest are other
        # launches of it (another machine's venv, an env prefix).
        commands = sorted(hook.pop("commands").items(), key=lambda kv: -kv[1])
        outcomes = hook["outcomes"]
        out.append({**hook, "command": commands[0][0], "identity": _hook_identity(commands[0][0]),
                    "variants": [c for c, _ in commands[1:6]],
                    "runs": runs, "sessionCount": len(sessions), "totalMs": sum(ms),
                    "failures": outcomes.get("error", 0) + outcomes.get("timeout", 0),
                    "timeouts": outcomes.get("timeout", 0), "blocked": outcomes.get("blocked", 0),
                    "cancelled": outcomes.get("cancelled", 0),
                    "avgMs": round(sum(ms) / len(ms)) if ms else None, "p50Ms": pct(ms, 0.5),
                    "p95Ms": pct(ms, 0.95), "maxMs": ms[-1] if ms else None, "sessions": sessions[:50]})
    out.sort(key=lambda h: h["totalMs"], reverse=True)
    return {"hours": hours, "hooks": out}


_TOOL_HOOK_EVENTS = ["PreToolUse", "PermissionRequest", "PostToolUse", "PostToolUseFailure"]


def _attach_hook_runs(events: List[Dict[str, Any]], transcript: str) -> None:
    """Give each row the hooks that ran for it, in order: a tool call gets its
    PreToolUse and PostToolUse hooks by tool_use_id; a session or prompt row
    gets the hooks of its own event that ran around it."""
    if not transcript:
        return
    runs = _transcript_hook_runs(transcript)
    by_call: Dict[str, List[Dict[str, Any]]] = {}
    for run in runs:
        if run["event"] in _TOOL_HOOK_EVENTS:
            by_call.setdefault(run["toolUseId"], []).append(run)
            continue
        # A prompt or session hook has no tool_use_id, and the transcript
        # stamps it when the turn lands, after the hooks ran: the nearest row of
        # the same event within a minute is the one it served.
        at = _epoch_of(run["ts"])
        rows = [ev for ev in events if ev.get("agentEvent") == run["event"] and _epoch_of(ev.get("_tsRaw"))]
        near = min(rows, key=lambda ev: abs(_epoch_of(ev.get("_tsRaw")) - at), default=None) if at else None
        if near is not None and abs(_epoch_of(near.get("_tsRaw")) - at) <= 60:
            near.setdefault("hookRuns", []).append(run)
    for ev in events:
        if ev.get("toolUseId") in by_call:
            ev["hookRuns"] = sorted(by_call[ev["toolUseId"]], key=lambda r: (_TOOL_HOOK_EVENTS.index(r["event"]), r["ts"]))


def transcript_refusals(transcript: str) -> List[Dict[str, str]]:
    """The prompts the model provider's safety classifier refused, oldest
    first: the refusal record's uuid and time, the classifier's category, and
    the refused prompt's text. The agent ran nothing for them, and the person
    usually edits and resends, so unmarked they read as near-identical empty
    turns. Claude Code logs each as a system record naming the refused message."""
    found: List[Dict[str, str]] = []
    try:
        with open(transcript, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if "model_refusal_fallback" not in line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if (
                    isinstance(rec, dict)
                    and rec.get("subtype") == "model_refusal_fallback"
                    and rec.get("refusedUserMessageUuid")
                ):
                    tag = re.search(r"Details: `\[([^\]]+)\]`", str(rec.get("content") or ""))
                    found.append({"uuid": str(rec.get("uuid") or ""), "ts": str(rec.get("timestamp") or ""),
                                  "category": tag[1] if tag else "policy",
                                  "refused": str(rec["refusedUserMessageUuid"])})
        if not found:
            return []
        needed = {r["refused"] for r in found}
        texts: Dict[str, str] = {}
        with open(transcript, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if not any(uid in line for uid in needed):
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict) and rec.get("type") == "user" and isinstance((rec.get("message") or {}).get("content"), str):
                    texts[str(rec.get("uuid"))] = rec["message"]["content"].strip()
    except OSError:
        return []
    for r in found:
        r["prompt"] = texts.get(r.pop("refused"), "")
    return found


_PRECHECK_CALL = re.compile(r"""\b(?:prismor|immunity)\s+check\s+(?:-\S+\s+)*(?:"([^"]*)"|'([^']*)'|([^\s;&|]+))""")
_PRECHECK_FINDING = re.compile(
    r"^\[(\w+)\] (.+?)  \((\w+)\)\n(?:  suppressed by .*\n)?  rule: (\S+)  evidence: (.*)$", re.M)
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _attach_prechecks(events: List[Dict[str, Any]]) -> None:
    """Surface `prismor check "<cmd>"` dry runs an agent made from a shell call.

    The agent asks what policy would do and then decides on its own, so the
    verdict that stopped it lived only in the command's output: the trail
    showed an allowed `ls; prismor check ...` row and no hint of why nothing
    ran next. Nothing was blocked, so this never changes the row's verdict.
    """
    for ev in events:
        arts = ev.get("artifacts") or {}
        command = str(arts.get("command") or "")
        if ev.get("type") != "shell" or "check" not in command:
            continue
        checked = [next(g for g in m.groups() if g is not None) for m in _PRECHECK_CALL.finditer(command)]
        if not checked:
            continue
        out = _ANSI.sub("", "\n".join(str(arts.get(f) or "") for f in ("response", "stdout", "stderr")))
        findings = [{"severity": s, "title": t, "verdict": v.lower(), "rule": r, "evidence": e.strip()}
                    for s, t, v, r, e in _PRECHECK_FINDING.findall(out)]
        verdicts = {f["verdict"] for f in findings}
        ev["precheck"] = {
            "checked": checked,
            "findings": findings,
            # Same order as the CLI's exit code: block beats warn beats a clean pass.
            "verdict": "block" if "block" in verdicts else "warn" if findings else
                       ("pass" if "PASS" in out else "unknown"),
        }


def _attach_refusals(events: List[Dict[str, Any]], transcript: str) -> None:
    """Mark each prompt row the safety classifier refused with its category."""
    if not transcript:
        return
    by_text = {r["prompt"]: r["category"] for r in transcript_refusals(transcript) if r["prompt"]}
    for ev in events:
        artifacts = ev.get("artifacts") or {}
        if ev.get("type") != "prompt":
            continue
        # The transcript has the prompt as sent; user_message is it unwrapped.
        for key in ("prompt", "user_message"):
            text = str(artifacts.get(key) or "").strip()
            if text in by_text:
                artifacts["refused"] = by_text[text]
                break


#: Phases the Problems row reads in a session with no transcript. A refusal in
#: any other phase is left as it was recorded.
_SETTLED_PHASES = frozenset(("PreToolUse", "PostToolUse", "PostToolUseFailure", "UserPromptSubmit",
                             "Stop", "SubagentStop"))


def _settle_blocks(events: List[Dict[str, Any]], session_id: str) -> bool:
    """Make "blocked" mean what the Problems row (`devlog.rca`) means, so the two
    show one number: with a transcript, what it shows Prismor refused. A finding
    is saved before a pause or an unlock window lets its call run, and one about
    a command's output cannot stop it, so on its own it says only that a rule
    matched. Without a transcript, a match before the call still counts.

    A refusal with no row here (its timeout left none, or it is older than the
    trail) gets one. Returns False, changing nothing, when there is nothing to
    compare with."""
    from prismor.runtime import devlog
    calls, meta = devlog.session_calls(session_id, links=False)
    prompts = meta.get("refusedPrompts") or []
    if not calls and not prompts:
        return False
    seen = meta.get("source") == "transcript"
    by_key = {c["id"] or c["ts"]: c for c in calls}
    refused = {k: c for k, c in by_key.items() if c["denied"] and c.get("by") in ("prismor", "timeout")}

    def key(ev: Dict[str, Any]) -> Any:
        return ev.get("toolUseId") or ev.get("_tsRaw")

    rows: Dict[Any, Dict[str, Any]] = {}  # the row that stands for each refused call: its pre-call one
    for ev in events:
        if key(ev) in refused and (key(ev) not in rows or ev.get("agentEvent") == "PreToolUse"):
            rows[key(ev)] = ev
    stand_in = {id(ev): refused[k] for k, ev in rows.items()}
    missing = [c for k, c in refused.items() if k not in rows]
    for p in prompts:  # a refused prompt has no id: the prompt row nearest before the refusal
        at = _epoch_of(p["ts"]) or 0
        near = [ev for ev in events if ev.get("type") == "prompt" and id(ev) not in stand_in
                and -1 <= at - (_epoch_of(ev.get("_tsRaw")) or 0) <= 30]
        call = {**p, "tool": "", "detail": "(prompt not sent)"}
        if near:
            stand_in[id(max(near, key=lambda ev: _epoch_of(ev.get("_tsRaw")) or 0))] = call
        else:
            missing.append(call)
    for ev in events:
        call, policy = stand_in.get(id(ev)), ev["policy"]
        if call:
            if ev.get("verdict") != "blocked":  # a guard or a timeout, which saves no finding of its own
                ev["severity"] = "high"
                policy.update(ruleId="", id="", category="runtime_policy", pattern="", when="",
                              title=_refusal_title(call), evidence=_refusal_text(call)["error"])
            ev["verdict"] = "blocked"
            policy.update(action="block", mode="enforce")
        elif ev.get("verdict") == "blocked" and (seen or (
                ev.get("agentEvent") in _SETTLED_PHASES
                # worked out from the session's scope, so there is no finding to compare with
                and policy.get("source") != "inferred-scoped")):
            real = by_key.get(key(ev)) or {}
            ev["verdict"] = "warned"
            ev["outcome"] = ("refused" if real.get("denied")
                             else "ran" if real.get("done") or ev.get("agentEvent") not in ("PreToolUse", "")
                             else "unknown")
    for call in missing:
        text = _refusal_text(call)
        kind = ("prompt" if not call["tool"] else "shell" if call["tool"] == "Bash"
                else "mcp_call" if call["tool"].startswith("mcp__") else "tool_result")
        sub = str(call.get("agent") or "")  # a subagent's transcript is named agent-<id>.jsonl
        events.append({
            "_tsRaw": call["ts"], "ts": _relative_time_store(call["ts"]) if call["ts"] else "",
            "tsAbs": _absolute_time_store(call["ts"]), "type": kind,
            "agentEvent": "PreToolUse" if call["tool"] else "UserPromptSubmit",
            "hookMs": None, "lane": event_lane(kind), "toolTag": call["tool"], "toolUseId": call.get("id"),
            "extension": None, "hookInput": "", "action": f"{kind}: {text['detail']}",
            "artifacts": {"command" if call["tool"] else "prompt": text["detail"],
                          **({"subagent_id": sub[len("agent-"):]} if sub.startswith("agent-") else {})},
            "verdict": "blocked", "severity": "high",
            "policy": {"id": "", "ruleId": "", "category": "runtime_policy", "title": _refusal_title(call),
                       "evidence": text["error"], "action": "block", "mode": "enforce",
                       "source": "transcript", "pattern": "", "when": ""},
        })
    events.sort(key=lambda e: e.get("tsAbs") or "", reverse=True)
    return True


def _refusal_text(call: Dict[str, Any]) -> Dict[str, Any]:
    """The call's text and why it was refused. Masked: a transcript is the agent's own file."""
    from prismor.runtime import devlog
    return devlog._redact(devlog._public(call))


def _refusal_title(call: Dict[str, Any]) -> str:
    return "Prismor's check timed out" if call.get("by") == "timeout" else "Blocked by Prismor"


def _attach_task_durations(
    events: List[Dict[str, Any]], tool_calls: Dict[str, Dict[str, str]]
) -> None:
    """Tie a background task's notification back to the call that started it.

    The notification only says the work ended, and names its launch by an
    opaque tool_use_id.  The call itself is already in the trail, so the join
    gives both the duration and the command a reader can recognise.  A Monitor
    arms without a PreToolUse hook -- Prismor never sees it start -- so it is
    timed from its own first event and marked with a leading "+" rather than
    being timed from someone else's start.
    """
    from datetime import datetime

    def _parse(ts: Any) -> Any:
        try:
            return datetime.fromisoformat(str(ts))
        except Exception:
            return None

    first_seen: Dict[str, Any] = {}
    for item in reversed(events):  # oldest first, so a task's own first event lands first
        artifacts = item.get("artifacts") or {}
        text = artifacts.get("prompt") or artifacts.get("user_message") or ""
        if "<task-notification>" not in text:
            continue
        ended = _parse(item.get("_tsRaw"))
        task_id = (re.search(r"<task-id>(.*?)</task-id>", text) or [None, ""])[1].strip()
        use_id = (re.search(r"<tool-use-id>(.*?)</tool-use-id>", text) or [None, ""])[1].strip()
        call = tool_calls.get(use_id) if use_id else None
        if call:
            artifacts["task_launched_by"] = " - ".join(
                part for part in (call.get("tool"), call.get("detail")) if part
            )
            started = _parse(call.get("ts"))
            if started and ended and ended >= started:
                artifacts["task_took"] = _format_duration((ended - started).total_seconds())
        else:
            artifacts["task_launched_by"] = (
                "not recorded - a Monitor arms without a tool hook"
                if not use_id else f"tool call {use_id} is outside this trail"
            )
            armed = first_seen.get(task_id)
            if armed and ended and ended >= armed:
                artifacts["task_took"] = "+" + _format_duration((ended - armed).total_seconds())
        if task_id and ended and task_id not in first_seen:
            first_seen[task_id] = ended


def get_extension_calls(ext_ids: List[str], session_ids: Optional[List[str]], limit: int = 200) -> List[Dict[str, Any]]:
    """The tool calls an extension caused in the given sessions (every session
    when ``session_ids`` is None, a multi-second scan), newest first, with the
    input the agent passed to each one."""
    db = prismor_home() / "prismor.db"
    if not ext_ids or session_ids == [] or not db.exists():
        return []
    conn = _connect_ro(db)
    if conn is None:
        return []
    wanted, out, seen = set(ext_ids), [], set()
    if session_ids is None:
        where = "(" + " OR ".join(["raw_json LIKE ?"] * len(wanted)) + ")"
        params = ['%"id": ' + json.dumps(i) + "%" for i in wanted]
    else:
        where = "session_id IN (%s) AND raw_json LIKE '%%\"extension\"%%'" % ",".join("?" * len(session_ids))
        params = list(session_ids)
    try:
        rows = conn.execute("SELECT session_id, ts, raw_json FROM events WHERE agent_event = 'PreToolUse' AND "  # identifiers are constants/quoted, values bound  # nosec B608
                            + where + " ORDER BY id DESC", params)
        for row in rows:
            try:
                raw = json.loads(row["raw_json"] or "{}")
            except ValueError:
                continue
            meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
            ext = meta.get("extension") if isinstance(meta.get("extension"), dict) else {}
            if ext.get("id") not in wanted:
                continue
            hook = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
            # The dispatcher can store one call twice; the tool_use_id says so.
            if hook.get("tool_use_id"):
                if hook["tool_use_id"] in seen:
                    continue
                seen.add(hook["tool_use_id"])
            out.append({"session": row["session_id"], "ts": row["ts"], "agent": raw.get("agent") or "",
                        "tool": meta.get("tool_name") or hook.get("tool_name") or raw.get("type") or "",
                        "via": ext.get("via") or "",
                        "input": json.dumps(hook.get("tool_input", raw.get("command") or raw.get("url") or ""),
                                            indent=1, default=str)[:4000]})
            if len(out) >= limit:
                break
    finally:
        conn.close()
    return out


def get_hook_calls(session_ids: List[str], matcher: str, limit: int = 200) -> List[Dict[str, Any]]:
    """The tool calls a PreToolUse/PostToolUse hook ran around in the given
    sessions: every call whose tool name the hook's matcher selects ("" or "*"
    is every tool), newest first, with the input the agent passed."""
    db = prismor_home() / "prismor.db"
    if not session_ids or not db.exists():
        return []
    try:
        pat = None if matcher in ("", "*") else re.compile(matcher)
    except re.error:
        pat = re.compile(re.escape(matcher))
    conn = _connect_ro(db)
    if conn is None:
        return []
    out, seen = [], set()
    try:
        rows = conn.execute("SELECT session_id, ts, raw_json FROM events WHERE agent_event = 'PreToolUse' AND "  # placeholders only, values bound  # nosec B608
                            "session_id IN (%s) ORDER BY id DESC" % ",".join("?" * len(session_ids)), list(session_ids))
        for row in rows:
            try:
                raw = json.loads(row["raw_json"] or "{}")
            except ValueError:
                continue
            meta = raw.get("metadata") if isinstance(raw.get("metadata"), dict) else {}
            hook = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
            tool = str(meta.get("tool_name") or hook.get("tool_name") or "")
            if not tool or (pat is not None and not pat.fullmatch(tool)):
                continue
            if hook.get("tool_use_id"):
                if hook["tool_use_id"] in seen:
                    continue
                seen.add(hook["tool_use_id"])
            out.append({"session": row["session_id"], "ts": row["ts"], "agent": raw.get("agent") or "",
                        "tool": tool, "via": "",
                        "input": json.dumps(hook.get("tool_input", raw.get("command") or raw.get("url") or ""),
                                            indent=1, default=str)[:4000]})
            if len(out) >= limit:
                break
    finally:
        conn.close()
    return out


@_reports_failed_reads
def get_session_scoped_detail(workspace: Path, session_id: str) -> Dict[str, Any]:
    """Return scoped rules + recent blocked findings for a session."""
    from prismor.runtime.attribution import prompt_label
    from prismor.runtime.devlog import antigravity_input
    from prismor.runtime.replies import antigravity_outcome
    from prismor.runtime.scoped_agent import load_scoped_rules, check_scoped_rules
    scoped = load_scoped_rules(workspace, session_id)

    recent_blocked: List[Dict[str, Any]] = []
    recent_events: List[Dict[str, Any]] = []
    # The tool call behind each tool_use_id, so a background task's
    # notification can say how long the work took and what actually launched
    # it, instead of quoting an opaque id.
    tool_calls: Dict[str, Dict[str, str]] = {}
    transcript = ""
    db = prismor_home() / "prismor.db"
    if db.exists():
        try:
            conn = sqlite3.connect(str(db), check_same_thread=False)
            conn.row_factory = sqlite3.Row
            timings = _hook_timings(conn, session_id)
            cur = conn.cursor()
            cur.execute(
                """
                WITH numbered AS (
                    SELECT ts, ROW_NUMBER() OVER (ORDER BY id) - 1 AS rn
                    FROM events WHERE session_id = ?
                )
                SELECT f.title, f.category, f.severity, f.evidence, e.ts
                FROM findings f
                LEFT JOIN numbered e ON e.rn = COALESCE(f.event_index, 0)
                WHERE f.session_id = ?
                  -- warn/observe findings let the call through; not blocks.
                  AND NOT (json_valid(f.enrichment_json) AND (
                      COALESCE(NULLIF(json_extract(f.enrichment_json, '$.mode'), ''), 'enforce') <> 'enforce'
                      OR COALESCE(NULLIF(json_extract(f.enrichment_json, '$.action'), ''), 'block') <> 'block'
                      OR COALESCE(json_extract(f.enrichment_json, '$.contextInert'), 0)))
                ORDER BY e.ts DESC LIMIT 5
                """,
                # Numbering the session's events once is linear. Counting the
                # earlier events per (finding, event) pair was cubic and took
                # ~9s on a session with 800 findings, past the page's timeout.
                (session_id, session_id),
            )
            recent_blocked = [
                {"title": r[0], "category": r[1], "severity": r[2], "evidence": r[3], "ts": r[4]}
                for r in cur.fetchall()
            ]
            for row in conn.execute(
                """
                WITH numbered_events AS (
                    SELECT e.*,
                           ROW_NUMBER() OVER (PARTITION BY e.session_id ORDER BY e.id) - 1 AS rn
                    FROM events e
                    WHERE e.session_id = ?
                )
                SELECT e.id, e.ts, e.type, e.agent_event, e.command_text, e.path_text,
                       e.url_text, e.raw_json, e.rn,
                       f.finding_id, f.severity, f.category, f.title, f.evidence,
                       f.enrichment_json
                FROM numbered_events e
                LEFT JOIN findings f ON f.session_id = e.session_id AND f.event_index = e.rn
                ORDER BY e.ts DESC
                LIMIT 20000
                """,
                (session_id,),
            ):
                raw = {}
                try:
                    raw = json.loads(row["raw_json"] or "{}")
                except Exception:
                    raw = {}
                meta = raw.get("metadata", {}) if isinstance(raw, dict) else {}
                tool_tag = meta.get("tool_name") if isinstance(meta, dict) else ""
                hook_payload = meta.get("raw") if isinstance(meta, dict) else None
                if isinstance(hook_payload, dict) and hook_payload.get("transcript_path"):
                    transcript = transcript or str(hook_payload["transcript_path"])
                if isinstance(hook_payload, dict) and hook_payload.get("tool_use_id"):
                    # Rows arrive newest first, so the last write is the call itself.
                    tool_calls[str(hook_payload["tool_use_id"])] = {
                        "ts": row["ts"],
                        "tool": tool_tag or hook_payload.get("tool_name") or "",
                        "detail": " ".join(
                            str(row["command_text"] or row["path_text"] or row["url_text"] or "").split()
                        )[:300],
                    }
                finding_id = row["finding_id"]
                severity = row["severity"]
                category = row["category"]
                title = row["title"]
                evidence = row["evidence"]
                enrichment = {}
                if row["enrichment_json"]:
                    try:
                        enrichment = json.loads(row["enrichment_json"])
                    except Exception:
                        enrichment = {}
                verdict = "blocked" if finding_id else "allowed"
                if not finding_id and scoped and isinstance(raw, dict):
                    inferred = check_scoped_rules(scoped, raw, session_id=session_id)
                    if inferred:
                        finding_id = inferred.get("id") or "scoped-agent"
                        severity = inferred.get("severity") or "HIGH"
                        category = inferred.get("category") or "scoped_agent"
                        title = inferred.get("title") or "Scoped agent policy blocked this event"
                        evidence = inferred.get("evidence") or ""
                        enrichment = {
                            "ruleId": inferred.get("ruleId"),
                            "action": inferred.get("action"),
                            "mode": inferred.get("mode"),
                            "source": "inferred-scoped",
                        }
                        verdict = "blocked"
                if verdict == "blocked" and not _enforced(enrichment):
                    verdict = "warned"
                artifacts = event_artifacts(raw)
                # A prompt has no command, path or url, so the trail used to
                # describe the most informative event in a session as the bare
                # word "prompt".
                detail = (row["command_text"] or row["path_text"] or row["url_text"]
                          or prompt_label(artifacts.get("prompt") or "")
                          or artifacts.get("prompt") or artifacts.get("response") or "")
                recent_events.append({
                    "_tsRaw": row["ts"],
                    "ts": _relative_time_store(row["ts"]) if row["ts"] else "",
                    "tsAbs": _absolute_time_store(row["ts"]),
                    "type": row["type"] or "",
                    "agentEvent": row["agent_event"] or "",
                    "hookMs": (timings.get((session_id, row["ts"])) or {}).get("hookMs"),
                    "lane": event_lane(row["type"] or "", meta if isinstance(meta, dict) else {}),
                    "artifacts": artifacts,
                    "toolTag": tool_tag or "",
                    "extension": meta.get("extension") if isinstance(meta, dict) else None,
                    "toolUseId": hook_payload.get("tool_use_id") if isinstance(hook_payload, dict) else None,
                    # The event's row id until _fill_hook_input writes the text.
                    "hookInput": row["id"] if isinstance(hook_payload, dict) else "",
                    # Full tool_input for _attach_edit_diffs; dropped before the response.
                    "_toolInput": (hook_payload.get("tool_input") or antigravity_input(hook_payload)
                                   if isinstance(hook_payload, dict) else None),
                    "_agStep": (hook_payload.get("stepIdx") if isinstance(hook_payload, dict)
                                and row["agent_event"] == "PreToolUse" else None),
                    "_agOutcome": antigravity_outcome(raw) if isinstance(raw, dict) else None,
                    "action": (f"{row['type']}: {' '.join(str(detail).split())[:4000]}"
                               if detail else (row["type"] or "event")),
                    "verdict": verdict,
                    "severity": (severity or "low").lower(),
                    "policy": {
                        "id": finding_id or "",
                        "ruleId": enrichment.get("ruleId") or finding_id or "",
                        "category": category or "",
                        "title": title or "",
                        "evidence": evidence or "",
                        "action": enrichment.get("action") or ("block" if verdict == "blocked" else ""),
                        "mode": enrichment.get("mode") or "",
                        "source": enrichment.get("source") or ("finding" if finding_id else ""),
                        "pattern": enrichment.get("pattern") or "",
                        "when": enrichment.get("when") or "",
                    },
                })
            recent_events = _merge_tool_phases(_drop_duplicate_events(
                _fold_antigravity_results(recent_events)))
            _attach_task_durations(recent_events, tool_calls)
            _attach_hook_runs(recent_events, transcript)
            _attach_refusals(recent_events, transcript)
            _attach_matched_patterns(recent_events, workspace)
            _attach_prechecks(recent_events)
            _attach_edit_diffs(recent_events)
            if _settle_blocks(recent_events, session_id):
                recent_blocked = []  # read from the findings, so it lists calls that ran
            _slim_old_trail(recent_events)
            _fill_hook_input(conn, recent_events)
            # Dedupe on the raw timestamp: recent_blocked carries it, while an
            # event's "ts" is relative ("1m ago"), so the two never matched and
            # every block was listed twice.
            block_keys = {
                (item.get("title") or "", item.get("evidence") or "", item.get("ts") or "")
                for item in recent_blocked
            }
            for item in recent_events:
                policy = item.get("policy") or {}
                if item.get("verdict") != "blocked":
                    continue
                block = {
                    "title": policy.get("title") or "Blocked by runtime policy",
                    "category": policy.get("category") or "runtime_policy",
                    "severity": item.get("severity") or "high",
                    "evidence": policy.get("evidence") or item.get("action") or "",
                    "ts": item.get("ts") or "",
                }
                key = (block["title"], block["evidence"], item.get("_tsRaw") or "")
                if key not in block_keys:
                    recent_blocked.append(block)
                    block_keys.add(key)
            for item in recent_events:
                item.pop("_tsRaw", None)
            conn.close()
        except sqlite3.Error as exc:
            _read_failed(db, exc)
        except Exception:
            pass

    return {
        "session_id": session_id,
        "scoped": scoped,
        "paused": bool(scoped.get("paused")) if scoped else False,
        "policy_precedence": get_policy_precedence(workspace, scoped),
        "recent_blocked": recent_blocked,
        "recent_events": recent_events,
    }


def update_session_control(
    workspace: Path, session_id: str, action: str, data: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    """Control session immunity.  action: 'pause' | 'resume' | 'clear' | 'update'"""
    from prismor.runtime.scoped_agent import load_scoped_rules, save_scoped_rules, clear_scoped_rules

    if action == "clear":
        clear_scoped_rules(workspace, session_id)
        return {"ok": True, "action": "clear"}

    if action == "pause":
        scoped: Dict[str, Any] = load_scoped_rules(workspace, session_id) or {}
        scoped["paused"] = True
        save_scoped_rules(workspace, session_id, scoped)
        return {"ok": True, "action": "pause", "scoped": scoped}

    if action == "resume":
        scoped = load_scoped_rules(workspace, session_id) or {}
        scoped["paused"] = False
        save_scoped_rules(workspace, session_id, scoped)
        return {"ok": True, "action": "resume", "scoped": scoped}

    if action == "update" and data:
        scoped = load_scoped_rules(workspace, session_id) or {}
        for field in ("allowed_tools", "deny_tools", "deny_network", "allowed_paths"):
            if field in data:
                scoped[field] = data[field]
        # An operator edit is authoritative: the hook stops auto-widening the
        # scope on later prompts once a human has shaped it by hand.
        scoped["operator_edited"] = True
        save_scoped_rules(workspace, session_id, scoped)
        return {"ok": True, "action": "update", "scoped": scoped}

    return {"ok": False, "error": f"unknown action: {action}"}
