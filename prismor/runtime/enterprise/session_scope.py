"""Tell the console when it holds only part of a session.

Scope is decided per call, from the folder the call runs in (workspace_scope).
A session that moves between an org repo and a personal folder is therefore
uploaded in part, and the console showed that part as if it were all of it: a
session with blocked calls could read "0 blocked".

So a session with calls on both sides sends one marker, once. It says that some
of the session stayed on the device and nothing else: no folder, no reason, no
count. A session that never left personal folders sends nothing at all, so the
org learns nothing about work it could not already see part of.

The marker is an ``agent_activity`` record with a count of 0. Every console,
updated or not, already keeps those out of findings, trails and call counts.

ponytail: a project hook pinned to an org repo reports a call that a global hook
sees in a personal folder (the agent moved out of the repo). That call was sent,
and the session is still marked. Needs a per-call record on both sides to tell.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from prismor.runtime.enterprise import identity as _identity

PARTIAL_CATEGORY = "partial_session"
_MANAGED, _LOCAL, _SENT = "managed", "local", "sent"
# ponytail: the newest 500 sessions. One that pauses while 500 others run is
# forgotten and could be marked twice, which the console shows as once.
_KEEP = 500


def _path() -> Path:
    return _identity.prismor_home() / "session-scopes.json"


def _reported_by_other_hook(event: Dict[str, Any]) -> bool:
    """A project hook pinned to a personal folder sees calls the agent makes in
    an org repo below it. The global hook reports those from the repo."""
    from prismor.runtime.enterprise.workspace_scope import is_managed
    meta = event.get("metadata")
    cwd = meta.get("cwd") if isinstance(meta, dict) else None
    if not isinstance(cwd, str) or not cwd:
        return False
    here = Path(cwd)
    root = next((p for p in (here, *here.parents) if (p / ".git").exists()), here)
    return is_managed(root)


def note(event: Dict[str, Any], *, session_id: Optional[str], managed: bool,
         agent: Optional[str] = None, agent_name: Optional[str] = None,
         timeout: float = 2.0) -> bool:
    """Record which side of the org boundary this call was on, and send the
    marker the first time a session has been on both. True when it was sent;
    a failed upload is spooled by the uploader. Never raises."""
    try:
        from prismor.runtime.enterprise.heartbeat import is_call
        if not session_id or not (event.get("type") == "prompt" or is_call(event)):
            return False
        if not _identity.is_enrolled() or _identity.revoked_backoff_active():
            return False
        side = _MANAGED if managed else _LOCAL
        # Almost every call repeats what is already noted: no lock, no write.
        try:
            if json.loads(_path().read_text(encoding="utf-8")).get(session_id) in (side, _SENT):
                return False
        except (OSError, ValueError, AttributeError):
            pass
        if not managed and _reported_by_other_hook(event):
            return False
        from prismor.runtime.store import locked_json_update
        with locked_json_update(_path()) as seen:
            before = seen.pop(session_id, None)
            crossed = before in (_MANAGED, _LOCAL) and before != side
            seen[session_id] = _SENT if crossed or before == _SENT else side
            for old in list(seen)[:-_KEEP]:
                del seen[old]
        try:
            _path().chmod(0o600)
        except OSError:
            pass
        if not crossed:
            return False
        record: Dict[str, Any] = {
            "schema": "prismor.runtime.telemetry.v1",
            "event_id": "evt_" + uuid.uuid4().hex,
            "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "type": "agent_activity",
            "verdict": "observed",
            "category": PARTIAL_CATEGORY,
            "title": "Part of this session stayed on the device",
            "agent": agent,
            "session_id": session_id,
            "count": 0,
            "redacted": True,
        }
        if agent_name:
            record["agent_name"] = agent_name
        # Sent now, not left for the next heartbeat: a session that stays in a
        # personal folder may never have one. Spooled if the upload fails.
        from prismor.runtime.sinks import upload_telemetry
        upload_telemetry([record], timeout=timeout)
        return True
    except Exception:
        return False
