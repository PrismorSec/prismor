"""Per-tool-call volume heartbeat — makes "tool calls inspected" a real number.

Findings-only telemetry tells the org what was *flagged*; it says nothing about
how much the agent actually did. This module counts every tool call once (see
``is_call``) locally and, at most once per ``FLUSH_INTERVAL`` seconds, uploads one
``agent_activity`` record *per agent instance* carrying the accumulated count.
The control plane sums the ``count`` column for the "tool calls inspected" KPI.

Counts are keyed per agent instance (``<framework>|<name>``) so a fleet of many
agents on the same framework reports separate volume — "checkout-bot did 400
calls, support-bot did 30" — instead of one indistinguishable device total. An
unnamed agent uses the empty name (key ``<framework>|``).

Privacy: the heartbeat carries *only* a number plus the same metadata enums as
any redacted record (agent id, agent name, session id). No commands, paths, or
content — it is volume, not activity detail.

Cost: one lock-guarded JSON read/write per tool call (sub-millisecond) and one
HTTP POST per minute at most, with the same short-timeout + offline-spool
semantics as finding telemetry (prismor/runtime/sinks.upload_telemetry). Failures never
raise into the hook path.
"""
from __future__ import annotations

import functools

import atexit
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from prismor.runtime.enterprise import identity as _identity

FLUSH_INTERVAL = 60.0
# How often a device_status record (version, install kind, per-agent hook
# coverage) rides along with a flush. The console's coverage view and
# version-drift tile read it; hourly is plenty for both.
STATUS_INTERVAL = 3600.0


def _unsupported_agents():
    """Installed agents no Prismor surface can reach (see surfaces.unsupported_present)."""
    try:
        from prismor.runtime.surfaces import unsupported_present
        return unsupported_present()
    except Exception:
        return []


def device_status_record(workspace: Optional[Path] = None) -> Dict[str, Any]:
    """What the console needs to answer "is this machine covered?": the
    running version, whether it is a system (every-user) or per-user install,
    and for each agent found on the machine whether a Prismor hook covers it
    machine-wide, and which hook events route to it. Agent and event names
    only; no paths, commands or user data.

    ``workspace`` is the repo this report is sent from. A project-scope hook
    there is reported as ``via: project`` (one repo, not the machine) instead
    of as no hook at all, which is what a project-only setup looked like."""
    import uuid
    from prismor.runtime import __version__, system_install
    from prismor.runtime import wsl as _wsl
    from prismor.runtime.hooks import SYSTEM_HOOK_PATHS, coverage, hook_installed, prismor_hook_events
    home = Path.home()
    agents: Dict[str, Any] = {}
    # An agent key is a workload, not a machine. Scanning here reported the
    # host's hooks under the key's name: the Cowork plugin, run by the desktop
    # app on a laptop, counted that laptop a second time.
    scan = _identity._env_identity() is None
    try:
        for agent, cov in (coverage(home).items() if scan else ()):
            system = agent in SYSTEM_HOOK_PATHS and hook_installed(agent, "system", home)
            via = "system" if system else ("global" if cov.get("global") and not cov.get("foreign")
                                           else ("project" if cov.get("project") else None))
            # Project-only hooks guard one repo, so they don't count as covering the machine.
            agents[agent] = {"covered": via in ("system", "global"), "via": via}
            events = prismor_hook_events(agent, via, home) if via else []
            if events:
                agents[agent]["events"] = events
        if scan and workspace is not None and Path(workspace).resolve() != home.resolve():
            for agent, cov in coverage(Path(workspace)).items():
                if cov.get("project") and (agents.get(agent) or {}).get("via") is None:
                    agents[agent] = {"covered": False, "via": "project"}
                    events = prismor_hook_events(agent, "project", Path(workspace))
                    if events:
                        agents[agent]["events"] = events
    except Exception:
        pass
    mode = _hook_mode(agents, workspace or home) if scan else None
    proxy = None
    try:
        from prismor.runtime.enterprise import proxy_route
        proxy = proxy_route.status() if scan else None
    except Exception:
        pass
    return {
        "schema": "prismor.runtime.telemetry.v1",
        "event_id": "evt_" + uuid.uuid4().hex,
        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "type": "device_status",
        "verdict": "observed",
        "title": "Device status",
        "redacted": True,
        "detail": {
            "prismor_version": __version__,
            "install": "system" if system_install.is_system_managed() else "user",
            # "wsl", not "linux", inside WSL (as Claude Code reports it): such a
            # session is governed by the distro's /etc, not the Windows host's.
            "platform": _wsl.platform_name(),
            **({"wsl_distro": _wsl.distro_name()} if _wsl.distro_name() else {}),
            # The shell hooks run under. bash 3.2 + a UTF-8 locale mangled
            # cloaked commands (#1041); this makes that visible per device.
            "shell": shell_info(),
            **({"agents": agents,
                "unguarded": sorted(a for a, v in agents.items() if not v["covered"]),
                "unsupported": _unsupported_agents()} if scan else {}),
            # observe | enforce | mixed: what the hooks above were installed
            # with, so the console has a mode before the first finding arrives.
            **({"mode": mode} if mode else {}),
            # Only while the org routes agents through the local proxy.
            **({"proxy": proxy} if proxy else {}),
        },
    }


@functools.lru_cache(maxsize=1)
def _bash_version() -> Optional[str]:
    import subprocess
    try:
        out = subprocess.run(["bash", "-c", 'printf %s "$BASH_VERSION"'], capture_output=True,
                             text=True, timeout=3).stdout.strip()
    except Exception:
        return None
    return out[:40] or None


def shell_info() -> Dict[str, Any]:
    """bash version and the character locale this process (a hook) sees.

    Only the locale name, never other environment values."""
    import os
    loc = next((os.environ[k] for k in ("LC_ALL", "LC_CTYPE", "LANG") if os.environ.get(k)), "")
    return {"bash": _bash_version(), "locale": loc[:40] or "C (unset)"}


def _hook_mode(agents: Dict[str, Any], workspace: Path) -> Optional[str]:
    """The --mode the reported hooks run with, across the agents in ``agents``
    at the scope each one is reported via. None when none says."""
    try:
        from prismor.runtime.hooks import hook_health
        seen = {(c["agent"], c["scope"]): c.get("mode") for c in hook_health(workspace)
                if c.get("configured")}
    except Exception:
        return None
    modes = {seen.get((a, v.get("via"))) for a, v in agents.items() if v.get("via") in ("global", "project")}
    modes &= {"observe", "enforce"}
    if not modes:
        return None
    return modes.pop() if len(modes) == 1 else "mixed"


def request_status() -> None:
    """Send a device_status with the next flush instead of at the next hour."""
    path = _counter_path()
    try:
        from prismor.runtime.store import file_lock
        with file_lock(path):
            data = _load(path)
            data["last_status"] = 0
            path.write_text(json.dumps(data), encoding="utf-8")
            path.chmod(0o600)
    except OSError:
        pass


def status_record_once(workspace: Optional[Path] = None, force: bool = False) -> Optional[Dict[str, Any]]:
    """A device_status record if this device has not sent one yet (or
    ``force``), marking it sent so the hourly heartbeat carries on from here.
    None otherwise. Never raises.

    The console's Coverage and Mode come from this record, and it otherwise
    waited for the first heartbeat flush: a device that had just enrolled, or
    whose first upload was a blocked call, showed "coverage not reported"."""
    if not _identity.load_identity():
        return None
    path = _counter_path()
    try:
        from prismor.runtime.store import file_lock
        path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(path):
            data = _load(path) if path.exists() else {"v": 2, "counters": {}}
            if not force and float(data.get("last_status") or 0) > 0:
                return None
            data["last_status"] = time.time()
            data.setdefault("last_flush", time.time())
            data["v"] = 2
            path.write_text(json.dumps(data), encoding="utf-8")
            try:
                path.chmod(0o600)
            except OSError:
                pass
        return device_status_record(workspace)
    except Exception:
        return None

# Bound the counter file + flush fan-out. A single device running >64 distinct
# agent instances is not a real topology (instances spread across a fleet of
# devices); overflow folds into the framework-level key so volume is never lost,
# only its per-instance attribution past the cap.
MAX_COUNTER_KEYS = 64

# Exit flush: short, so a dead control plane can't hold the process open long.
EXIT_FLUSH_TIMEOUT = 3.0

_exit_flush_registered = False


def _counter_path() -> Path:
    return _identity.prismor_home() / "heartbeat.json"


def _counter_key(agent: Optional[str], agent_name: Optional[str]) -> str:
    return f"{agent or ''}|{agent_name or ''}"


def _load(path: Path) -> Dict[str, Any]:
    """Load the counter file, migrating the v1 flat shape to v2 keyed counters.

    v1: {"count": N, "agent": a, "session_id": s, "last_flush": t}
    v2: {"v": 2, "last_flush": t, "counters": {"<framework>|<name>": {count, session_id}}}
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"v": 2, "last_flush": time.time(), "counters": {}}
    if not isinstance(data, dict):
        return {"v": 2, "last_flush": time.time(), "counters": {}}
    if data.get("v") == 2 and isinstance(data.get("counters"), dict):
        return data
    # Migrate v1 → v2: fold the flat counter into a single framework-level key.
    counters: Dict[str, Any] = {}
    count = int(data.get("count", 0) or 0)
    if count > 0:
        key = _counter_key(data.get("agent"), "")
        counters[key] = {"count": count, "session_id": data.get("session_id")}
    return {"v": 2, "last_flush": float(data.get("last_flush", time.time())), "counters": counters}


# What an event is about when it is not a tool call. The console has a similar
# list for the rows it receives (NOT_A_CALL in its lib/extended-capture.ts).
_NOT_CALL_TYPES = frozenset({
    "prompt", "assistant_response", "assistant_interim", "model_refusal", "memory",
    "subagent_stop", "cloak", "decision_outcome", "hook_decision", "config",
    "skill_manifest", "rate_limit", "mcp_repeat", "mcp_tools", "spend_budget",
    "model_policy", "mcp_allowlist",
})
_NOT_CALL_EVENTS = frozenset({
    "permissionrequest", "subagentstart", "subagentstop", "sessionstart", "sessionend",
    "stop", "notification", "precompact", "sandboxdenied", "sandboxegress",
})
# Text a transcript surface screens again on every turn.
_NOT_CALL_SOURCES = frozenset({"assistant", "user_message", "previous_tool_output", "tool_result"})


def is_call(event: Dict[str, Any]) -> bool:
    """Whether this event is the one that counts its tool call.

    Agents report a call before it runs and again after it, and prompts and
    replies come through the same evaluation. Counting every event showed about
    twice the calls. Every hook set Prismor installs reports before the call, so
    only an event known to be something else is left out: an agent that names no
    event keeps its count.
    ponytail: a Cursor hook file older than its preToolUse entry reports edits
    only afterwards, and those are missed until the hooks are reinstalled."""
    meta = event.get("metadata")
    meta = meta if isinstance(meta, dict) else {}
    if event.get("type") in _NOT_CALL_TYPES or str(meta.get("source") or "") in _NOT_CALL_SOURCES:
        return False
    if meta.get("provider_side") or meta.get("acp_observed"):
        return True  # ran where Prismor could not see it start; this is its one report
    name = str(event.get("agent_event") or "").lower().replace("_", "")
    return not (name.startswith(("post", "after")) or name.endswith(".after") or name in _NOT_CALL_EVENTS)


def record_call(
    agent: Optional[str] = None,
    session_id: Optional[str] = None,
    agent_name: Optional[str] = None,
    calls: int = 1,
) -> None:
    """Count one inspected tool call for one agent instance. ``calls=0`` notes
    that the session was active without one. Never raises; no-op when not
    enrolled."""
    if not _identity.is_enrolled():
        return
    path = _counter_path()
    try:
        from prismor.runtime.store import file_lock
        path.parent.mkdir(parents=True, exist_ok=True)
        with file_lock(path):
            data = _load(path)
            counters: Dict[str, Any] = data.setdefault("counters", {})
            key = _counter_key(agent, agent_name)
            # Cap: an instance past the limit folds into the framework key so
            # its volume still counts, bounding file size and flush fan-out.
            if key not in counters and len(counters) >= MAX_COUNTER_KEYS:
                key = _counter_key(agent, "")
            slot = counters.setdefault(key, {"count": 0, "session_id": None})
            slot["count"] = int(slot.get("count", 0)) + calls
            if session_id:
                slot["session_id"] = session_id
                # Per-session counts: one instance can run two sessions in the
                # same minute, and crediting both to the last one put volume on
                # the wrong session. ponytail: 50 sessions per slot, the rest
                # land on the last session as before.
                per = slot.setdefault("sessions", {})
                if session_id in per or len(per) < 50:
                    per[session_id] = int(per.get(session_id, 0)) + calls
            data.setdefault("last_flush", time.time())
            data["v"] = 2
            path.write_text(json.dumps(data), encoding="utf-8")
            try:  # audit #18: keep session metadata 0600, not world-readable
                path.chmod(0o600)
            except OSError:
                pass
    except OSError:
        pass


def _session_counts(slot: Dict[str, Any]) -> list:
    """[(session_id, count)] for one counter slot. Calls not in the per-session
    map (older counter files, sessions past the cap, calls with no session)
    go to the slot's last session, as before. A session that only had prompts is
    reported with 0, so it still counts as an active session."""
    total = int(slot.get("count", 0) or 0)
    per = {k: int(v) for k, v in (slot.get("sessions") or {}).items()}
    rest = total - sum(per.values())
    if rest > 0:
        last = slot.get("session_id")
        per[last] = per.get(last, 0) + rest
    return list(per.items())


def maybe_flush(now: Optional[float] = None, force: bool = False, timeout: float = 6.0,
                workspace: Optional[Path] = None) -> bool:
    """Upload the accumulated counts as one agent_activity record *per agent
    instance*, at most once per FLUSH_INTERVAL. Returns True if a flush was
    attempted. Never raises.

    Counters are reset *before* the upload; on failure the records land in the
    offline spool (see sinks.upload_telemetry), so counts are never lost and
    never double-sent. All per-instance records ship in one batched upload.
    ``force`` skips the interval (process exit).
    """
    ident = _identity.load_identity()
    if not ident or _identity.revoked_backoff_active():
        return False
    if not force:
        from prismor.runtime.hook_failclosed import time_left
        left = time_left()
        if left is not None:
            if left <= 2.5:
                from prismor.runtime import perf
                perf.degraded("heartbeat:budget")
                return False
            timeout = min(timeout, max(0.5, left - 1.5))

    path = _counter_path()
    records: list = []
    try:
        from prismor.runtime.store import file_lock
        if not path.exists():
            return False
        with file_lock(path):
            data = _load(path)
            counters: Dict[str, Any] = data.get("counters", {}) or {}
            last = float(data.get("last_flush", 0))
            last_status = float(data.get("last_status", 0))
            t = time.time() if now is None else now
            if not force and (t - last) < FLUSH_INTERVAL:
                return False
            send_status = (t - last_status) >= STATUS_INTERVAL
            import uuid
            for key, slot in counters.items():
                agent, _, agent_name = key.partition("|")
                for session_id, count in _session_counts(slot):
                    rec = {
                        "schema": "prismor.runtime.telemetry.v1",
                        "event_id": "evt_" + uuid.uuid4().hex,
                        "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                        "type": "agent_activity",
                        "verdict": "observed",
                        "title": "Agent activity heartbeat",
                        "agent": agent or None,
                        "session_id": session_id,
                        "count": count,
                        "redacted": True,
                    }
                    if agent_name:
                        rec["agent_name"] = agent_name
                    records.append(rec)
            # Reset all counters, keep the flush (and status) timestamps.
            path.write_text(
                json.dumps({"v": 2, "last_flush": t, "counters": {},
                            "last_status": t if send_status else last_status}), encoding="utf-8"
            )
            try:  # audit #18
                path.chmod(0o600)
            except OSError:
                pass
    except (OSError, ValueError):
        return False

    if send_status:
        try:
            records.append(device_status_record(workspace))
        except Exception:
            pass  # status is bookkeeping; never let it cost the heartbeat
    # Always call through, even with no counts of our own: upload_telemetry
    # drains the telemetry spool, and findings now ride that spool instead of
    # one POST each. This tick is what ships them.
    try:
        from prismor.runtime.sinks import upload_telemetry
        upload_telemetry(records, timeout=timeout)
    except Exception as exc:  # spooled by upload_telemetry; just note it
        sys.stderr.write(f"[prismor] heartbeat upload deferred: {exc}\n")
    return True


def flush_at_exit() -> None:
    """Flush counts and spooled findings when this process exits.

    For long-lived callers (SDK adapters, eval-server): a script that finishes
    inside the first FLUSH_INTERVAL would otherwise leave its activity on disk
    until some later call on this device, which for an ephemeral container is
    never. Registered once per process. Hook-dispatch (one process per tool
    call) must not use this, or every call becomes a POST.
    """
    global _exit_flush_registered
    if _exit_flush_registered:
        return
    _exit_flush_registered = True
    # ponytail: atexit misses SIGTERM/SIGKILL (a plain `docker stop`); add a
    # signal hook only if deployed agents report missing tails.
    atexit.register(maybe_flush, force=True, timeout=EXIT_FLUSH_TIMEOUT)
    from prismor.runtime.sinks import run_sink_hook
    atexit.register(run_sink_hook, "exit_flush")
