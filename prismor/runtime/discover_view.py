"""What the local dashboard's Discovery page shows.

One read-only payload: the shadow-AI report, recent sessions with no live
capture, agents running now, and the desktop apps and browser extensions the
inventory finds. Scans touch many files, so the result is cached briefly and a
caller asks for a fresh one explicitly.
"""
from __future__ import annotations

import time
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

#: Seconds a scan is reused. The page re-scans on its own every few minutes.
CACHE_SECONDS = 60.0

_cache: Dict[str, Tuple[float, Dict[str, Any]]] = {}


def _surface_rows(workspace: Path, name: str) -> Optional[list]:
    """Rows for one inventory surface; None when the scan failed, which the page
    must not show as "none found"."""
    try:
        from prismor.runtime.inventory import runner
        ctx = runner.context_from_env(workspace)
        records = list(runner.run([name], ctx))
        found = [r for r in records if r.kind != "diagnostic"]
        if records and not found:
            return None
        return [
            {
                "name": r.name,
                "vendor": r.vendor,
                "version": r.version,
                "risk": r.risk.level,
                "detail": (r.attributes.get("browser") + " · " + r.attributes.get("profile", "")
                           if r.kind == "browser_extension" else r.location.path or ""),
                "heuristic": r.attributes.get("confidence") == "heuristic",
                "notes": [s["evidence"] for s in r.risk.signals],
            }
            for r in found
        ]
    except Exception:
        return None


#: What the page calls each state from ``suggestions.agent_states``.
_MODE = {"watch": "observe", "block": "enforce", "stop": "stopped"}


def _modes(workspace: Path, agents: list) -> Dict[str, str]:
    """{agent id: mode in force}. The hook's own ``--mode`` is not it: an enrolled
    computer blocks whatever the hook says."""
    ids = [a["id"] for a in agents if a["managed"] and a.get("id")]
    if not ids:
        return {}
    try:
        from prismor.runtime.policy_engine import PolicyEngine
        from prismor.runtime.suggestions import agent_states
        states = agent_states(workspace, ids, PolicyEngine(workspace=workspace))
        return {k: _MODE[v["state"]] for k, v in states.items()}
    except Exception:
        return {}   # the page still opens on a broken policy, with the hook's mode


def discovery_payload(workspace: Path, *, fresh: bool = False,
                      now: Optional[float] = None) -> Dict[str, Any]:
    from prismor.runtime import discover

    stamp = time.time() if now is None else now
    key = str(workspace)
    hit = _cache.get(key)
    if hit and not fresh and stamp - hit[0] < CACHE_SECONDS:
        return hit[1]

    report = discover.build_report(workspace, blind_spots=True)
    summary = report["summary"]
    modes = _modes(workspace, report["agents"])
    payload = {
        "scanned_at": stamp,
        "summary": summary,
        "enrolled": bool(report.get("context", {}).get("enrolled")),
        "agents": [
            {"name": a["name"], "managed": a["managed"], "coverable": a.get("coverable", True),
             "mode": modes.get(a.get("id")) or a.get("mode") or ""}
            for a in report["agents"]
        ],
        "mcp": [
            {"name": m["name"], "agent": m.get("agent", ""), "managed": m["managed"],
             "risk": m.get("risk", "none")}
            for m in report["mcp"] if not m.get("is_gateway")
        ],
        "credentials": [
            {"provider": c["provider"], "where": c["location"], "managed": c["managed"]}
            for c in report["credentials"]
        ],
        "live": [dict(asdict(a), shadow=a.shadow) for a in discover.live_agents(workspace)],
        "containers": [asdict(c) for c in discover.container_agents()],
        "apps": _surface_rows(workspace, "apps"),
        "extensions": _surface_rows(workspace, "browser"),
    }
    _cache[key] = (stamp, payload)
    return payload
