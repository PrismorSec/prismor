"""Second check: a local judge may quiet a pattern-rule block, never add one.

Off unless ``settings.second_check.enabled`` is set (user or system policy
file; on an enrolled device only the signed org policy). When a pre-tool call
would be blocked only by pattern rules about what a command does, the hook
asks a judge that the owner runs on this machine, over a unix socket inside
the Prismor home. ``{"quiet": true}`` turns those findings into observe ones
(kept, marked ``exempted: second-check``); every other answer, no answer, no
socket or no time left leaves the block as it is.

The judge is not part of Prismor: anything that speaks the protocol at
``second-check.sock`` works. One JSON line in, one JSON line out:

    -> {"v": 1, "agent": "claude", "session_id": "...",
        "raw": {"transcript_path", "tool_use_id", "tool_name", "tool_input", "cwd"},
        "findings": [{"ruleId", "category", "severity", "title"}]}
    <- {"quiet": true | false}

What a judge can never quiet: Prismor's self-protection rules, agent-control
and scoped-agent decisions, an org or owner decision (exemption deny / ask,
authoritative egress), rate and spend limits, and every
finding that does not come from a text pattern (installs, taint, integrity).
Safety-floor rules are out too unless ``floor: true``.
"""
from __future__ import annotations

import json
import os
import socket
import sys
from typing import Any, Dict, List, Optional

# What a command does, read from its text: the judge sees the same text plus
# the session, so it can tell a clean-up of a build folder from `rm -rf /`.
# Owner policy (change_control), self-protection (security_bypass), installs,
# limits and injection findings are a decision or a fact, not a
# reading of the command, and stay out.
_RELAXABLE_CATEGORIES = frozenset({
    "destructive_command", "secret_exfiltration", "remote_execution", "rce_canary",
    "privilege_escalation", "dos_resource_exhaustion", "persistence",
    "db_modification", "db_access", "path_traversal", "risky_write",
    "reconnaissance", "secret_access",
})
# A pattern rule in a relaxable category that still guards the record of what
# agents did; the judge reads that record, so it may not open it.
_NEVER_RULE_IDS = frozenset({"claude-session-transcript-access"})
_TIMEOUT_S = 3.0
_RESERVE_S = 1.5        # left for the rest of the hook after the judge answers
_MAX_REPLY = 65536
_RAW_KEYS = ("transcript_path", "tool_use_id", "tool_name", "tool_input", "cwd")


def config(settings: Any, source: str = "") -> Optional[Dict[str, Any]]:
    """The validated ``settings.second_check`` block, or None when off."""
    if not isinstance(settings, dict) or settings.get("enabled") is not True:
        return None
    return {"floor": settings.get("floor") is True, "source": source}


def _relaxable(finding: Dict[str, Any], floor_ok: bool) -> bool:
    from prismor.runtime.policy_engine import (
        _CORE_BLOCK_CATEGORIES, _NON_OVERRIDABLE_RULE_IDS, is_self_protection_rule,
    )
    rule_id = str(finding.get("ruleId") or "")
    category = finding.get("category")
    if not rule_id or not finding.get("pattern") or category not in _RELAXABLE_CATEGORIES:
        return False
    if rule_id in _NEVER_RULE_IDS or is_self_protection_rule(rule_id):
        return False
    if (finding.get("authoritative") or finding.get("decidedBy") or "rateLimit" in finding
            or str(finding.get("action") or "").lower() != "block"):
        return False
    floor = rule_id in _NON_OVERRIDABLE_RULE_IDS or category in _CORE_BLOCK_CATEGORIES
    return floor_ok or not floor


def _socket_path() -> Optional[str]:
    """The judge's socket, only when it is the owner's: a socket file in the
    Prismor home, owned by this user and closed to everyone else."""
    if not hasattr(socket, "AF_UNIX") or not hasattr(os, "getuid"):
        return None
    from prismor.runtime.store import prismor_home
    path = prismor_home() / "second-check.sock"
    try:
        st = os.lstat(path)
    except OSError:
        return None
    import stat
    if not stat.S_ISSOCK(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        return None
    return str(path)


def _ask(path: str, request: Dict[str, Any], timeout: float) -> bool:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(timeout)
        conn.connect(path)
        conn.sendall(json.dumps(request).encode("utf-8") + b"\n")
        reply = b""
        while not reply.endswith(b"\n") and len(reply) < _MAX_REPLY:
            chunk = conn.recv(4096)
            if not chunk:
                break
            reply += chunk
    answer = json.loads(reply)
    return isinstance(answer, dict) and answer.get("quiet") is True


def apply(findings: List[Dict[str, Any]], event: Dict[str, Any], cfg: Optional[Dict[str, Any]],
          *, agent: str = "", session_id: str = "") -> List[Dict[str, Any]]:
    """Return ``findings``, with the blocking ones downgraded when the judge says quiet."""
    if not cfg or not findings:
        return findings
    from prismor.runtime.hooks import should_block
    if should_block(findings, event) is None:
        return findings
    # Every finding that could block on its own must be one the judge may
    # quiet; otherwise the call is blocked anyway and asking only costs time.
    blocking = [f for f in findings if should_block([f], event) is not None]
    if not all(_relaxable(f, cfg["floor"]) for f in blocking):
        return findings
    raw = (event.get("metadata") or {}).get("raw") or {}
    if not isinstance(raw, dict) or raw.get("agent_id"):
        return findings     # a subagent call: its transcript is not the session's
    try:
        from prismor.runtime.enterprise import identity
        if identity.is_enrolled() and cfg.get("source") != "remote":
            return findings
        path = _socket_path()
        if not path:
            return findings
        from prismor.runtime.hook_failclosed import time_left
        left = time_left()
        timeout = _TIMEOUT_S if left is None else min(_TIMEOUT_S, left - _RESERVE_S)
        if timeout < 0.2:
            return findings
        quiet = _ask(path, {
            "v": 1, "agent": agent, "session_id": session_id,
            "raw": {k: raw[k] for k in _RAW_KEYS if k in raw},
            "findings": [{k: f.get(k) for k in ("ruleId", "category", "severity", "title")} for f in blocking],
        }, timeout)
    except Exception as exc:
        sys.stderr.write(f"[prismor] second check gave no answer, the block stays: {exc}\n")
        return findings
    if not quiet:
        return findings
    ids = {id(f) for f in blocking}
    # `action: warn` as well as `mode: observe`: the legacy enforce bridge
    # (hooks.legacy_should_block) decides by category and action, not by mode.
    return [{**f, "mode": "observe", "action": "warn", "exempted": "second-check",
             "decidedBy": "local second check"} if id(f) in ids else f for f in findings]
