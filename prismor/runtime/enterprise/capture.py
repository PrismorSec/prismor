"""Extended telemetry capture: the fields a root-cause analysis needs.

One flag, on by default: ``settings.telemetry.extended_capture``. With it on,
records say which side of execution a check ran on, what was decided and by
whom, which Prismor (version, hook scope) decided it, and, under full capture
only, the text that matched. With it off, records are exactly what they were
before this module existed.

``verdict`` is NOT extended. It is one of the fields in the tamper-evident
chain hash, which the control plane recomputes from its own enum: a value one
side does not know yet would read as tampering. An ask, an approval or a denial
is therefore its own ``decision`` field, and ``verdict`` only gets more honest:
``blocked`` means the call was prevented.
"""
from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

ENV = "PRISMOR_TELEMETRY_EXTENDED_CAPTURE"

#: Types that only exist under extended capture. They annotate a session; none
#: is a tool call or a finding. Mirrored in prismor-web lib/extended-capture.ts.
INTERIM = "assistant_interim"      # what the model said between tool calls
OUTCOME = "decision_outcome"       # how an ask (or a held call) was answered
SIBLING = "hook_decision"          # what the second of two hooks decided
COMPANION_TYPES = frozenset({INTERIM, OUTCOME, SIBLING})

MATCHED_TEXT_MAX = 500

#: Facts about this process's hook, set once by hook-dispatch (one process per
#: call): ``hook_scope`` and ``parent_session_id``. Empty for other surfaces.
_CONTEXT: Dict[str, Any] = {}

#: The local policy's answer, for records built without an engine at hand.
_LOCAL: Optional[bool] = None


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    if text in ("0", "false", "no", "off"):
        return False
    if text in ("1", "true", "yes", "on"):
        return True
    return None


def enabled(settings: Any = None) -> bool:
    """Org policy, then ``$PRISMOR_TELEMETRY_EXTENDED_CAPTURE``, then
    ``settings.telemetry.extended_capture`` in a local policy, else on.

    The org's value comes first so a repo's policy file (which an agent can
    write) cannot hide what an org-managed session did."""
    try:
        from prismor.runtime.enterprise import remote_policy
        org = remote_policy.current_extended_capture()
    except Exception:
        org = None
    local = _as_bool(settings.get("extended_capture")) if isinstance(settings, dict) else _LOCAL
    for value in (org, _as_bool(os.environ.get(ENV)), local):
        if value is not None:
            return value
    return True


def load_local(workspace: Any) -> None:
    """Read the flag from a workspace's policy file before any engine exists.
    A text scan first: almost no policy names it, and this runs on every hook."""
    global _LOCAL
    _LOCAL = None
    try:
        from pathlib import Path
        text = (Path(workspace) / ".prismor" / "policy.yaml").read_text(encoding="utf-8")
        if "extended_capture" in text:
            import yaml
            _LOCAL = _as_bool((yaml.safe_load(text)["settings"]["telemetry"])["extended_capture"])
    except Exception:
        pass


def set_context(**facts: Any) -> None:
    _CONTEXT.clear()
    _CONTEXT.update({k: v for k, v in facts.items() if v})


def context() -> Dict[str, Any]:
    return dict(_CONTEXT)


def version() -> str:
    from prismor.runtime import __version__
    return __version__


def stamp_version(records: List[Dict[str, Any]]) -> None:
    """The running version on records built outside ``build_record``
    (heartbeats, model usage, pause beats). Not part of the chain hash."""
    if records and enabled():
        for rec in records:
            rec.setdefault("prismor_version", version())


def phase_of(event: Dict[str, Any]) -> Optional[str]:
    """``pre``: the action had not run yet. ``post``: it had. None for events
    that are not checks on an action (a reply, a subagent finishing)."""
    from prismor.runtime.contract import _is_pre_action
    if event.get("type") in ("assistant_response", "subagent_stop", "memory") or event.get("type") in COMPANION_TYPES:
        return None
    name = str(event.get("agent_event") or "")
    if _is_pre_action(name):
        return "pre"
    low = name.lower()
    return "post" if low.startswith(("post", "after")) or low.endswith(".after") else None


_DECISION = {"block": "blocked", "step_up": "ask", "defer": "deferred", "modify": "modified"}
_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def call_capture(
    event: Dict[str, Any],
    findings: List[Dict[str, Any]],
    blocking: Optional[Dict[str, Any]],
    *,
    suppressed: Optional[Dict[str, Any]] = None,
    withheld: bool = False,
    hint: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """What happened to one call, shared by every record about it.

    ``hint`` is the caller's own knowledge of how it will render ``blocking``
    (the hook knows it is paused, or that it can only deny where the policy
    says ask). ``suppressed``: the finding that would have blocked, had
    observe mode not let the call through."""
    from prismor.runtime.contract import verdict_of
    phase = phase_of(event)
    out: Dict[str, Any] = {"check_phase": phase}
    governing = blocking or suppressed or (min(
        findings, key=lambda f: _RANK.get(str(f.get("severity") or "").upper(), 9)) if findings else None)
    if blocking is not None:
        out["decision"] = _DECISION[verdict_of(blocking)]
        if out["decision"] != "ask":  # an ask is decided by whoever answers it
            out["decided_by"] = "admin" if blocking.get("ruleId") == "org-tool-deny" else "policy"
        out.update(hint or {})
    elif withheld:
        out.update(decision="withheld", decided_by="policy")
    elif findings:
        out.update(decision="flagged", decided_by="policy")
        if suppressed:
            out["decision_basis"] = "observe_mode"
        elif phase == "post":
            out["decision_basis"] = "after_execution"
    elif phase == "pre":
        out.update(decision="allowed", decided_by="policy")
    if governing is not None and governing.get("ruleId"):
        out["decision_rule_id"] = governing.get("ruleId")
    return out


def honest_verdict(legacy: str, cap: Dict[str, Any]) -> str:
    """``blocked`` only for a call that was prevented. An enforce-rated finding
    used to read ``blocked`` whatever happened next: asked and approved, found
    after the command had run, or let through by a pause."""
    decision = cap.get("decision")
    if legacy != "blocked" or decision in (None, "blocked", "denied"):
        return legacy
    return "warned" if decision in ("ask", "modified", "deferred", "withheld") else "observed"


_FIELDS = (("check_phase", 10), ("decision", 20), ("decided_by", 20), ("decision_basis", 40),
           ("decision_rule_id", 80), ("hook_scope", 20), ("parent_session_id", 80))


_LABEL = re.compile(r"[A-Za-z][A-Za-z_-]{0,29}")
_ID = re.compile(r"[A-Za-z0-9._:-]{1,80}")


def call_facts(event: Dict[str, Any]) -> Dict[str, Any]:
    """What the agent itself said about the call, from its hook payload: the
    permission mode it ran under, the effort level, the prompt it belongs to and
    how long the tool took (prompts and hooks excluded). Labels, an id and a
    number, so safe in redacted mode; anything else is dropped."""
    meta = event.get("metadata")
    raw = meta.get("raw") if isinstance(meta, dict) else None
    if not isinstance(raw, dict):
        return {}
    effort = raw.get("effort")
    if isinstance(effort, dict):  # Claude Code sends {"level": "high"}
        effort = effort.get("level")
    out: Dict[str, Any] = {}
    for key, value, shape in (("permission_mode", raw.get("permission_mode"), _LABEL),
                              ("effort", effort, _LABEL), ("prompt_id", raw.get("prompt_id"), _ID)):
        if isinstance(value, str) and shape.fullmatch(value):
            out[key] = value
    took = raw.get("duration_ms")
    if isinstance(took, (int, float)) and not isinstance(took, bool) and 0 <= took < 2**31:
        out["tool_duration_ms"] = int(took)
    return out


def started_agent(event: Dict[str, Any]) -> Optional[str]:
    """The id of the agent a launch started. Only the result says it (Claude
    Code's ``agentId``), so the check before the launch has none. Read from the
    payload: the event's ``response`` is cut, and a long result loses the id."""
    meta = event.get("metadata")
    raw = meta.get("raw") if isinstance(meta, dict) else None
    result = raw.get("tool_response") if isinstance(raw, dict) else None
    if event.get("type") != "subagent_spawn" or not isinstance(result, dict):
        return None
    agent = result.get("agentId")
    return agent if isinstance(agent, str) and _ID.fullmatch(agent) else None


def peer_session(event: Dict[str, Any]) -> Optional[str]:
    """The session at the other end of a message between two sessions. The
    message names it by the desktop app's own id (``local_…``), which means
    nothing off this machine; this is the id its events are recorded under."""
    meta = event.get("metadata")
    if not isinstance(meta, dict):
        return None
    app_id = meta.get("from_session")
    if not app_id:
        raw = meta.get("raw")
        given = raw.get("tool_input") if isinstance(raw, dict) else None
        tool = str(meta.get("tool_name") or "")
        if isinstance(given, dict) and (tool == "SendMessage" or tool.endswith("__send_message")):
            app_id = given.get("to") or given.get("recipient") or given.get("session_id")
    if not isinstance(app_id, str) or not app_id.startswith("local_"):
        return None
    from prismor.runtime.attribution import claude_session_for
    found = claude_session_for(app_id)
    return found if _ID.fullmatch(found) else None


def record_fields(cap: Dict[str, Any]) -> Dict[str, Any]:
    """The wire fields. Enums, ids and rule ids only: safe in redacted mode."""
    out = {key: str(cap[key])[:cap_len] for key, cap_len in _FIELDS if cap.get(key)}
    out["prismor_version"] = version()
    return out
