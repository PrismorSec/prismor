"""Tamper-evident, Ed25519-signed audit trail of agent actions.

The session store (``store.py``) records every tool call, but as ordinary
mutable SQLite rows + JSONL — anyone with the user's uid can edit or delete
history undetectably. The telemetry chain (``chain.py``) + receipt signing
(``receipt_signing.py``) close that gap, but only for policy findings, only
at cloud-upload time, and only when enrolled. This module applies the same
two primitives to **every evaluated action, locally**:

    ~/.prismor/audit/trail.jsonl   append-only log, one JSON record per line
    ~/.prismor/audit/chain.json    chain head {seq, last_hash}, fcntl-locked
    ~/.prismor/audit/started.jsonl one line per call, written before it is judged

Each record is hash-chained and signed:

    hash      = sha256(canonical_json(record - signature fields))
    signature = Ed25519(device key) over {hash, ts, identity}   (receipt_signing)

Unlike the telemetry chain, ``ts`` and every other field IS in the hash —
this chain is verified locally (``prismor trail verify``) from the very
bytes on disk, so there is no server-storage round-trip to stay byte-stable
with. Records capture the who/what/why of one action: timestamp, agent
identity + versions, the (secret-scrubbed) inputs, the policy engine's
human-readable decision rationale, and human approval outcomes. "Reasoning"
here means the policy rationale plus the agent's *stated* intent (e.g. the
Bash ``description`` param) — model chain-of-thought is not visible at the
hook boundary.

Threat model (v1, software-only): with the agent running as the user's uid
this is tamper-EVIDENT, not tamper-proof — the signing key lives on the same
machine. Byte edits, reordering, and mid-log deletion break the recomputed
linkage; whole-log rewrites require re-signing, which swaps the key id
(caught when verifying against the pinned device key or an anchored
checkpoint). ``prismor trail checkpoint`` exports a signed head for
anchoring outside the machine, which is what makes truncation provable.
The ``audit-trail-tampering`` policy rule blocks casual interference.

Failure posture: appending must never break the tool path. Errors degrade to
a skipped record. A record gets its seq when it is written, so a skipped one
leaves no seq gap: ``begin_call`` notes each call before it is judged, the
record carries the same ``call_id``, and ``verify_trail`` lists the calls that
were started and never recorded.
``PRISMOR_AUDIT_STRICT=1`` inverts this: the caller fails the action closed
when a record cannot be written. ``PRISMOR_AUDIT_TRAIL=0`` disables the
trail entirely. Without the ``cryptography`` extra records are chained but
unsigned (install ``prismor[signing]``).
"""
from __future__ import annotations

import errno
import hashlib
import json
import os
import sys
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from prismor.runtime.enterprise import identity as _identity
from prismor.runtime.enterprise import receipt_signing as _signing

GENESIS = "0" * 64
_HOOK_LOCK_RESERVE_S = 1.0
_LOCK_POLL_INTERVAL_S = 0.005

# Fields attached by signing, never part of the chained hash.
_SIGNATURE_FIELDS = frozenset(
    {"signature", "signing_alg", "signing_pubkey", "signing_key_id"}
)

_SUMMARY_CAP = 400
CHECKPOINT_SCHEMA = "prismor.audit.checkpoint.v1"


# ponytail: per-process map, so an approval recorded by another process has no
# authority_hash; carry it on the Decision if that path ever matters.
_LAST_AUTHORITY: Dict[str, str] = {}
# Who the session's last decision was for, so its approval names them too.
_LAST_WHO: Dict[str, tuple] = {}


def enabled() -> bool:
    return os.environ.get("PRISMOR_AUDIT_TRAIL", "1").lower() not in (
        "0", "false", "no", "off",
    )


def strict() -> bool:
    return os.environ.get("PRISMOR_AUDIT_STRICT", "").lower() in (
        "1", "true", "yes", "on",
    )


def audit_dir() -> Path:
    return _identity.prismor_home() / "audit"


def trail_path() -> Path:
    return audit_dir() / "trail.jsonl"


def state_path() -> Path:
    return audit_dir() / "chain.json"


def started_path() -> Path:
    return audit_dir() / "started.jsonl"


# How long a started call may go unrecorded before ``verify_trail`` lists it.
# A slow judge can hold one for a minute.
_IN_FLIGHT_S = 120

# The call this process began last, for the watchdog's timeout record: it is
# written from another thread, after the evaluation was cut short.
# ponytail: per process, which is per call in a hook; no server has a watchdog.
_OPEN_CALL: Optional[str] = None


def begin_call(event: Dict[str, Any], *, agent: str = "", session_id: str = "") -> Optional[str]:
    """Note a call before it is judged; pass the id to ``append_action_record``.

    One short append and no lock, so a busy chain cannot delay or lose it.
    Never raises. ``None`` when the note could not be written, so a record never
    names a start that is not there.
    """
    global _OPEN_CALL
    _OPEN_CALL = None
    try:
        call_id = uuid.uuid4().hex
        meta = event.get("metadata") or {}
        line = _canonical(_plain({
            "call_id": call_id, "t": round(time.time(), 3), "agent": agent, "session_id": session_id,
            "tool_name": str(meta.get("tool_name") or event.get("type") or "")[:200],
        })) + b"\n"
        path = started_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        first = not path.exists()
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600)
        try:
            os.write(fd, line)
        finally:
            os.close(fd)
        if first:
            from prismor.runtime.winutil import restrict_to_current_user
            restrict_to_current_user(path)
    except Exception as exc:
        sys.stderr.write(f"[prismor] audit start note error: {exc}\n")
        return None
    _OPEN_CALL = call_id
    return call_id


def open_call() -> Optional[str]:
    return _OPEN_CALL


def _read_started() -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    try:
        with open(started_path(), "rb") as f:
            for raw in f:
                try:
                    note = json.loads(raw)
                    out[str(note["call_id"])] = note
                except (ValueError, KeyError, TypeError):
                    continue  # a line cut by a full disk
    except OSError:
        pass
    return out


@contextmanager
def _locked(path: Path) -> Iterator[Any]:
    # Delegates to the one guarded implementation when no hook watchdog is
    # armed. When inside a hook budget, poll non-blocking so a contended audit
    # lock aborts before the watchdog instead of costing the whole call.
    from prismor.runtime.hook_failclosed import time_left
    from prismor.runtime.store import fcntl, file_lock, msvcrt

    if time_left() is None:
        with file_lock(path):
            yield
        return
    if fcntl is None and msvcrt is None:
        yield
        return

    path.parent.mkdir(parents=True, exist_ok=True)
    lock = path.with_suffix(path.suffix + ".lock")
    with open(lock, "a+", encoding="utf-8") as handle:
        locked = False
        try:
            while True:
                try:
                    if fcntl is not None:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    else:
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError as exc:
                    contention = (
                        fcntl is None
                        or exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK)
                    )
                    if not contention:
                        break  # filesystem refuses locking; proceed unserialized
                    rem = time_left()
                    if rem is not None and rem <= _HOOK_LOCK_RESERVE_S:
                        raise TimeoutError(
                            "audit trail lock wait exceeded remaining hook budget"
                        ) from exc
                    sleep_s = (
                        _LOCK_POLL_INTERVAL_S
                        if rem is None
                        else min(_LOCK_POLL_INTERVAL_S, max(0.0, (rem - _HOOK_LOCK_RESERVE_S) * 0.5))
                    )
                    time.sleep(sleep_s)
            yield
        finally:
            if locked:
                try:
                    if fcntl is not None:
                        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                    else:
                        handle.seek(0)
                        msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass


def _read_state(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("seq"), int):
            return data
    except (OSError, ValueError):
        pass
    return {"seq": -1, "last_hash": GENESIS}


def _canonical(payload: Dict[str, Any]) -> bytes:
    # A lone surrogate (an unpaired escape in a tool's JSON) has no UTF-8 form.
    # It is written as its JSON escape, which reads back as the same string;
    # raising here let the action run with no record and no gap.
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8", "backslashreplace")


def _plain(payload: Dict[str, Any]) -> Dict[str, Any]:
    """``payload`` as it will read back from disk, so the hash taken now is the
    hash recomputed later, and nothing a tool passes can fail to serialize."""
    return json.loads(json.dumps(payload, default=str, skipkeys=True))


def compute_hash(record: Dict[str, Any]) -> str:
    """Chained hash over the WHOLE record (incl. ts/seq/prev_hash), minus the
    signature fields and the hash itself."""
    payload = {
        k: v for k, v in record.items()
        if k not in _SIGNATURE_FIELDS and k != "hash"
    }
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _append(record: Dict[str, Any]) -> Dict[str, Any]:
    """Advance the chain and append ``record`` (chained + signed) to the trail.

    State advances before the line is written — mirroring ``chain.next_link`` —
    so a crash between the two produces a verifiable seq gap rather than a
    forked seq. Raises on I/O failure; the caller decides best-effort vs strict.
    """
    # Every record type carries free text (block evidence, approval reasons,
    # extension detail) — scrub once here, before the record is hashed and
    # signed, since a chained line can never be redacted afterwards.
    record.update(_scrub(record))
    plain = _plain(record)
    record.clear()
    record.update(plain)
    state_file = state_path()
    with _locked(state_file):
        state = _read_state(state_file)
        record["seq"] = int(state["seq"]) + 1
        record["prev_hash"] = str(state.get("last_hash") or GENESIS)
        record["hash"] = compute_hash(record)
        # Everything slow or fallible (signing, serializing) happens before the
        # head moves, and the hook watchdog may not exit between moving the
        # head and writing the line: either cut left a seq gap with no crash.
        _signing.sign_record(record)  # no-op without `cryptography`
        line = _canonical(record).decode("utf-8")
        tmp = state_file.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(
            json.dumps({"seq": record["seq"], "last_hash": record["hash"]}),
            encoding="utf-8",
        )
        from prismor.runtime.hook_failclosed import hold_expiry
        from prismor.runtime.winutil import replace_retry
        first = not trail_path().exists()
        with hold_expiry():
            replace_retry(tmp, state_file)
            with open(trail_path(), "a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
                os.fsync(f.fileno())
        if first:  # Windows: drop inherited ACLs once, when the files appear
            from prismor.runtime.winutil import restrict_to_current_user
            restrict_to_current_user(trail_path())
            restrict_to_current_user(state_file)
    return record


def _device_id() -> Optional[str]:
    try:
        ident = _identity.load_identity()
        return ident.get("device_id") if ident else None
    except Exception:
        return None


def _prismor_version() -> Optional[str]:
    try:
        from prismor.runtime import __version__
        return __version__
    except Exception:
        return None


def _phase(agent_event: str) -> str:
    try:
        from prismor.runtime.contract import _is_pre_action
        return "pre" if _is_pre_action(agent_event) else "post"
    except Exception:
        return "pre" if "pre" in agent_event.lower() else "post"


def _tool_name(event: Dict[str, Any]) -> Optional[str]:
    try:
        from prismor.runtime.scoped_agent import _resolve_tool_name
        return _resolve_tool_name(event)
    except Exception:
        meta = event.get("metadata") or {}
        return meta.get("tool_name") or event.get("type")


def _scrubbed_view(event: Dict[str, Any]) -> Dict[str, Any]:
    """Secret-scrubbed copy of the event minus ``metadata`` (whose ``raw``
    duplicates the entire hook payload)."""
    return _scrub({k: v for k, v in event.items() if k != "metadata"})


def _scrub(obj: Any) -> Any:
    """Replace registered secret values with their placeholders. Must run
    before any truncation: a secret cut at the cap no longer matches."""
    try:
        from prismor.runtime.store import _recloak_event
        return _recloak_event({"v": obj})["v"]
    except Exception:
        return obj


def _mask_personal(text: str) -> str:
    """Card numbers, SSNs, IBANs, phone numbers and email addresses, masked. A
    chained record can never be redacted later, and evidence packs leave the
    machine. If the classifier fails, the text is dropped rather than kept."""
    try:
        from prismor.runtime import data_boundary as _db
        for m in reversed(_db.classify(text)):
            if m.kind != "secret" and not (m.kind == "email" and m.synthetic):
                text = text[:m.start] + _db.mask(m.value) + text[m.end:]
        # classify() wants a "phone" or "ssn" label nearby; the pii-exposure
        # rule does not, and what it matched is the evidence kept here.
        for pattern in (_db._SSN_RE, _db._PHONE_LOCAL_RE):
            text = pattern.sub(lambda m: _db.mask(m.group(0)), text)
        return text
    except Exception:
        return "[text withheld: could not be checked for personal data]"


def _summary(text: str) -> str:
    # Masked before the cut, so a value on the cap is not left half readable.
    return _mask_personal(text[:_SUMMARY_CAP * 2])[:_SUMMARY_CAP]


def _input_summary(view: Dict[str, Any]) -> Optional[str]:
    for field in ("command", "path", "url", "prompt", "content"):
        value = view.get(field)
        if isinstance(value, str) and value.strip():
            return _summary(value)
    return None


def _stated_intent(event: Dict[str, Any]) -> Optional[str]:
    """The agent's own description of what it is doing, when the payload
    carries one (e.g. the Bash tool's ``description`` param)."""
    raw = (event.get("metadata") or {}).get("raw")
    if isinstance(raw, dict):
        tool_input = raw.get("tool_input")
        if isinstance(tool_input, dict):
            desc = tool_input.get("description")
            if isinstance(desc, str) and desc.strip():
                return _summary(_scrub(desc))
    return None


def _policy_ref() -> Dict[str, Any]:
    """The signed org policy this decision was made under (None when the
    device runs on local policy only)."""
    try:
        from prismor.runtime.enterprise import remote_policy as _rp
        return {"policy_version": _rp.current_version(),
                "policy_profile_id": _rp.current_profile_id()}
    except Exception:
        return {"policy_version": None, "policy_profile_id": None}


def _verdict(findings: List[Dict[str, Any]], blocking: Optional[Dict[str, Any]]) -> str:
    if blocking is not None:
        action = str(blocking.get("action") or "").lower()
        return "step_up" if action == "step_up" else "blocked"
    if any(f.get("suppressedBy") for f in findings):
        return "suppressed"
    return "warned" if findings else "allowed"


def _reason(findings: List[Dict[str, Any]], blocking: Optional[Dict[str, Any]]) -> str:
    """Human-readable rationale for the decision, mirroring
    ``runtime._block_reason`` for blocks."""
    if blocking is not None:
        parts = [f"[{blocking.get('severity', 'high')}] {blocking.get('title', 'blocked')}"]
        if blocking.get("evidence"):
            parts.append(_mask_personal(str(_scrub(blocking["evidence"]))))
        if blocking.get("remediation"):
            parts.append(f"Recommended fix: {blocking['remediation']}")
        return "\n".join(parts)
    if findings:
        titles = [str(f.get("title") or f.get("ruleId") or "finding") for f in findings]
        return "non-blocking findings: " + "; ".join(titles)
    return "no policy findings"


def append_action_record(
    *,
    event: Dict[str, Any],
    findings: List[Dict[str, Any]],
    blocking: Optional[Dict[str, Any]],
    workspace: Path,
    agent: str,
    agent_name: str = "",
    session_id: str = "",
    subject: Optional[Dict[str, Any]] = None,
    mode: str = "",
    eval_ms: Optional[int] = None,
    authority_hash: Optional[str] = None,
    detail: Optional[Dict[str, Any]] = None,
    call_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Append one signed record for an evaluated tool call (any verdict).

    ``call_id`` is what ``begin_call`` returned for it.

    ``detail`` adds the caller's own fields (a channel's ``reference_id``, say).
    It cannot replace a field below.

    Raises on I/O/lock failure so the caller can honor ``strict()``; callers
    on the tool path wrap this in try/except for the default best-effort
    posture.
    """
    meta = event.get("metadata") or {}
    view = _scrubbed_view(event)
    record: Dict[str, Any] = {
        **(detail or {}),
        "record_type": "action",
        "ts": datetime.now(timezone.utc).isoformat(),
        # Identity — field names match receipt_signing.signed_identity().
        "device_id": _device_id(),
        "agent": agent,
        "agent_name": agent_name or agent,
        "subagent_id": meta.get("subagent_id"),
        "subject": subject or {},
        "agent_version": meta.get("agent_version"),
        "prismor_version": _prismor_version(),
        "session_id": session_id,
        # Action.
        "phase": _phase(str(event.get("agent_event") or "")),
        "event_type": event.get("type"),
        "tool_name": _tool_name(event),
        "workspace": str(workspace),
        # The resource the call acts on, as passed to evaluate_tool_call
        # (kind/id/attr) — what `when: resource.*` rules were judged against.
        "resource": _scrub(meta.get("resource")) if isinstance(meta, dict) else None,
        "input_summary": _input_summary(view),
        "evidence_hash": hashlib.sha256(_canonical(_plain(view))).hexdigest(),
        "agent_stated_intent": _stated_intent(event),
        # What told the agent to do this, when an extension did (extensions.py).
        "extension_id": ((meta.get("extension") or {}).get("id") if isinstance(meta, dict) else None),
        # Decision.
        "verdict": _verdict(findings, blocking),
        "suppressed_by": next((f["suppressedBy"] for f in findings if f.get("suppressedBy")), None),
        "mode": mode,
        "eval_ms": eval_ms,
        **_policy_ref(),
        "rules": sorted(
            {str(f.get("ruleId") or f.get("rule_id")) for f in findings
             if f.get("ruleId") or f.get("rule_id")}
        ),
        "reason": _reason(findings, blocking),
        # The scope the agent held when it acted (enterprise/authority.py).
        "authority_hash": authority_hash,
    }
    if call_id:
        record["call_id"] = call_id
    if authority_hash and session_id:
        _LAST_AUTHORITY[session_id] = authority_hash
    if session_id:
        if len(_LAST_WHO) >= 10_000:  # a server sees new sessions for months
            _LAST_WHO.clear()
        _LAST_WHO[session_id] = (record["subject"], record["subagent_id"])
    return _append(record)


def append_approval_record(
    *,
    status: str,
    approval_id: Optional[str] = None,
    tool: str = "",
    rule_id: Optional[str] = None,
    severity: Optional[str] = None,
    reason: str = "",
    fingerprint: str = "",
    agent: str = "",
    session_id: str = "",
    approver: Optional[Dict[str, Any]] = None,
    agent_name: str = "",
    resource: Optional[Dict[str, Any]] = None,
    rules: Optional[list] = None,
    subject: Any = None,
) -> Dict[str, Any]:
    """Append one signed record for a human-approval outcome
    (``approved | denied | expired | timeout | request_failed``).

    ``subject`` is whose call was held; without it, the session's last one."""
    last_subject, subagent_id = _LAST_WHO.get(session_id, ({}, None)) if session_id else ({}, None)
    if hasattr(subject, "as_dict"):
        subject = subject.as_dict()
    record: Dict[str, Any] = {
        "record_type": "approval",
        "ts": datetime.now(timezone.utc).isoformat(),
        "device_id": _device_id(),
        "agent": agent,
        "agent_name": agent_name or agent,
        "subagent_id": subagent_id,
        "subject": subject or last_subject,
        "prismor_version": _prismor_version(),
        "session_id": session_id,
        "tool_name": tool or None,
        # The resource as it stood when this outcome was recorded, so a
        # refusal on re-check shows the state that caused it.
        "resource": _scrub(resource),
        "approval_id": approval_id,
        "status": status,
        # Who decided, as the console reports it ({"id", "email", "via"}).
        "approver": approver,
        "fingerprint": fingerprint or None,
        "rules": rules if rules is not None else ([rule_id] if rule_id else []),
        "severity": severity,
        "reason": _mask_personal(_scrub(reason)) if reason else f"human approval {status}",
        **_policy_ref(),
        # Same scope as the action it resolves: the session's last decision.
        "authority_hash": _LAST_AUTHORITY.get(session_id) if session_id else None,
    }
    return _append(record)


def append_extension_record(
    *,
    event: str,
    extension: Dict[str, Any],
    session_id: str = "",
    **detail: Any,
) -> Dict[str, Any]:
    """Append one signed record for an extension lifecycle event:
    ``extension_installed | extension_changed | extension_invoked |
    remote_ref_drift | remote_ref_flagged | hook_executed``. The install path is
    the one part of an agent's supply chain no tool call passes through, so it
    gets its own record type rather than riding on an action."""
    record: Dict[str, Any] = {
        "record_type": "extension",
        "ts": datetime.now(timezone.utc).isoformat(),
        "device_id": _device_id(),
        "prismor_version": _prismor_version(),
        "session_id": session_id,
        "event": event,
        "extension_id": extension.get("id"),
        "kind": extension.get("kind"),
        "name": extension.get("name"),
        "path": extension.get("path"),
        "origin": extension.get("origin"),
        "sha256": extension.get("sha256"),
        "installed_by": extension.get("installed_by"),
        "capabilities": extension.get("capabilities") or [],
        "detail": {k: v for k, v in detail.items() if v is not None},
    }
    return _append(record)


_POLICY_LIST_CAP = 10


def _cap_policy_value(value: Any) -> Any:
    """Keep ``before`` / ``after`` small, as the other record types do: strings
    are cut at ``_SUMMARY_CAP`` and a long list keeps its first items plus a
    count, so an allow entry that collected dozens of patterns does not end up
    in the chained line in full."""
    if isinstance(value, str):
        return value[:_SUMMARY_CAP]
    if isinstance(value, dict):
        return {k: _cap_policy_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        items = [_cap_policy_value(v) for v in value[:_POLICY_LIST_CAP]]
        if len(value) > _POLICY_LIST_CAP:
            items.append(f"... +{len(value) - _POLICY_LIST_CAP} more")
        return items
    return value


def _os_user() -> Optional[str]:
    try:
        import getpass
        return getpass.getuser()
    except Exception:
        return None


def append_policy_record(
    *,
    event: str,
    source: str = "cli",
    rule_id: Optional[str] = None,
    workspace: Optional[Path] = None,
    before: Any = None,
    after: Any = None,
    reason: str = "",
) -> Dict[str, Any]:
    """Append one signed record for a local policy change: who changed what,
    when, and from where.

    ``event`` names the change (``allowlist_added | allowlist_removed |
    rule_mode_changed | rule_enabled_changed | decision_added |
    decision_removed``); ``source`` says which surface made it (``cli`` or
    ``dashboard``); ``before``/``after`` are the old and new value (``None`` when
    there was none). ``changed_by`` is the OS user, ``subject`` the resolved
    Prismor principal. Neither proves the actor was a human: an agent edit is
    blocked by the self-protection rules before it reaches here.
    """
    try:
        from prismor.runtime.principal import resolve_subject
        subject = resolve_subject().as_dict()
    except Exception:
        subject = {}
    record: Dict[str, Any] = {
        "record_type": "policy",
        "ts": datetime.now(timezone.utc).isoformat(),
        "device_id": _device_id(),
        "prismor_version": _prismor_version(),
        "event": event,
        "source": source,
        "changed_by": _os_user(),
        "subject": subject,
        "workspace": str(workspace) if workspace else None,
        "rules": [rule_id] if rule_id else [],
        # Scrub before the cap: a secret cut at the cap no longer matches.
        "before": _cap_policy_value(_scrub(before)),
        "after": _cap_policy_value(_scrub(after)),
        "reason": reason or (event.replace("_", " ") + (f": {rule_id}" if rule_id else "")),
    }
    return _append(record)


# ── Verification ─────────────────────────────────────────────────────────────

def verify_trail(
    path: Optional[Path] = None,
    pubkey_b64: Optional[str] = None,
) -> Dict[str, Any]:
    """Re-walk the trail: recompute every hash, check prev-hash linkage + seq
    monotonicity, and verify signatures.

    Signatures verify against ``pubkey_b64`` when given, else this device's
    key; records signed by any *other* key are counted in ``foreign_keys`` —
    a rewritten-and-re-signed history shows up there, not as a sig failure.
    Returns a report dict; ``status`` is ``ok`` | ``gaps`` | ``tampered`` |
    ``empty`` | ``unsigned``. ``unsigned`` means the chain is consistent but
    some records carry no signature although this device can sign: anyone can
    produce such a chain, so it proves order, not origin. It also covers
    records written before the signing extra was installed. Gaps mean missing records (crash and deletion look the
    same locally — an anchored checkpoint disambiguates). ``unrecorded`` lists
    calls that were started and have no record, and ``starts_missing`` counts
    records whose start note is gone; either one makes the status ``gaps``.
    """
    trail = path or trail_path()
    pinned = pubkey_b64 or (_signing.public_key_b64() if _signing.available() else None)
    pinned_key_id = _signing.key_id(pinned) if pinned else None

    report: Dict[str, Any] = {
        "path": str(trail),
        "records": 0,
        "signed": 0,
        "unsigned": 0,
        "sig_failures": [],
        "foreign_keys": {},
        # key id -> [first seq, last seq, first ts, last ts], so a reader can
        # tell a burst of old test records from a rewrite of recent history.
        "foreign_spans": {},
        "gaps": [],
        "unrecorded": [],
        "starts_missing": 0,
        "errors": [],
        "head": None,
        "state": None,
        "pinned_key_id": pinned_key_id,
        # Signed records whose signature could not be checked because the
        # Ed25519 backend (`cryptography`) is not installed. Not checking is
        # not the same as failing: reporting these as tampered told users
        # their trail was forged when a dependency was missing.
        "unverifiable": 0,
    }
    can_verify = bool(getattr(_signing, "_HAVE_CRYPTO", False))

    # Snapshot the head and the trail's length under the writer's lock, then
    # verify only those bytes. Hooks keep appending while a long verify runs;
    # reading the state first and the trail to its live end reported every
    # busy machine as "state was reset" (state_mismatch).
    def _snapshot() -> Optional[int]:
        report["state"] = _read_state(state_path())
        try:
            return trail.stat().st_size
        except OSError:
            return None

    if state_path().parent.is_dir():  # verify never creates ~/.prismor/audit
        with _locked(state_path()):
            size = _snapshot()
    else:
        size = _snapshot()

    # Read after the snapshot: every record in it has its note by now. Another
    # file (``path``) is a copy whose notes are not here.
    started = _read_started() if trail == trail_path() else None
    now = time.time()
    recorded: set = set()

    def _unrecorded() -> List[Dict[str, Any]]:
        return [n for i, n in (started or {}).items() if i not in recorded
                and not (isinstance(n.get("t"), (int, float)) and now - n["t"] < _IN_FLIGHT_S)]

    if size is None:
        report["unrecorded"] = _unrecorded()
        if report["state"]["seq"] >= 0:
            report["errors"].append({
                "line": None, "seq": None, "kind": "trail_missing",
                "detail": f"trail missing, state says {report['state']['seq'] + 1} records",
            })
            report["status"] = "tampered"
            report["ok"] = False
            return report
        report["status"] = "gaps" if report["unrecorded"] else "empty"
        report["ok"] = report["status"] == "empty"
        return report

    # The chain starts at seq 0 / GENESIS, so a deleted head is a gap too.
    expected_seq: Optional[int] = 0
    expected_prev: Optional[str] = GENESIS
    last: Optional[Dict[str, Any]] = None

    with open(trail, "rb") as f:
        line_no = 0
        while f.tell() < size:
            raw = f.readline()
            if not raw:
                break
            line_no += 1
            # utf-8-sig on the first line: a BOM (PowerShell redirects,
            # editors) is not tampering.
            try:
                line = raw.decode("utf-8-sig" if line_no == 1 else "utf-8").strip()
            except UnicodeDecodeError as exc:
                report["records"] += 1
                report["errors"].append(
                    {"line": line_no, "seq": None, "kind": "parse_error", "detail": str(exc)}
                )
                expected_seq, expected_prev = None, None
                continue
            if not line:
                continue
            report["records"] += 1
            try:
                record = json.loads(line)
                if not isinstance(record, dict):
                    raise ValueError("record is not an object")
            except ValueError as exc:
                report["errors"].append(
                    {"line": line_no, "seq": None, "kind": "parse_error", "detail": str(exc)}
                )
                expected_seq, expected_prev = None, None
                continue

            seq = record.get("seq")
            if not isinstance(seq, int):
                report["errors"].append(
                    {"line": line_no, "seq": None, "kind": "missing_seq", "detail": "no integer seq"}
                )
                expected_seq, expected_prev = None, None
                continue

            if expected_seq is not None:
                if seq < expected_seq:
                    report["errors"].append({
                        "line": line_no, "seq": seq, "kind": "seq_regress",
                        "detail": f"seq {seq} after {expected_seq - 1}",
                    })
                elif seq > expected_seq:
                    # Skipped records: linkage across the hole is unverifiable,
                    # but the chain re-anchors on this record's own hash.
                    report["gaps"].append([expected_seq, seq - 1])
                    expected_prev = None

            if compute_hash(record) != record.get("hash"):
                report["errors"].append({
                    "line": line_no, "seq": seq, "kind": "hash_mismatch",
                    "detail": "recomputed hash differs — record bytes were altered",
                })
            elif expected_prev is not None and record.get("prev_hash") != expected_prev:
                report["errors"].append({
                    "line": line_no, "seq": seq, "kind": "link_break",
                    "detail": "prev_hash does not match the preceding record",
                })

            if record.get("signature") and not can_verify:
                report["unverifiable"] += 1
            elif record.get("signature"):
                key_id = record.get("signing_key_id")
                if pinned and key_id != pinned_key_id:
                    report["foreign_keys"][key_id] = report["foreign_keys"].get(key_id, 0) + 1
                    span = report["foreign_spans"].setdefault(key_id, [seq, seq, record.get("ts"), record.get("ts")])
                    span[1], span[3] = seq, record.get("ts")
                elif _signing.verify_record(record, pinned):
                    report["signed"] += 1
                else:
                    report["sig_failures"].append(seq)
            else:
                report["unsigned"] += 1

            if record.get("call_id") and started is not None:
                recorded.add(record["call_id"])
                report["starts_missing"] += record["call_id"] not in started

            expected_seq = seq + 1
            expected_prev = record.get("hash")
            last = record

    if last is not None:
        report["head"] = {"seq": last.get("seq"), "hash": last.get("hash")}
        state = report["state"]
        if state["seq"] > last["seq"]:
            report["gaps"].append([last["seq"] + 1, state["seq"]])
        elif state["seq"] < last["seq"] or state.get("last_hash") != last.get("hash"):
            report["errors"].append({
                "line": None, "seq": last.get("seq"), "kind": "state_mismatch",
                "detail": "chain state file is behind the trail — state was reset or replaced",
            })

    report["unrecorded"] = _unrecorded()
    missing = report["gaps"] or report["unrecorded"] or report["starts_missing"]
    tampered = bool(report["errors"] or report["sig_failures"] or report["foreign_keys"])
    unproven = can_verify and report["unsigned"] > 0
    report["status"] = ("tampered" if tampered else "gaps" if missing
                        else "unsigned" if unproven else "ok")
    report["ok"] = report["status"] in ("ok", "empty")
    return report


def checkpoint() -> Dict[str, Any]:
    """A signed snapshot of the current chain head, for anchoring outside this
    machine (git remote, another host, a ticket). Verifiable with
    ``receipt_signing.verify_record``; ``hash``/``ts``/identity are what the
    signature binds."""
    state = _read_state(state_path())
    record: Dict[str, Any] = {
        "type": CHECKPOINT_SCHEMA,
        "ts": datetime.now(timezone.utc).isoformat(),
        "device_id": _device_id(),
        "agent": "prismor",
        "agent_name": "trail-checkpoint",
        "subagent_id": None,
        "subject": {},
        "seq": state["seq"],
        "hash": state.get("last_hash") or GENESIS,
    }
    _signing.sign_record(record)
    return record
