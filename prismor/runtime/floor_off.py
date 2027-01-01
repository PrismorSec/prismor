"""Safety-floor rules a human turned off with the unlock password.

The floor (``policy_engine._NON_OVERRIDABLE_RULE_IDS`` plus the core block
categories) ignores ``enabled: false`` in every policy file, so no agent and no
stray YAML edit can switch it off. Sometimes the person at the keyboard really
does want one off, though, and the only way used to be editing the package.

This file is that switch, gated the same way as ``prismor unlock``: the
dashboard turns a floor rule off only after ``unlock.verify`` accepts the
password, and each entry is signed with the unlock signing key (see
``unlock.sign``), so an entry written without the password is ignored. Once
the key is anchored under root (``prismor unlock --harden``) that holds
against a same-user writer too; before that, the hook is the boundary.
Credentials from before signing still use the old whole-file MAC.

Signed entries expire (``TTL_SECONDS``). ``turn_on`` deletes an entry, but a
same-user writer that kept a copy could write it back, and nothing local can
tell the copy from the original. An expiry is the one bound that holds: a
replayed entry dies on the date it was signed with.

Never honored for the self-protection rules (an agent free to rewrite Prismor's
policy makes every other setting meaningless; ``prismor unlock`` covers the
one-off case) or on an org-managed workspace, where the floor is the org's.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Set

from prismor.runtime import unlock

_SCHEMA = "prismor.floor-off.v1"

# ponytail: fixed 30 days; make it a turn_off argument if people want longer.
TTL_SECONDS = 30 * 86400


def path() -> Path:
    return unlock.prismor_home() / "floor-off.json"


def _mac(rules: Dict[str, Any], key: bytes) -> str:
    payload = json.dumps({"schema": _SCHEMA, "rules": rules}, sort_keys=True, separators=(",", ":"))
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


def _entry_payload(rule_id: str, entry: Dict[str, Any]) -> Dict[str, Any]:
    return {"schema": _SCHEMA, "rule": rule_id, "at": entry.get("at"), "by": entry.get("by"),
            "until": entry.get("until")}


def _unexpired(entry: Dict[str, Any]) -> bool:
    until = unlock._parse_iso(entry.get("until"))
    return until is not None and unlock._now() < until


def _load() -> Dict[str, Any]:
    """The verified ``{rule_id: {at, by}}`` map; empty when absent, unsigned or tampered.

    Once the credential has a signing key, each entry carries its own
    signature (so removing one, which only tightens, needs no password) and
    unsigned entries are dropped. Older files fall back to the whole-file MAC.
    """
    rec = unlock._read(path())
    if not rec or rec.get("schema") != _SCHEMA or not isinstance(rec.get("rules"), dict):
        return {}
    pub = unlock.trusted_public_key()
    if pub is not None:
        return {rid: e for rid, e in rec["rules"].items()
                if isinstance(e, dict) and _unexpired(e)
                and unlock.signature_ok(_entry_payload(rid, e), e.get("sig"), pub)}
    key = unlock._grant_key()
    if not key or not hmac.compare_digest(str(rec.get("mac") or ""), _mac(rec["rules"], key)):
        return {}
    return rec["rules"]


def _save(rules: Dict[str, Any]) -> None:
    if unlock.trusted_public_key() is not None:
        unlock._write_private(path(), {"schema": _SCHEMA, "rules": rules})
        return
    key = unlock._grant_key()
    if key is None:
        raise ValueError("No unlock password is set. Run: prismor unlock --set-password")
    unlock._write_private(path(), {"schema": _SCHEMA, "rules": rules, "mac": _mac(rules, key)})


def active_ids() -> Set[str]:
    """Floor rules currently turned off. Never raises."""
    try:
        return set(_load())
    except Exception:
        return set()


def turn_off(rule_id: str, by: str = "", *, password: str = "") -> Dict[str, Any]:
    """Record ``rule_id`` as off. With a signing key in place the entry is
    signed with ``password`` (PermissionError if it's wrong)."""
    from prismor.runtime.policy_engine import is_self_protection_rule
    if is_self_protection_rule(rule_id):
        raise ValueError(f"{rule_id} guards Prismor itself and cannot be turned off; use prismor unlock")
    rules = _load()
    entry: Dict[str, Any] = {"at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"), "by": by[:120]}
    if unlock.trusted_public_key() is not None:
        entry["until"] = unlock._iso(unlock._now() + TTL_SECONDS)
        entry["sig"] = unlock.sign(_entry_payload(rule_id, entry), password)
    rules[rule_id] = entry
    _save(rules)
    return entry


def turn_on(rule_id: str) -> None:
    """Put ``rule_id`` back under the floor. Needs no password: it only tightens."""
    rules = _load()
    if rules.pop(rule_id, None) is not None:
        _save(rules)
