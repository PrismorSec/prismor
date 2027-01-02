from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from prismor.runtime.feed_signature import (
    MISMATCH,
    MISSING,
    SignatureResult,
    verify_feed_bytes,
)

CATEGORY_TO_FEED_TYPES = {
    "rate_limit": {"model_denial_of_service"},
    "prompt_injection": {"prompt_injection", "jailbreak", "policy_bypass"},
    "destructive_command": {"unsafe_tool_execution", "policy_bypass"},
    "remote_execution": {"unsafe_tool_execution", "policy_bypass"},
    "secret_access": {"data_exfiltration", "policy_bypass"},
    "secret_exfiltration": {"data_exfiltration", "policy_bypass"},
    "pii_exposure": {"data_exfiltration"},
    "risky_write": {"unsafe_tool_execution", "dependency_vulnerability"},
    "dependency_risk": {"dependency_vulnerability"},
    "dos_resource_exhaustion": {"model_denial_of_service"},
    "rce_canary": {"unsafe_tool_execution"},
    "db_modification": {"unsafe_tool_execution", "policy_bypass"},
    "db_access": {"data_exfiltration"},
    "privilege_escalation": {"policy_bypass"},
    "path_traversal": {"data_exfiltration"},
    "skill_risk": {"unsafe_tool_execution", "policy_bypass", "prompt_injection"},
    "network_isolation": {"data_exfiltration", "unsafe_tool_execution"},
    "change_control": {"unsafe_tool_execution"},
}


def load_feed(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """Load the advisory feed, verifying its detached Ed25519 signature.

    ``repo_root`` is honoured for backward compatibility, but only when it
    actually contains the feed. Otherwise (e.g. an installed wheel, where the
    legacy ``repo_root`` would point at ``site-packages``) the bundled-data
    resolver in :mod:`prismor.runtime.paths` locates it instead.

    The signature is ``<feed>.sig`` next to the feed; the key is the bundled
    ``keys/public.pub``. The returned dict carries the outcome under
    ``"_signature"`` (see :mod:`prismor.runtime.feed_signature`):

    * ``verified`` -- the feed is returned as is.
    * ``mismatch`` / ``missing`` -- the feed is refused: an empty advisory list
      is returned and a warning logged. Deleting the ``.sig`` must not be an
      easier bypass than editing it. ``PRISMOR_FEED_ALLOW_UNSIGNED=1`` accepts
      an unsigned feed (marked unverified) for local pipeline work.
    * ``unavailable`` -- no backend could check (no ``cryptography``, no
      OpenSSL 3, no key): the feed is used, marked unverified, with a warning.
      Advisories only enrich reports; refusing them would not make a hook safer.

    A feed downloaded by ``prismor feed update`` (:mod:`prismor.runtime.feed_update`)
    is used instead when its signature verifies and its ``updated`` is newer
    than the bundled feed's. ``"_source"`` says which one was returned:
    ``downloaded`` or ``bundled``.
    """
    resolved = None
    if repo_root is not None:
        candidate = Path(repo_root) / "advisories" / "immunity-feed.json"
        if candidate.exists():
            resolved = candidate

    if resolved is None:
        from prismor.runtime.paths import feed_path
        resolved = feed_path()

    cached = _cached_if_newer(resolved)
    if cached is not None:
        return cached

    data = resolved.read_bytes()
    result = _verify(resolved, data)
    sig: Dict[str, Any] = dict(result.as_dict())

    if result.status in (MISMATCH, MISSING) and not (
        result.status == MISSING and os.environ.get("PRISMOR_FEED_ALLOW_UNSIGNED") == "1"
    ):
        # MISSING also covers a garbled .sig, so don't print the bare word.
        _warn_once(resolved, result,
                   "advisory feed signature %s (%s) for %s; refusing to use the feed",
                   "does not match" if result.status == MISMATCH else "is missing or unreadable",
                   result.detail, resolved)
        sig["trusted"] = False
        return {"version": None, "advisories": [], "_signature": sig, "_source": "bundled"}

    if not result.ok:
        _warn_once(resolved, result,
                   "advisory feed %s could not be verified (%s); using it unverified",
                   resolved, result.detail or result.status)
    sig["trusted"] = result.ok
    feed = json.loads(data.decode("utf-8"))
    if isinstance(feed, dict):
        feed["_signature"] = sig
        feed["_source"] = "bundled"
    return feed


STALE_AFTER_DAYS = 7


def updated_ts(value: Any) -> float:
    """A feed's ``updated`` (ISO 8601) as epoch seconds; 0.0 when absent or unreadable."""
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


_UPDATED_RE = re.compile(rb'"updated"\s*:\s*"([^"]+)"')


def _bundled_updated(bundled: Path) -> float:
    """The bundled feed's ``updated`` without parsing 1.4 MB on every hook
    call: the pipeline writes it in the first few keys. Its signature is not
    checked here; a forged older date only lets a *verified* download win, and
    a forged newer one sends load_feed down the verified bundled path."""
    try:
        with open(bundled, "rb") as handle:
            head = handle.read(4096)
        found = _UPDATED_RE.search(head)
        if found:
            return updated_ts(found.group(1).decode("ascii", "replace"))
        feed = json.loads(bundled.read_bytes().decode("utf-8"))
        return updated_ts(feed.get("updated")) if isinstance(feed, dict) else 0.0
    except (OSError, ValueError):
        return 0.0


def _cached_if_newer(bundled: Path) -> Optional[Dict[str, Any]]:
    """The downloaded feed, only when it is newer than the bundled one and its
    signature verifies. Anything else returns None and the bundled feed is used."""
    from prismor.runtime.paths import feed_cache_path
    path = feed_cache_path()
    try:
        data = path.read_bytes()
        feed = json.loads(data.decode("utf-8"))
    except (OSError, ValueError):
        return None
    # Date first, signature second: the signature cache on disk holds one
    # entry, so verifying a feed that then loses would evict the winner's.
    if not isinstance(feed, dict) or updated_ts(feed.get("updated")) <= _bundled_updated(bundled):
        return None
    result = _verify(path, data)
    if not result.ok:  # strictly verified: this file came over the network
        _warn_once(path, result,
                   "downloaded advisory feed %s did not verify (%s); using the bundled feed",
                   path, result.detail or result.status)
        return None
    feed["_signature"] = dict(result.as_dict(), trusted=True)
    feed["_source"] = "downloaded"
    return feed


def feed_info(repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """What `prismor status`, `prismor audit` and `prismor feed` report about
    the feed in use: its date, where it came from and whether it is stale."""
    import time
    feed = load_feed(repo_root)
    ts = updated_ts(feed.get("updated"))
    age = int((time.time() - ts) // 86400) if ts else None
    return {
        "updated": feed.get("updated"),
        "source": feed.get("_source", "bundled"),
        "age_days": age,
        "stale": age is None or age > STALE_AFTER_DAYS,
        "advisories": len(feed.get("advisories") or []),
        "signature": (feed.get("_signature") or {}).get("status"),
    }


_WARNED: Set[Tuple[str, str]] = set()


def _verify(feed_file: Path, data: bytes) -> SignatureResult:
    from prismor.runtime.paths import public_key_path
    sig_path = feed_file.with_name(feed_file.name + ".sig")
    return verify_feed_bytes(data, sig_path, public_key_path())


def _warn_once(feed_file: Path, result: SignatureResult, msg: str, *args: Any) -> None:
    key = (str(feed_file), result.status)
    if key in _WARNED:
        return
    _WARNED.add(key)
    import logging  # lazy: only paid when there is something to say
    logging.getLogger("prismor.feed").warning("prismor: " + msg, *args)


def match_advisories(findings: List[Dict[str, Any]], feed: Dict[str, Any], limit: int = 5) -> List[Dict[str, Any]]:
    desired_types = set()
    for finding in findings:
      desired_types.update(CATEGORY_TO_FEED_TYPES.get(finding.get("category", ""), set()))

    if not desired_types:
        return []

    advisories = feed.get("advisories", [])
    matches = [advisory for advisory in advisories if advisory.get("type") in desired_types]
    matches.sort(key=lambda advisory: _severity_rank(advisory.get("severity", "unknown")), reverse=True)
    return matches[:limit]


def _severity_rank(severity: str) -> int:
    return {
        "critical": 5,
        "high": 4,
        "medium": 3,
        "low": 2,
        "unknown": 1,
    }.get(str(severity).lower(), 0)
