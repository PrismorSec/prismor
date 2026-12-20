"""Daily refresh of the advisory feed, so a new advisory needs no release.

The control plane publishes ``immunity-feed.json`` and ``immunity-feed.json.sig``
at :data:`DEFAULT_URL`, signed with the same key as the bundled feed.
:func:`update` downloads the pair, verifies the signature against the bundled
``keys/public.pub``, refuses anything older than what is already held, and
stores it under ``~/.prismor/cache/feed/``. ``feed.load_feed`` then prefers it.

Nothing here runs inside a hook call. ``prismor status`` and the hook daemon
call :func:`refresh_in_background`, which starts a detached process at most
once every 24 hours; ``prismor feed update`` runs :func:`update` directly.

``PRISMOR_FEED_URL`` overrides the URL. ``PRISMOR_NO_FEED_UPDATE=1`` turns the
refresh off, and so does ``PRISMOR_PRICING_OFFLINE=1`` (the existing "never
fetch" switch).
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any, Callable, Dict, Optional

DEFAULT_URL = "https://assets.prismor.dev/feed/immunity-feed.json"
REFRESH_INTERVAL_SECONDS = 24 * 3600
RETRY_AFTER_FAILURE_SECONDS = 3600
MAX_FEED_BYTES = 32 * 1024 * 1024
TIMEOUT_SECONDS = 20

_OFF_VARS = ("PRISMOR_NO_FEED_UPDATE", "PRISMOR_PRICING_OFFLINE")


def feed_url() -> str:
    return os.environ.get("PRISMOR_FEED_URL") or DEFAULT_URL


def disabled_reason() -> Optional[str]:
    """Why no download may happen, or None when it may."""
    for var in _OFF_VARS:
        if os.environ.get(var, "").strip().lower() not in ("", "0", "false", "no"):
            return f"{var} is set"
    return None


def _stamp() -> Path:
    from prismor.runtime.paths import feed_cache_path
    return feed_cache_path().with_name("last-check")


def _mark_attempt(age: float = 0.0) -> None:
    """Record an attempt ``age`` seconds in the past (0 = now)."""
    stamp = _stamp()
    try:
        stamp.parent.mkdir(parents=True, exist_ok=True)
        stamp.touch()
        when = time.time() - age
        os.utime(stamp, (when, when))
    except OSError:
        pass  # a read-only home: no throttle state, and update() will fail to store too


def last_attempt() -> Optional[float]:
    try:
        return _stamp().stat().st_mtime
    except OSError:
        return None


def refresh_due(now: Optional[float] = None) -> bool:
    if disabled_reason():
        return False
    last = last_attempt()
    return last is None or (now if now is not None else time.time()) - last >= REFRESH_INTERVAL_SECONDS


def _http_get(url: str) -> bytes:
    if not url.lower().startswith("https://"):
        raise ValueError(f"feed URL must be https: {url}")
    import urllib.request
    from prismor.runtime.http_ua import user_agent
    request = urllib.request.Request(url, headers={"User-Agent": user_agent()})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as resp:  # nosec B310 - https checked above
        data = resp.read(MAX_FEED_BYTES + 1)
    if len(data) > MAX_FEED_BYTES:
        raise ValueError(f"feed is larger than {MAX_FEED_BYTES} bytes")
    return data


def update(url: Optional[str] = None, fetch: Callable[[str], bytes] = _http_get) -> Dict[str, Any]:
    """Download, verify and store the feed. Never raises.

    ``status`` is one of ``updated``, ``current`` (already held), ``refused``
    (bad signature, or older than the feed in use), ``skipped`` (offline or
    opted out) or ``error`` (download or disk failure).
    """
    reason = disabled_reason()
    if reason:
        return {"status": "skipped", "detail": reason}
    url = url or feed_url()
    _mark_attempt()
    try:
        data = fetch(url)
        sig = fetch(url + ".sig")
    except Exception as exc:  # network, TLS, HTTP status, size
        _mark_attempt(REFRESH_INTERVAL_SECONDS - RETRY_AFTER_FAILURE_SECONDS)
        return {"status": "error", "detail": f"download failed: {exc}", "url": url}

    import shutil
    import tempfile
    from prismor.runtime.feed import load_feed, updated_ts
    from prismor.runtime.feed_signature import verify_feed_bytes
    from prismor.runtime.paths import feed_cache_path, public_key_path
    dest = feed_cache_path()
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        incoming = Path(tempfile.mkdtemp(dir=str(dest.parent), prefix=".incoming-"))
    except OSError as exc:
        return {"status": "error", "detail": f"cannot write {dest.parent}: {exc}", "url": url}
    try:
        new_feed, new_sig = incoming / dest.name, incoming / (dest.name + ".sig")
        new_feed.write_bytes(data)
        new_sig.write_bytes(sig)
        result = verify_feed_bytes(data, new_sig, public_key_path(), use_cache=False)
        if not result.ok:
            return {"status": "refused", "url": url,
                    "detail": f"signature {result.status}: {result.detail or 'not verified'}"}
        try:
            parsed = json.loads(data.decode("utf-8"))
        except ValueError as exc:
            return {"status": "refused", "detail": f"feed is not valid JSON: {exc}", "url": url}
        new_updated = parsed.get("updated") if isinstance(parsed, dict) else None
        new_ts = updated_ts(new_updated)
        if not new_ts:
            return {"status": "refused", "detail": "feed has no readable 'updated' date", "url": url}
        held = load_feed()  # the newer of the bundled feed and a verified earlier download
        held_ts = updated_ts(held.get("updated"))
        if new_ts < held_ts:
            return {"status": "refused", "url": url, "updated": new_updated,
                    "detail": f"feed dated {new_updated} is older than the one in use ({held.get('updated')})"}
        if new_ts == held_ts:
            return {"status": "current", "updated": new_updated, "url": url}
        # ponytail: two renames, so a reader between them sees the new signature
        # with the old feed. That fails verification and it uses the bundled feed
        # for that one call. A versioned directory would close the gap.
        os.replace(new_sig, dest.with_name(dest.name + ".sig"))
        os.replace(new_feed, dest)
        return {"status": "updated", "updated": new_updated, "url": url,
                "advisories": len(parsed.get("advisories") or [])}
    except OSError as exc:
        return {"status": "error", "detail": f"cannot store the feed: {exc}", "url": url}
    finally:
        shutil.rmtree(incoming, ignore_errors=True)


def _spawn() -> None:
    if os.environ.get("PYTEST_CURRENT_TEST"):
        return
    import subprocess
    import sys
    subprocess.Popen([sys.executable, "-m", "prismor.runtime.feed_update"],  # nosec B603 - fixed argv
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                     start_new_session=True, close_fds=True)


def refresh_in_background(spawn: Callable[[], None] = _spawn) -> bool:
    """Start a detached refresh if one is due. Returns at once; never raises."""
    try:
        if not refresh_due():
            return False
        _mark_attempt()  # claim the slot first: a burst of callers starts one process
        spawn()
        return True
    except Exception:
        return False


if __name__ == "__main__":
    update()
