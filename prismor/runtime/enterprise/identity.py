"""Device identity for Prismor — enterprise control plane link.

A Prismor install can be *enrolled* against an organization in the Prismor
control plane (prismor-web). Enrollment exchanges a short-lived enrollment
token for a long-lived, revocable **device key** and records the
``{org_id, user_id, device_id}`` this machine reports as.

The identity lives at ``$PRISMOR_HOME/identity.json`` (default
``~/.prismor/identity.json``) with ``0600`` permissions — it contains the
device key, which is a bearer credential for telemetry upload and policy
pull. It is intentionally separate from the scan API key and from cloaked
secrets so that revoking a lost laptop never breaks CI scans.

This module is import-safe with no third-party dependencies: enrollment and
control-plane I/O use ``urllib`` from the stdlib, mirroring ``sinks.py``.
"""
from __future__ import annotations

from prismor.runtime.http_ua import user_agent as _http_user_agent

import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

# Default control-plane base URL. Overridable via $PRISMOR_API_BASE so
# self-hosted / staging deployments can repoint without a rebuild.
# www is canonical: the apex is subject to host-level redirects that urllib
# will not follow for POSTs (a domain-level 308 once broke enrollment).
DEFAULT_API_BASE = "https://www.prismor.dev"

_SCHEMA = "prismor.runtime.identity.v1"

# The identity `system-sync` read as root, kept while it acts as a user who
# cannot read the key file (system_install._as_owner). None everywhere else.
held: Optional[Dict[str, Any]] = None


def prismor_home() -> Path:
    """Return the Prismor home dir, honoring $PRISMOR_HOME (default ~/.prismor)."""
    return Path(os.environ.get("PRISMOR_HOME", str(Path.home() / ".prismor")))


def identity_path() -> Path:
    # A system install enrolls the machine once, as root, for every user.
    from prismor.runtime import system_install
    if system_install.is_system_managed():
        return system_install.system_dir() / "identity.json"
    return prismor_home() / "identity.json"


def api_base() -> str:
    return os.environ.get("PRISMOR_API_BASE", DEFAULT_API_BASE).rstrip("/")


def _env_identity() -> Optional[Dict[str, Any]]:
    """Deviceless identity from ``$PRISMOR_AGENT_KEY``, or None.

    A deployed SDK agent (container, serverless worker) has no machine to
    enroll. Instead an org admin mints an **agent key** in the console and
    wires it into the deployment; the runtime presents it as the same Bearer
    credential a device key would be. The control plane attributes org/user/
    device server-side from the key, so no ids are needed locally. Env
    identity is read-only: it is never saved to identity.json and takes
    precedence over an enrolled file so container images with a baked-in
    enrollment can be overridden per-deployment.
    """
    key = (os.environ.get("PRISMOR_AGENT_KEY") or "").strip()
    if not key:
        return None
    return {
        "schema": _SCHEMA,
        "device_key": key,
        "source": "env",
        "api_base": api_base(),
        "label": os.environ.get("PRISMOR_AGENT_LABEL") or None,
    }


def load_identity() -> Optional[Dict[str, Any]]:
    """Load the enrolled device identity, or None if this machine is not enrolled.

    Returns a dict with at least ``device_key`` when enrolled (file identities
    also carry ``device_id``, ``org_id`` and ``user_id``; the control plane
    treats those as advisory and binds server-side from the key). A
    ``$PRISMOR_AGENT_KEY`` env identity — the deviceless SDK path — takes
    precedence over the file. Never raises — a malformed or missing file reads
    as "not enrolled" so the runtime degrades to local-only mode.
    """
    env = _env_identity()
    if env is not None:
        return env
    if held is not None:
        return dict(held)
    path = identity_path()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("device_key"):
        return None
    return data


def _public_identity_path() -> Path:
    from prismor.runtime import system_install
    return system_install.system_dir() / "identity-public.json"


def keyless_identity() -> Optional[Dict[str, Any]]:
    """A system install's identity as a non-admin user's process sees it:
    org/device/label, no key. Enough to know the machine is enrolled and apply
    the org policy an admin-run ``prismor system-sync`` pulled; never enough to
    call the control plane, which is what keeps the key off users' hands."""
    from prismor.runtime import system_install
    if not system_install.is_system_managed():
        return None
    try:
        data = json.loads(_public_identity_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("device_id") else None


def is_enrolled() -> bool:
    return (load_identity() or keyless_identity()) is not None and revoked_info() is None


def save_identity(identity: Dict[str, Any]) -> Path:
    """Persist the device identity with 0600 perms (0644 on a system install,
    where every user's hook reads it). Returns the path written."""
    from prismor.runtime import system_install
    path = identity_path()
    home = path.parent
    home.mkdir(parents=True, exist_ok=True)
    if not system_install.is_system_managed():
        try:
            home.chmod(0o700)
        except (PermissionError, OSError):
            pass
    record = {"schema": _SCHEMA, **identity}
    if system_install.is_system_managed():
        # The key stays admin-only; users' hooks get the public half and leave
        # every control-plane call to `prismor system-sync`.
        system_install.write_private(path, json.dumps(record, indent=2))
        public = {k: v for k, v in record.items() if k != "device_key"}
        system_install.write_shared(_public_identity_path(), json.dumps(public, indent=2))
    else:
        system_install.write_shared(path, json.dumps(record, indent=2))
    return path


def clear_identity() -> bool:
    """Remove the device identity (un-enroll). Returns True if one existed."""
    path = identity_path()
    from prismor.runtime import system_install
    if system_install.is_system_managed():
        try:
            _public_identity_path().unlink()
        except OSError:
            pass
    if path.exists():
        path.unlink()
        return True
    return False


# ---------------------------------------------------------------------------
# Revocation marker
#
# When the control plane says the device key is no longer valid, the key has
# been revoked (or the device deleted). We record that locally so the runtime
# (a) stops hammering the control plane with doomed requests, (b) can surface
# "this device was revoked" in `prismor enroll-status`, and (c) stops applying
# the org's policy. Built-in and project rules are unaffected.
#
# A 401/403 alone proves none of that: a firewall, a captive portal or a
# misconfigured gateway answers the same. Only the console's own error code
# *confirms* a revocation. An unconfirmed rejection just backs off for a few
# minutes, and the last good policy keeps applying.

# After this many seconds we try the control plane again, in case the device
# was un-revoked server-side or the 401 was a transient misconfiguration.
REVOKED_RETRY_SECONDS = 3600.0
UNCONFIRMED_RETRY_SECONDS = 300.0

# `error` slugs from prismor-web lib/device-auth/providers.
_REVOKED_CODES = frozenset({"invalid_device_key", "device_key_expired"})


def rejection_confirmed(exc: Any) -> bool:
    """Is this HTTPError the console itself rejecting the device key?"""
    if getattr(exc, "code", None) not in (401, 403):
        return False
    try:
        body = json.loads(exc.read(65536).decode("utf-8"))
    except Exception:
        return False
    return isinstance(body, dict) and body.get("error") in _REVOKED_CODES


def identity_scope() -> str:
    """Suffix for per-identity state files under $PRISMOR_HOME.

    "" for the machine's enrolled identity (paths unchanged). For a
    ``$PRISMOR_AGENT_KEY`` identity, ``.agent-<sha256(key)[:16]>``: an SDK agent
    run on a developer machine must not drain the machine's telemetry spool
    (its hook events were uploaded as the agent's), nor mark the machine
    revoked when the agent's key is rejected.
    """
    key = (os.environ.get("PRISMOR_AGENT_KEY") or "").strip()
    if not key:
        return ""
    import hashlib
    return ".agent-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _revoked_marker_path() -> Path:
    # On a system install the machine's marker sits with the policy it switches
    # off, where only an admin can write it. A process using its own agent key
    # keeps its own marker, which never speaks for the machine.
    from prismor.runtime import system_install
    scope = identity_scope()
    home = system_install.system_dir() if system_install.is_system_managed() and not scope else prismor_home()
    return home / f"device-revoked{scope}.json"


def _marker_mac(marker: Dict[str, Any]) -> Optional[str]:
    """MAC under the device key, so a hand-written marker does not count. The
    key is readable by the same user: a speed bump, like pause.key."""
    import hashlib
    import hmac
    key = str((load_identity() or {}).get("device_key") or "")
    if not key:
        return None
    body = json.dumps([marker.get("at"), marker.get("reason")]).encode("utf-8")
    return hmac.new(key.encode("utf-8"), b"prismor-revoked:" + body, hashlib.sha256).hexdigest()


def mark_revoked(reason: str = "", confirmed: bool = False) -> None:
    """Record that the control plane rejected this device's key. Never raises.

    ``confirmed`` (see :func:`rejection_confirmed`) makes it a revocation;
    otherwise it only starts a short backoff. An unconfirmed rejection never
    replaces a confirmed one."""
    import time
    if not confirmed and revoked_info():
        return
    marker: Dict[str, Any] = {"at": time.time(), "reason": reason[:300]}
    if confirmed:
        marker["confirmed"] = _marker_mac(marker)
    try:
        from prismor.runtime import system_install
        system_install.write_shared(_revoked_marker_path(), json.dumps(marker))
    except OSError:
        pass


def _read_marker(path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def revoked_info() -> Optional[Dict[str, Any]]:
    """The revocation marker ({at, reason}) if the console has revoked this
    device, else None. Never raises."""
    import hmac
    path = _revoked_marker_path()
    data = _read_marker(path)
    mac = (data or {}).get("confirmed")
    if not data or not isinstance(mac, str):
        return None
    from prismor.runtime import system_install
    if path.parent == system_install.system_dir() and system_install.is_system_managed():
        return data  # admin-written; users' hooks cannot read the key to check it
    want = _marker_mac(data)
    return data if want and hmac.compare_digest(mac.encode("utf-8"), want.encode("utf-8")) else None


def policy_revoked() -> bool:
    """Should the cached org policy stop applying? On a system install only the
    admin-owned machine marker can say so: a user can put any key they like in
    ``$PRISMOR_AGENT_KEY`` and have the console reject it."""
    from prismor.runtime import system_install
    if system_install.is_system_managed():
        marker = _read_marker(system_install.system_dir() / "device-revoked.json")
        return bool((marker or {}).get("confirmed"))
    return revoked_info() is not None


def verify_remote(timeout: float = 6.0) -> Dict[str, Any]:
    """Ask the control plane who this key actually is. One authenticated call.

    ``prismor enroll-status`` and ``doctor`` historically reported "Enrolled"
    from the *local* identity alone, so a typo'd, revoked, or wrong-org key
    still read as healthy - and an env key (``PRISMOR_AGENT_KEY``) carries no
    org/device fields at all, printing ``org: None``. A deployed agent then
    looks fine and reports nothing. This round-trips ``/api/policy/version``
    (device-authenticated, also bumps ``lastSeenAt``) and returns what the
    SERVER resolved.

    Returns ``{ok: True, org, device_id, kind, version, full_capture}`` or
    ``{ok: False, error: <short reason>}``. Never raises: verification failing
    must not break the command reporting it.
    """
    ident = load_identity()
    if not ident:
        return {"ok": False, "error": "not enrolled"}
    key = str(ident.get("device_key") or "")
    if not key:
        return {"ok": False, "error": "no device key in identity"}

    import urllib.error
    import urllib.request

    base = str(ident.get("api_base") or api_base()).rstrip("/")
    url = f"{base}/api/policy/version"
    req = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {key}"}, method="GET"
    )
    try:
        from prismor.runtime.http_ua import user_agent as _ua
        req.add_header("User-Agent", _ua())
    except Exception:
        pass
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # fixed or operator-configured URL  # nosec B310
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            return {"ok": False, "error": f"control plane rejected this key (HTTP {exc.code}) - revoked or wrong key"}
        return {"ok": False, "error": f"HTTP {exc.code} from {base}"}
    except (urllib.error.URLError, OSError) as exc:
        return {"ok": False, "error": f"unreachable ({exc.__class__.__name__})"}
    except ValueError:
        return {"ok": False, "error": "malformed response from the control plane"}

    return {
        "ok": True,
        "org": data.get("org"),
        "device_id": data.get("deviceId"),
        "kind": data.get("deviceKind"),
        "version": data.get("version"),
        "full_capture": data.get("fullCapture"),
    }


def revoked_backoff_active() -> bool:
    """True while we should skip control-plane calls after a revocation."""
    import time
    info = _read_marker(_revoked_marker_path())
    if not info:
        return False
    wait = REVOKED_RETRY_SECONDS if revoked_info() else UNCONFIRMED_RETRY_SECONDS
    try:
        return 0 <= time.time() - float(info.get("at", 0)) < wait
    except (TypeError, ValueError):
        return False


def clear_revoked() -> None:
    """Drop the revocation marker (successful auth or fresh enrollment)."""
    try:
        _revoked_marker_path().unlink()
    except OSError:
        pass


def _hostname_label() -> str:
    import socket
    try:
        return socket.gethostname()
    except OSError:
        return "unknown-host"


def enroll(token: str, base: Optional[str] = None, label: Optional[str] = None,
           timeout: float = 20.0) -> Dict[str, Any]:
    """Exchange a one-time enrollment token for a device identity and persist it.

    Calls ``POST {base}/api/devices/enroll`` with the enrollment token and a
    human-readable label (defaults to the hostname). On success the response
    carries ``device_id``, ``org_id``, ``user_id`` and ``device_key``; we store
    them and return the saved record. Raises RuntimeError with a readable
    message on any failure (network, non-2xx, malformed response).
    """
    import urllib.request
    import urllib.error
    from prismor.runtime import __version__ as _ver

    base = (base or api_base()).rstrip("/")
    label = label or _hostname_label()
    # Register this device's Ed25519 receipt-signing public key so the control
    # plane can verify signed telemetry receipts and pin the key to the device.
    # Best-effort: None when `cryptography` isn't installed; the server treats it
    # as optional and can still pin trusted-on-first-use from the first receipt.
    receipt_pubkey = None
    try:
        from prismor.runtime.enterprise import receipt_signing as _signing
        receipt_pubkey = _signing.public_key_b64()
    except Exception:
        receipt_pubkey = None
    payload = json.dumps({
        "token": token,
        "label": label,
        "platform": _platform(),
        "prismor_version": _ver,
        "receipt_pubkey": receipt_pubkey,
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{base}/api/devices/enroll",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    req.add_header("User-Agent", _http_user_agent())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # fixed or operator-configured URL  # nosec B310
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:200] if exc.fp else ""
        raise RuntimeError(f"enrollment rejected ({exc.code}): {detail or exc.reason}")
    except (urllib.error.URLError, ValueError, OSError) as exc:
        raise RuntimeError(f"enrollment failed: {exc}")

    for field in ("device_id", "org_id", "user_id", "device_key"):
        if not body.get(field):
            raise RuntimeError(f"enrollment response missing {field!r}")

    identity = {
        "device_id": body["device_id"],
        "org_id": body["org_id"],
        "user_id": body["user_id"],
        "device_key": body["device_key"],
        "org_name": body.get("org_name"),
        "label": label,
        "api_base": base,
    }
    save_identity(identity)
    clear_revoked()  # a fresh enrollment supersedes any prior revocation
    return identity


def _platform() -> str:
    import platform
    return platform.system().lower() or "unknown"
