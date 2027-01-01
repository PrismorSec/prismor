"""Password-gated self-edit window.

Prismor blocks an agent from editing its own policy (see the self-protection
rules in ``default_policy.yaml``). That is the right default and a bad absolute:
sometimes the honest answer to a block really is "add an exception", and making
the human retype the agent's work by hand is how a security tool becomes the
thing people route around.

So the block lifts, briefly, when a human proves they are present:

    prismor unlock            # asks for the password, opens ~3 minutes
    prismor lock              # close it early

Inside the window the agent may run `prismor allow` and friends. Outside it,
every route is blocked. The window closes on its own — an expiry that has
lapsed resolves to "closed" and deletes the marker, so a forgotten unlock heals
instead of quietly becoming a permanent hole (the same self-healing shape as
``pause.py``).

**What this is and isn't.** The agent runs as the same user as the human, so
file permissions stop nothing on their own. Grants are signed with a key
derived from the password, so reading the credential is not enough to forge
one; but a same-user writer could still replace the credential with a
password of its own. `prismor unlock --harden` closes that: it anchors the
public key in a root-owned file (one sudo), and from then on only that key
counts. Without the anchor the boundary is the hook, as before.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

_CRED_SCHEMA = "prismor.unlock.v1"
_GRANT_SCHEMA = "prismor.unlock-grant.v1"

# Three minutes: long enough for an agent to make the edit it just asked for,
# short enough that walking away from the keyboard closes it.
DEFAULT_WINDOW_SECONDS = 180
MAX_WINDOW_SECONDS = 3600

# A window lets the agent edit policy and hook config. It never lets the agent
# touch the window's own credential, the pause key, the device identity, or the
# signed trail and its key, whichever rule caught the call (GHSA-v6vw-pfgj-4mg8).
# hookd.key signs the warm hook server's verdicts: whoever read it during a
# window could still forge an allow after the window closed.
_NEVER_LIFTED_RULE_IDS = frozenset({"audit-trail-tampering"})
_NEVER_LIFTED_TARGETS = re.compile(
    r"unlock(-grant)?\.json|pause\.(key|json)|identity\.json|receipt_signing_key"
    r"|telemetry_chain\.json|\.prismor/audit\b|hookd(-[0-9a-f]+)?\.(key|sock)",
    re.IGNORECASE,  # the rule matches case-blind, and so does a macOS path
)


def may_lift(rule_id: str, command: str = "", path: str = "", evidence: str = "") -> bool:
    """True when an open window may lift this self-protection block.

    Checked on the call's command and path in every spelling the engine
    matches (split quotes, homoglyphs, ANSI-C, any case), so a window never
    lifts a respelled read of what it must never lift.
    """
    if rule_id in _NEVER_LIFTED_RULE_IDS:
        return False
    from prismor.runtime.policy_engine import _dequote_shell, _fold_confusables, _respell_windows
    spellings = []
    for text in (path or "", command or "", evidence or ""):
        folded = _fold_confusables(text)
        win = _respell_windows(folded) or ""
        spellings += [text, folded, _dequote_shell(text) or "", _dequote_shell(folded) or "",
                      win, _dequote_shell(win) or ""]
    return not any(_NEVER_LIFTED_TARGETS.search(t) for t in spellings if t)

# scrypt, not a bare SHA-256: this is a human-chosen password, and the file it
# lives in is readable by anything running as the user. Cost parameters are the
# usual interactive-login figures (~100ms, 16MB).
_SCRYPT_N = 2 ** 14
_SCRYPT_R = 8
_SCRYPT_P = 1
_KEY_LEN = 32

# Failed attempts back off exponentially from the 5th, capped at an hour, so
# guessing costs time. Stored in the same file the guesser would have to be
# able to write anyway.
_FREE_ATTEMPTS = 5
_MAX_LOCKOUT_SECONDS = 3600


def prismor_home() -> Path:
    """Prismor home dir, honoring $PRISMOR_HOME (default ~/.prismor). On a
    system install this is /etc/prismor: only root may set the password or
    open a window, so a user can't unlock their own screening."""
    from prismor.runtime import system_install
    return system_install.policy_home()


def credential_path() -> Path:
    # Deliberately not inside identity.json: enrolling, unenrolling and device
    # revocation all rewrite that file, and none of them should cost the user
    # their unlock password.
    return prismor_home() / "unlock.json"


def grant_path() -> Path:
    return prismor_home() / "unlock-grant.json"


def _now() -> float:
    return time.time()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _write_private(path: Path, record: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record, indent=2), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _read(path: Path) -> Optional[Dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


# ── credential ───────────────────────────────────────────────────────────────

def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_KEY_LEN,
    )


def is_configured() -> bool:
    rec = _read(credential_path())
    return bool(rec and rec.get("schema") == _CRED_SCHEMA)


def method() -> Optional[str]:
    """"passphrase", "system", or None when unlock is not set up."""
    rec = _read(credential_path())
    return rec.get("method") if rec else None


def set_password(
    password: str,
    *,
    current: Optional[str] = None,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    system: bool = False,
) -> Dict[str, Any]:
    """Store the unlock credential.

    ``system=True`` records that unlocking should be verified against the
    operating system's own account password instead — no password hash is
    stored in that case, because there is nothing we should keep. Pass the OS
    password as ``password`` anyway: it seeds the grant-signing key (below).

    Changing a credential that already exists requires ``current`` to verify
    against it. Setting the *first* credential needs no proof — there is no
    operator to impersonate yet. Without this, anything that can import this
    module could silently replace the password (locking the operator out) or
    mint one on a fresh host and then open its own window; the CLI asked for
    the old password, the function did not. Raises ``PermissionError`` when the
    proof is missing or wrong, and writes nothing.
    """
    if is_configured() and not verify(current or "")[0]:
        raise PermissionError(
            "Changing the Prismor unlock password requires the current one."
        )
    record: Dict[str, Any] = {
        "schema": _CRED_SCHEMA,
        "method": "system" if system else "passphrase",
        "created_at": _iso(_now()),
        "window_seconds": max(30, min(int(window_seconds), MAX_WINDOW_SECONDS)),
        "failed_attempts": 0,
        "locked_until": None,
    }
    if not system:
        salt = secrets.token_bytes(16)
        record.update({
            "kdf": "scrypt",
            "n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P,
            "salt": base64.b64encode(salt).decode(),
            "hash": base64.b64encode(_derive(password, salt)).decode(),
        })
    if password:
        _add_signing_key(record, password)
    _write_private(credential_path(), record)
    return record


def clear_password() -> bool:
    """Forget the credential and close any open window."""
    close_window()
    try:
        if credential_path().exists():
            credential_path().unlink()
            return True
    except OSError:
        pass
    return False


# ── create or reset with the computer's own password ────────────────────────
#
# Creating the first password and replacing a forgotten one both need the
# operating system account password (on Linux the one sudo asks for). The
# dashboard is reachable by any local script, so without this an agent could
# set a password it chose on a fresh install, or after deleting this file,
# and approve its own blocks with it.

def account_check_available() -> bool:
    return sys.platform == "darwin" or sys.platform.startswith("linux")


def account_attempts_path() -> Path:
    return prismor_home() / "unlock-account-attempts.json"


def account_lockout_remaining() -> int:
    rec = _read(account_attempts_path()) or {}
    try:
        return max(0, int(float(rec.get("locked_until") or 0) - _now()))
    except (TypeError, ValueError):
        return 0


def verify_account_password(password: str) -> Tuple[bool, str]:
    """(ok, message) for the OS account password, with its own lockout so this
    can't be used to guess the login password. ponytail: the counter lives in
    a file the user owns, so deleting it resets the backoff; the OS check
    itself (sudo on Linux) still logs and slows each failure."""
    if not account_check_available():
        return False, "This computer's password can't be checked here. Run: prismor unlock --reset-password"
    wait = account_lockout_remaining()
    if wait:
        return False, f"Too many failed attempts — try again in {wait}s."
    ok = bool(password) and _verify_system_password(password)
    n = 0 if ok else int((_read(account_attempts_path()) or {}).get("failed_attempts") or 0) + 1
    until = (_now() + min(60 * (2 ** (n - _FREE_ATTEMPTS - 1)), _MAX_LOCKOUT_SECONDS)
             if n > _FREE_ATTEMPTS else None)
    _write_private(account_attempts_path(), {"failed_attempts": n, "locked_until": until})
    return (True, "") if ok else (False, "That is not this computer's password.")


def reset_password(new: str, account_password: str) -> Dict[str, Any]:
    """Create the unlock password, or replace a forgotten one, proven by the
    OS account password instead of the old Prismor one. Raises
    PermissionError (or ValueError for a short password) and changes nothing
    when that fails. When the key is anchored (``--harden``) the new password
    works only after ``prismor unlock --harden``, which takes sudo or UAC."""
    if len(new) < 8:
        raise ValueError("Use at least 8 characters.")
    ok, msg = verify_account_password(account_password)
    if not ok:
        raise PermissionError(msg)
    clear_password()
    return set_password(new)


def lockout_remaining() -> int:
    """Seconds until guessing is allowed again (0 when not locked out)."""
    rec = _read(credential_path())
    if not rec:
        return 0
    until = rec.get("locked_until")
    if not until:
        return 0
    try:
        return max(0, int(float(until) - _now()))
    except (TypeError, ValueError):
        return 0


def _record_attempt(success: bool) -> None:
    rec = _read(credential_path())
    if not rec:
        return
    if success:
        rec["failed_attempts"] = 0
        rec["locked_until"] = None
    else:
        n = int(rec.get("failed_attempts") or 0) + 1
        rec["failed_attempts"] = n
        if n > _FREE_ATTEMPTS:
            backoff = min(60 * (2 ** (n - _FREE_ATTEMPTS - 1)), _MAX_LOCKOUT_SECONDS)
            rec["locked_until"] = _now() + backoff
    _write_private(credential_path(), rec)


def _verify_system_password(password: str) -> bool:
    """Check a password against the OS account, without ever putting it in argv.

    macOS and Linux both ask sudo (`sudo -S -v`), which reads the password on
    stdin; so this is "the password sudo asks for", and works only for an
    account that may sudo. macOS used `security -i unlock-keychain`, but that
    exits 0 for any password, empty included, so it proved nothing. The sudo
    ticket is dropped before and after, so a check never leaves one for an
    agent to ride. Where sudo isn't available the answer is no: an
    unverifiable "yes" here would be the whole feature undone.
    """
    if not password or any(c in password for c in "\n\r\x00"):  # one stdin line, whole
        return False
    if sys.platform != "darwin" and not sys.platform.startswith("linux"):
        return False
    try:
        subprocess.run(["sudo", "-k"], capture_output=True, timeout=10)
        proc = subprocess.run(
            ["sudo", "-S", "-p", "", "-v"],
            input=(password + "\n").encode(),
            capture_output=True, timeout=15,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        try:
            subprocess.run(["sudo", "-k"], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            pass


def verify(password: str, *, against_anchor: bool = True) -> Tuple[bool, str]:
    """(ok, message). Never raises.

    ``against_anchor=False`` checks the credential alone; only ``harden()``
    uses it, to repair a stale anchor, and that path is gated by sudo.
    """
    rec = _read(credential_path())
    if not rec or rec.get("schema") != _CRED_SCHEMA:
        return False, "No unlock password is set. Run: prismor unlock --set-password"

    wait = lockout_remaining()
    if wait:
        return False, f"Too many failed attempts — try again in {wait}s."

    if rec.get("method") == "system":
        ok = _verify_system_password(password)
    else:
        try:
            salt = base64.b64decode(rec["salt"])
            expected = base64.b64decode(rec["hash"])
            ok = hmac.compare_digest(_derive(password, salt), expected)
        except (KeyError, ValueError, TypeError):
            return False, "The unlock credential is unreadable. Re-run: prismor unlock --set-password"

    # Once the signing key is anchored under root, the anchor is the authority
    # on which password is the operator's: a credential file the agent rewrote
    # for a password it knows still hashes fine, but derives the wrong key.
    if (ok and against_anchor and anchored_public_key() is not None
            and _public_key_for(password, rec) != anchored_public_key()):
        _record_attempt(False)
        return False, ("That password doesn't match your hardened unlock key. If you just changed "
                       "it, update the anchor with: prismor unlock --harden")

    _record_attempt(ok)
    return (True, "") if ok else (False, "That password is not right.")


# ── signing key + root anchor ────────────────────────────────────────────────
#
# Grants and floor-off records are Ed25519-signed with a key derived from the
# unlock password, so writing one takes the password, not just a read of
# unlock.json. That alone doesn't stop a same-user writer who replaces
# unlock.json with a password of its own. The anchor does: `prismor unlock
# --harden` copies the public key, once, into a root-owned file. From then on
# only that key counts, and changing it takes sudo. Daily `prismor unlock`
# still asks for the Prismor password only.

# Constant on purpose: an anchor location an env var could move is no anchor.
# On Windows it is an admin-only folder under ProgramData (from the shell API,
# not %ProgramData%), keyed by the user's SID, and changing it takes UAC.
if sys.platform == "win32":
    from prismor.runtime.system_install import PROGRAM_DATA as _PROGRAM_DATA
    _ANCHOR_DIR = Path(_PROGRAM_DATA or "C:/ProgramData") / "prismor-unlock"
else:
    _ANCHOR_DIR = Path("/etc/prismor-unlock")
_TRUSTED_UID = 0


def no_password_notice() -> Optional[str]:
    """What is missing while no Prismor password is set, or None.

    A system install has nothing to set: pause and unlock are the admin's."""
    from prismor.runtime import system_install
    try:
        if is_configured() or system_install.is_system_managed():
            return None
    except OSError:
        return None  # an unreadable home is reported by its own line
    return ("not set. Approvals are refused until you set one, and `prismor pause` only checks for "
            "a terminal, which a determined agent can fake. Run: prismor unlock --set-password")


def confirm_person(command: str, purpose: str, show: Optional[Callable[[], Tuple[List[str], Any]]] = None) -> str:
    """A person, not an agent, must run ``command``. Returns how they confirmed.

    prismor-self-edit blocks an agent running it through its hooks; this is
    the wall behind that, and the only one a wrapper can't step around. A pty
    wrapper (`script -c`, `unbuffer`, `expect`) gives the agent a terminal,
    and a script can clear its environment, but neither tells it the Prismor
    password. Without a password nothing here can tell a person from an agent,
    so it refuses, as the dashboard does (server._person_refused).

    ``show`` returns (what to print, what must still be the same once the
    password is typed). It is printed right above the password prompt and read
    again after it: if the thing changed while the person was typing, they
    approved something else, so nothing happens.
    """
    import getpass

    if not sys.stdin.isatty():
        raise SystemExit(f"This needs a person at the keyboard. Run it yourself in a terminal:\n  {command}")
    if not is_configured():
        raise SystemExit("No Prismor password is set, so this can't tell you from an agent.\n"
                         "Set one in your own terminal:  prismor unlock --set-password\n"
                         f"then run:  {command}")
    lines, before = show() if show else ([], None)
    if lines:
        # stderr, like the prompt: `> file` must not hide what is being approved.
        print("\n".join([f"You are about to {purpose}:", "", *lines, "", "Press Ctrl+C to stop. Nothing changes."]),
              file=sys.stderr, flush=True)
    try:
        password = getpass.getpass(f"Prismor password (to {purpose}): ")
    except (EOFError, KeyboardInterrupt):
        raise SystemExit("\nStopped. Nothing changed.")
    ok, msg = verify(password)
    if not ok:
        raise SystemExit(msg)
    if show and show()[1] != before:
        raise SystemExit("This changed while you were typing, so Prismor did nothing. Run the command again to review it.")
    return "password"


def _sign_seed(password: str, rec: Dict[str, Any]) -> Optional[bytes]:
    try:
        salt = base64.b64decode(rec["sign_salt"])
    except (KeyError, ValueError, TypeError):
        return None
    return hashlib.scrypt(
        ("prismor-unlock-sign:" + password).encode("utf-8"), salt=salt,
        n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=32,
    )


def _private_key(password: str, rec: Dict[str, Any]):
    seed = _sign_seed(password, rec)
    if seed is None:
        return None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(seed)


def _public_key_for(password: str, rec: Dict[str, Any]) -> Optional[str]:
    key = _private_key(password, rec)
    if key is None:
        return None
    from cryptography.hazmat.primitives import serialization
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw.hex()


def _add_signing_key(rec: Dict[str, Any], password: str) -> None:
    rec["sign_salt"] = base64.b64encode(secrets.token_bytes(16)).decode()
    rec["sign_pub"] = _public_key_for(password, rec)


def anchor_path() -> Optional[Path]:
    """Where this user's anchored public key lives; None where unsupported."""
    if sys.platform == "win32":
        from prismor.runtime.winutil import token_sid
        sid = token_sid()
        return _ANCHOR_DIR / f"{sid}.pub" if sid else None
    if not hasattr(os, "getuid"):
        return None
    return _ANCHOR_DIR / f"{os.getuid()}.pub"


def _root_only(path: Path, own: int = 2) -> bool:
    """True when ``path`` and every directory above it are owned by root and
    writable by nobody else — so nothing running as the user could have put
    it there or swapped a parent out from under it. On Windows: owned by
    SYSTEM or Administrators and writable by nobody else (winutil.admin_only)."""
    if sys.platform == "win32":
        from prismor.runtime.winutil import admin_only
        return admin_only(path, own)
    try:
        p = path.resolve(strict=True)
        for part in (p, *p.parents):
            st = os.stat(part)
            if st.st_uid != _TRUSTED_UID or st.st_mode & 0o022:
                return False
    except OSError:
        return False
    return True


_UNTRUSTED_ANCHOR = "!untrusted"


def anchored_public_key() -> Optional[str]:
    """The root-anchored public key (hex), None when not hardened.

    An anchor file that exists but isn't root-only returns a sentinel no key
    matches, so a tampered anchor fails closed instead of reading as absent.
    """
    p = anchor_path()
    if p is None or not os.path.lexists(p):
        return None
    if sys.platform == "win32" and not _root_only(p.parent, own=1):
        # Any user may create this folder under ProgramData (unlike /etc), so
        # one that isn't admin-only is someone else's, not a tampered anchor:
        # failing closed would let another user lock this one out. Nothing
        # short of an admin can turn a real anchor folder into this case.
        return None
    if not _root_only(p):
        return _UNTRUSTED_ANCHOR
    try:
        text = p.read_text(encoding="utf-8").strip()
    except OSError:
        return _UNTRUSTED_ANCHOR
    return text if re.fullmatch(r"[0-9a-f]{64}", text) else _UNTRUSTED_ANCHOR


def trusted_public_key() -> Optional[str]:
    """The key grants and floor-off records must be signed with, or None for
    a legacy credential that has no signing key yet (MAC only)."""
    anchored = anchored_public_key()
    if anchored is not None:
        return anchored
    rec = _read(credential_path()) or {}
    pub = rec.get("sign_pub")
    return pub if isinstance(pub, str) and pub else None


def sign(payload: Dict[str, Any], password: str) -> str:
    """Sign ``payload`` with the operator's key. PermissionError if the
    password doesn't derive the trusted key."""
    rec = _read(credential_path()) or {}
    key = _private_key(password or "", rec)
    if key is None or _public_key_for(password, rec) != trusted_public_key():
        raise PermissionError("That is not the Prismor unlock password.")
    return key.sign(_canonical(payload)).hex()


def signature_ok(payload: Dict[str, Any], sig: Any, pub: str) -> bool:
    if not isinstance(sig, str) or pub == _UNTRUSTED_ANCHOR:
        return False
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub)).verify(bytes.fromhex(sig), _canonical(payload))
        return True
    except Exception:
        return False


def _canonical(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def ensure_signing_key(password: str) -> bool:
    """Give a pre-signing credential its signing key. The password must have
    just verified. True when the credential changed."""
    rec = _read(credential_path())
    if not rec or rec.get("sign_pub"):
        return False
    _add_signing_key(rec, password)
    _write_private(credential_path(), rec)
    return True


def harden_offered() -> bool:
    return bool((_read(credential_path()) or {}).get("harden_offered"))


def mark_harden_offered() -> None:
    rec = _read(credential_path())
    if rec:
        rec["harden_offered"] = True
        _write_private(credential_path(), rec)


def sudo_needs_password() -> bool:
    """False when sudo runs without a password — then anything running as
    the user, the agent included, can rewrite the anchor too. On Windows the
    same holds for an elevated shell, or UAC that elevates without asking."""
    if sys.platform == "win32":
        return _uac_gates_admin()
    try:
        return subprocess.run(["sudo", "-n", "true"], capture_output=True, timeout=10).returncode != 0
    except (OSError, subprocess.SubprocessError):
        return True


def _uac_gates_admin() -> bool:
    from prismor.runtime import system_install
    if system_install.is_elevated():
        return False
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System") as k:
            values = {n: winreg.QueryValueEx(k, n)[0] for n in ("EnableLUA", "ConsentPromptBehaviorAdmin")}
    except OSError:
        return True
    # ponytail: no group-membership check, so a standard user on a machine
    # whose admins elevate silently is warned too.
    return values["EnableLUA"] != 0 and values["ConsentPromptBehaviorAdmin"] != 0


# Run elevated. Any user can create folders and junctions under ProgramData,
# so a folder already there may be an attacker's: refuse it if it, or anything
# in it, is a junction, link or folder (an elevated recursive delete would
# follow it). Otherwise take it over, reset its ACL (dropping explicit
# grants), lock it down, and delete plain files in it no admin owns. ASCII,
# because PowerShell 5.1 writes UTF-16 by default.
_WIN_HARDEN_PS = r"""
$ErrorActionPreference = 'Stop'
$d = '{dir}'; $f = '{file}'
$link = [IO.FileAttributes]::ReparsePoint
if (Test-Path -LiteralPath $d) {{
  if ((Get-Item -LiteralPath $d -Force).Attributes -band $link) {{ exit 3 }}
  foreach ($c in Get-ChildItem -LiteralPath $d -Force) {{
    if (($c.Attributes -band $link) -or $c.PSIsContainer) {{ exit 3 }}
  }}
  & takeown /F $d /A | Out-Null
  if ($LASTEXITCODE) {{ exit 4 }}
}} else {{ New-Item -ItemType Directory -Path $d | Out-Null }}
& icacls $d /reset /Q | Out-Null
if ($LASTEXITCODE) {{ exit 4 }}
& icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
if ($LASTEXITCODE) {{ exit 4 }}
& icacls $d /setowner '*S-1-5-32-544' /Q | Out-Null
if ($LASTEXITCODE) {{ exit 4 }}
$ok = @('S-1-5-18', 'S-1-5-32-544')
foreach ($c in Get-ChildItem -LiteralPath $d -Force) {{
  $owner = (Get-Acl -LiteralPath $c.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
  if ($ok -notcontains $owner) {{ [IO.File]::Delete($c.FullName) }}
}}
if (Test-Path -LiteralPath $f) {{ [IO.File]::Delete($f) }}
[IO.File]::WriteAllText($f, '{pub}' + [char]10, [Text.Encoding]::ASCII)
& icacls $f /reset /Q | Out-Null
& icacls $f /setowner '*S-1-5-32-544' /Q | Out-Null
"""


def _harden_steps_windows(p: Path, pub: str) -> Optional[str]:
    """Write the anchor through one elevated PowerShell (UAC asks when this
    shell isn't elevated). An error message, or None."""
    from prismor.runtime import system_install
    script = _WIN_HARDEN_PS.format(dir=str(p.parent), file=str(p), pub=pub)
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    ps = str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")
    if system_install.is_elevated():
        argv = [ps, "-NoProfile", "-NonInteractive", "-EncodedCommand", enc]
    else:
        argv = [ps, "-NoProfile", "-NonInteractive", "-Command",
                "$p = Start-Process -FilePath '" + ps + "' -Verb RunAs -Wait -PassThru -WindowStyle Hidden "
                "-ArgumentList '-NoProfile','-NonInteractive','-EncodedCommand','" + enc + "'; exit $p.ExitCode"]
    try:
        proc = subprocess.run(argv, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=300)
    except (OSError, subprocess.SubprocessError) as exc:
        return f"Could not start PowerShell: {exc}"
    if proc.returncode == 3:
        return (f"{p.parent} is, or holds, a junction, link or folder, so Prismor won't anchor there. "
                "An administrator should look at it and remove it.")
    if proc.returncode != 0:
        return "Elevation was declined or failed; nothing is anchored."
    return None


def harden(password: str) -> Tuple[bool, str]:
    """Anchor the signing key under root (prompts for sudo, or UAC on
    Windows). (ok, message)."""
    p = anchor_path()
    if p is None:
        return False, "Hardening needs a root-owned location; it isn't available on this platform yet."
    # Checked against the credential only, not the anchor: this is also how a
    # stale anchor gets repaired (a cancelled re-anchor, a changed OS
    # password). sudo below is the gate that matters.
    ok, msg = verify(password, against_anchor=False)
    if not ok:
        return False, msg
    rec = _read(credential_path()) or {}
    pub = _public_key_for(password, rec)
    if not pub or pub != rec.get("sign_pub"):
        # No key yet, or the OS password behind a system-method credential
        # changed: derive a fresh key from the password that just verified.
        _add_signing_key(rec, password)
        _write_private(credential_path(), rec)
        pub = rec["sign_pub"]
    if sys.platform == "win32":
        err = _harden_steps_windows(p, pub)
        if err:
            return False, err
        if anchored_public_key() != pub:
            return False, f"Wrote {p}, but it isn't admin-only, so Prismor won't trust it. Check its owner and ACL."
        return True, str(p)
    steps = [
        (["sudo", "install", "-d", "-o", "root", "-m", "755", str(p.parent)], None),
        (["sudo", "tee", str(p)], (pub + "\n").encode()),
        (["sudo", "chown", "root", str(p)], None),
        (["sudo", "chmod", "644", str(p)], None),
    ]
    for argv, stdin in steps:
        try:
            proc = subprocess.run(argv, input=stdin, stdout=subprocess.DEVNULL, timeout=120)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"Could not run sudo: {exc}"
        if proc.returncode != 0:
            return False, "sudo did not complete; nothing is anchored."
    if anchored_public_key() != pub:
        return False, f"Wrote {p}, but it isn't root-only, so Prismor won't trust it. Check the directory owners."
    return True, str(p)


# ── grant ────────────────────────────────────────────────────────────────────

def _grant_key() -> Optional[bytes]:
    """Key for the grant MAC, derived from the stored credential.

    Ties a grant to the credential that authorized it, so a marker written by
    something that never verified a password is rejected. Against a same-user
    attacker who can read the credential file this proves nothing — reading it
    is itself a blocked route, and the hook is the actual boundary.
    """
    rec = _read(credential_path())
    if not rec:
        return None
    material = f"{rec.get('hash') or ''}{rec.get('created_at') or ''}{rec.get('method') or ''}"
    return hashlib.sha256(("prismor-unlock-grant:" + material).encode()).digest()


def _mac(record: Dict[str, Any], key: bytes) -> str:
    payload = json.dumps(
        {k: record.get(k) for k in ("schema", "at", "until", "by", "workspace")},
        sort_keys=True, separators=(",", ":"),
    )
    return hmac.new(key, payload.encode(), hashlib.sha256).hexdigest()


def open_window(
    *,
    password: Optional[str] = None,
    duration_seconds: Optional[int] = None,
    workspace: Optional[Path] = None,
    by: str = "",
) -> Dict[str, Any]:
    """Open the self-edit window.

    With a signing key in place the grant is signed with ``password``, and a
    wrong or missing one raises PermissionError, so importing this function
    gets nothing without the password. Legacy credentials (no signing key
    yet) fall back to the MAC.
    """
    cred = _read(credential_path()) or {}
    configured = int(cred.get("window_seconds") or DEFAULT_WINDOW_SECONDS)
    seconds = int(duration_seconds) if duration_seconds else configured
    seconds = max(30, min(seconds, org_max_window_seconds() or MAX_WINDOW_SECONDS))

    now = _now()
    record: Dict[str, Any] = {
        "schema": _GRANT_SCHEMA,
        "at": _iso(now),
        "until": _iso(now + seconds),
        "by": (by or os.environ.get("USER") or "")[:120],
        "workspace": str(workspace.resolve()) if workspace else "",
    }
    if trusted_public_key() is not None:
        record["sig"] = sign(_grant_payload(record), password or "")
    else:
        key = _grant_key()
        if key:
            record["mac"] = _mac(record, key)
    _write_private(grant_path(), record)
    return record


def _grant_payload(record: Dict[str, Any]) -> Dict[str, Any]:
    return {k: record.get(k) for k in ("schema", "at", "until", "by", "workspace")}


def close_window() -> bool:
    """Close the window early. True if one was open. Never raises."""
    try:
        if grant_path().exists():
            grant_path().unlink()
            return True
    except OSError:
        pass
    return False


def _parse_iso(text: Any) -> Optional[float]:
    if not isinstance(text, str) or not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def active_state(workspace: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """The grant if a self-edit window is open right now, else None. Never raises.

    Checked on the hook hot path, so it stays cheap and fails closed: anything
    unparseable, unsigned, expired or scoped to another workspace is "closed".
    """
    if org_self_edit_disabled():
        return None

    rec = _read(grant_path())
    if not rec or rec.get("schema") != _GRANT_SCHEMA:
        return None

    until = _parse_iso(rec.get("until"))
    if until is None or _now() >= until:
        close_window()  # heal rather than linger
        return None

    # The cap is enforced when a grant is written, but a forged one skips that
    # path, so re-check it on read: a window reaching further than the ceiling
    # could ever grant never authorized anything, whatever its MAC says.
    if until - _now() > MAX_WINDOW_SECONDS:
        return None

    # Signed once a signing key exists (anchored or not); the MAC is only for
    # credentials from before signing, and never once an anchor is in place.
    pub = trusted_public_key()
    if pub is not None:
        if not signature_ok(_grant_payload(rec), rec.get("sig"), pub):
            return None
    else:
        key = _grant_key()
        if key is None:
            return None
        mac = rec.get("mac")
        if not isinstance(mac, str) or not hmac.compare_digest(mac, _mac(rec, key)):
            return None

    scoped = str(rec.get("workspace") or "")
    if scoped and workspace is not None:
        try:
            if str(workspace.resolve()) != scoped:
                return None
        except OSError:
            return None
    return rec


def is_open(workspace: Optional[Path] = None) -> bool:
    return active_state(workspace) is not None


def remaining_seconds(workspace: Optional[Path] = None) -> int:
    rec = active_state(workspace)
    if not rec:
        return 0
    until = _parse_iso(rec.get("until")) or 0
    return max(0, int(until - _now()))


# ── org controls (served by the control plane, Phase 4) ──────────────────────

def _org_self_edit() -> Dict[str, Any]:
    """``settings.self_edit`` from the cached SIGNED policy, or {}.

    Only ever read from a verified policy — this can only ever *relax*
    enforcement, so an unsigned file must not be able to say anything about it.
    """
    try:
        from prismor.runtime.enterprise import remote_policy as _remote
        rec = _remote.remote_self_edit()
    except Exception:
        return {}
    return rec if isinstance(rec, dict) else {}


def org_self_edit_disabled() -> bool:
    """True when the org has turned self-edit off for this device."""
    rec = _org_self_edit()
    return rec.get("enabled") is False


def org_max_window_seconds() -> Optional[int]:
    """The org's cap on the window, if it set one."""
    rec = _org_self_edit()
    try:
        seconds = int(rec.get("window_seconds"))
    except (TypeError, ValueError):
        return None
    return max(30, min(seconds, MAX_WINDOW_SECONDS)) if seconds > 0 else None
