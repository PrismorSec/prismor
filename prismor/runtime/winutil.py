"""Small cross-platform helpers for Windows quirks (encoding, locks, ACLs).

Everything here is best effort and a no-op on POSIX where noted.
"""
from __future__ import annotations

import codecs
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional, Union

IS_WINDOWS = os.name == "nt"


def decode_bytes(data: bytes, strict: bool = False) -> str:
    """Decode file/stdin bytes BOM-aware (UTF-8/16/32, PowerShell 5.1 writes
    UTF-16), else UTF-8. Invalid bytes are replaced, or raise when ``strict``
    (secret values must never be stored with U+FFFD in them)."""
    errors = "strict" if strict else "replace"
    if data.startswith(codecs.BOM_UTF8):
        return data[3:].decode("utf-8", errors)
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return data.decode("utf-32", errors)
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", errors)
    return data.decode("utf-8", errors)


def norm_eol(data: bytes) -> bytes:
    """CRLF -> LF for text (binary left alone), so a line-ending-only edit
    (git autocrlf, a Windows editor) does not change a content hash."""
    return data if b"\0" in data else data.replace(b"\r\n", b"\n")


def read_text_file(path: Union[str, Path]) -> str:
    """Read a text file BOM-aware. Raises ``ValueError`` with a clear message
    (not a traceback-worthy OSError) when the file is missing or unreadable."""
    p = Path(path)
    try:
        return decode_bytes(p.read_bytes())
    except FileNotFoundError:
        raise ValueError(f"file not found: {p}") from None
    except IsADirectoryError:
        raise ValueError(f"not a file: {p}") from None
    except OSError as exc:
        raise ValueError(f"cannot read {p}: {exc.strerror or exc}") from None


def read_stdin_text() -> str:
    """Read all of stdin as UTF-8 regardless of the locale codec."""
    buf = getattr(sys.stdin, "buffer", None)
    if buf is None:
        return sys.stdin.read()
    return decode_bytes(buf.read())


def replace_retry(src: Any, dst: Any, attempts: int = 40, delay: float = 0.01) -> None:
    """``os.replace`` that retries on Windows sharing violations
    (WinError 5 / 32 while another process holds the target)."""
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1:
                raise
            time.sleep(min(delay * (i + 1), 0.1))


def _current_sid() -> str:
    """SID of the current user (``whoami /user``), or "". A SID needs no domain:
    ``USERDOMAIN`` is WORKGROUP in an ssh session but the account is MACHINE\\user."""
    if token_sid():
        return token_sid()
    try:
        out = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True,
                             text=True, timeout=10, stdin=subprocess.DEVNULL).stdout
        sid = out.strip().rsplit(",", 1)[-1].strip().strip('"')
        return sid if sid.startswith("S-1-") else ""
    except Exception:
        return ""


def restrict_to_current_user(path: Union[str, Path]) -> bool:
    """Windows: drop inherited ACLs and grant only the current user.
    No-op elsewhere; never raises. Returns False if icacls did not succeed."""
    if not IS_WINDOWS:
        return True
    try:
        sid = _current_sid()
        user = os.environ.get("USERNAME")
        domain = os.environ.get("USERDOMAIN")
        whos = ([f"*{sid}"] if sid else []) + ([f"{domain}\\{user}"] if user and domain else []) + ([user] if user else [])
        perm = "(OI)(CI)F" if Path(path).is_dir() else "F"
        for who in whos:
            r = subprocess.run(
                ["icacls", str(path), "/inheritance:r", "/grant:r", f"{who}:{perm}"],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, timeout=10, check=False,
            )
            if r.returncode == 0:
                return True
    except Exception:
        pass
    return False


# ── admin-only check (the Windows side of unlock's root anchor) ──────────────
# ctypes, not icacls: unlock reads the anchor on every hook call.

_SYSTEM, _ADMINS = "S-1-5-18", "S-1-5-32-544"
_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_ADMIN_SIDS = frozenset({_SYSTEM, _ADMINS, _TRUSTED_INSTALLER})
# GENERIC_ALL, GENERIC_WRITE, WRITE_DAC, WRITE_OWNER, DELETE, write/add-file,
# append/add-subdir, delete-child.
_WRITE_BITS = 0x10000000 | 0x40000000 | 0x00040000 | 0x00080000 | 0x00010000 | 0x2 | 0x4 | 0x40
# Above the anchor's own folder (ProgramData, the drive root) Users may create
# entries, which can't touch ours; they must not delete, re-own or re-ACL.
_PARENT_BITS = 0x10000000 | 0x00040000 | 0x00080000 | 0x00010000 | 0x40
_INHERIT_ONLY = 0x08
_DENY_TYPES = frozenset({1, 6, 10, 12})
_SID_AT_8 = frozenset({0, 9})  # ACCESS_ALLOWED(_CALLBACK)_ACE: mask, then the SID

_token_sid_cache: Optional[str] = None


def _sid_text(psid: int) -> Optional[str]:
    import ctypes
    from ctypes import wintypes as w
    adv = ctypes.WinDLL("advapi32")
    adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(w.LPWSTR)]
    out = w.LPWSTR()
    if not psid or not adv.ConvertSidToStringSidW(psid, ctypes.byref(out)):
        return None
    try:
        return out.value
    finally:
        ctypes.WinDLL("kernel32").LocalFree(ctypes.cast(out, ctypes.c_void_p))


def token_sid() -> str:
    """SID of the user this process runs as, read from its token (not the
    environment, which the caller controls), or ""."""
    global _token_sid_cache
    if _token_sid_cache is not None:
        return _token_sid_cache
    sid = ""
    try:
        import ctypes
        from ctypes import wintypes as w
        adv, k32 = ctypes.WinDLL("advapi32"), ctypes.WinDLL("kernel32")
        k32.GetCurrentProcess.restype = w.HANDLE
        adv.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
        adv.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ctypes.c_void_p, w.DWORD,
                                            ctypes.POINTER(w.DWORD)]
        tok = w.HANDLE()
        if adv.OpenProcessToken(k32.GetCurrentProcess(), 0x0008, ctypes.byref(tok)):  # TOKEN_QUERY
            try:
                n = w.DWORD()
                adv.GetTokenInformation(tok, 1, None, 0, ctypes.byref(n))  # TokenUser
                buf = ctypes.create_string_buffer(n.value)
                if adv.GetTokenInformation(tok, 1, buf, n, ctypes.byref(n)):
                    sid = _sid_text(ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p)).contents.value) or ""
            finally:
                k32.CloseHandle(tok)
    except Exception:
        sid = ""
    _token_sid_cache = sid
    return sid


def _owner_and_aces(path: Path):
    """(owner SID, [(type, flags, mask, sid)]) of ``path``; aces is None for a
    NULL DACL (everyone, full control). None when it can't be read."""
    import ctypes
    from ctypes import wintypes as w
    adv, k32 = ctypes.WinDLL("advapi32"), ctypes.WinDLL("kernel32")
    pp = ctypes.POINTER(ctypes.c_void_p)
    adv.GetNamedSecurityInfoW.argtypes = [w.LPCWSTR, ctypes.c_int, w.DWORD, pp, pp, pp, pp, pp]
    adv.GetNamedSecurityInfoW.restype = w.DWORD
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    owner, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT, OWNER | DACL
    if adv.GetNamedSecurityInfoW(str(path), 1, 0x1 | 0x4, ctypes.byref(owner), None,
                                 ctypes.byref(dacl), None, ctypes.byref(sd)):
        return None
    try:
        own = _sid_text(owner.value)
        if not dacl.value:
            return own, None
        count = ctypes.c_uint16.from_address(dacl.value + 4).value  # ACL.AceCount
        adv.GetAce.argtypes = [ctypes.c_void_p, w.DWORD, pp]
        aces = []
        for i in range(count):
            ace = ctypes.c_void_p()
            if not adv.GetAce(dacl.value, i, ctypes.byref(ace)):
                return None
            typ = ctypes.c_uint8.from_address(ace.value).value
            flags = ctypes.c_uint8.from_address(ace.value + 1).value
            mask = ctypes.c_uint32.from_address(ace.value + 4).value
            aces.append((typ, flags, mask, _sid_text(ace.value + 8) if typ in _SID_AT_8 else None))
        return own, aces
    finally:
        k32.LocalFree(sd.value)


def admin_only(path: Union[str, Path], own: int = 2) -> bool:
    """True when ``path`` exists and nothing but SYSTEM, Administrators or
    TrustedInstaller could have written it: they own it and its folder, and
    no one else holds a write right on either, or a delete / re-own / re-ACL
    right on any folder above. ``own`` is how many levels, from ``path`` up,
    get the full write check (the file and its folder; 1 for a folder alone).
    The Windows form of unlock._root_only.

    Under UAC an Administrator's unelevated token holds Administrators as
    deny-only, so an agent started normally can't write here either."""
    try:
        p = Path(path).resolve(strict=True)  # a junction is judged where it lands
        for depth, part in enumerate((p, *p.parents)):
            info = _owner_and_aces(part)
            if info is None or info[0] not in _ADMIN_SIDS or info[1] is None:
                return False
            bits = _WRITE_BITS if depth < own else _PARENT_BITS
            for typ, flags, mask, sid in info[1]:
                if flags & _INHERIT_ONLY or typ in _DENY_TYPES or sid in _ADMIN_SIDS:
                    continue
                if mask & bits:
                    return False
    except Exception:
        return False
    return True
