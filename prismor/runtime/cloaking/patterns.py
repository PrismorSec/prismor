"""Secret-detection pattern management for Prismor cloaking.

Two pattern sources, in priority order:

  1. **Built-in** — ``builtin_patterns.txt`` shipped in this package. Conservative,
     known-prefix credential formats. The single source of truth shared with the
     bash hooks (``hooks/_patterns.sh`` reads the same file).
  2. **Custom** — a user-editable file at ``$PRISMOR_HOME/cloak_patterns.txt``
     (override with ``$PRISMOR_CLOAK_PATTERNS``) for org-specific token formats.
  3. **Org** — ``$PRISMOR_HOME/cloak_patterns.org.txt``, materialized from the
     signed remote policy's ``settings.cloak_patterns`` on every fetch (see
     :func:`write_org_patterns`). Read-only on the device: the console owns it.

Each line is one POSIX-ERE. Blank lines and ``#`` comments are ignored. The
``prismor cloak pattern`` CLI manages the custom file; built-ins are read-only.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import List

# builtin_patterns.txt lives one directory up from this module.
_BUILTIN_FILE = Path(__file__).resolve().parent / "builtin_patterns.txt"


def custom_patterns_file() -> Path:
    """Path to the user's editable custom-pattern file.

    Honors ``$PRISMOR_CLOAK_PATTERNS``; otherwise ``$PRISMOR_HOME/cloak_patterns.txt``
    (default ``~/.prismor/cloak_patterns.txt``). Mirrors ``hooks/_patterns.sh``.
    """
    override = os.environ.get("PRISMOR_CLOAK_PATTERNS")
    if override:
        return Path(override).expanduser()
    home = Path(os.environ.get("PRISMOR_HOME", Path.home() / ".prismor"))
    return home / "cloak_patterns.txt"


def org_patterns_file() -> Path:
    """The org-pushed pattern file, next to the custom one. Mirrors
    ``hooks/_patterns.sh``; not overridable, because the file is only ever
    written from a verified policy and a stray env var must not redirect it."""
    home = Path(os.environ.get("PRISMOR_HOME", Path.home() / ".prismor"))
    return home / "cloak_patterns.org.txt"


# path -> ((mtime_ns, size, inode), patterns). Every string the store scrubs
# asks for all three files: ~250 reads per hook call, now ~250 stats.
_READ_CACHE: dict = {}


def _read_patterns(path: Path) -> List[str]:
    try:
        st = path.stat()
    except OSError:
        return []
    sig = (st.st_mtime_ns, st.st_size, st.st_ino)
    hit = _READ_CACHE.get(str(path))
    if hit is not None and hit[0] == sig:
        return list(hit[1])
    out: List[str] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        out.append(line)
    _READ_CACHE[str(path)] = (sig, out)
    return list(out)


def builtin_patterns() -> List[str]:
    """Return the bundled built-in patterns."""
    return _read_patterns(_BUILTIN_FILE)


def list_custom_patterns() -> List[str]:
    """Return the user's custom patterns (empty if none registered)."""
    return _read_patterns(custom_patterns_file())


def list_org_patterns() -> List[str]:
    """Patterns the org pushed through the signed policy (empty if none)."""
    return _read_patterns(org_patterns_file())


def all_patterns() -> List[str]:
    """Built-ins, then custom, then org patterns — the effective detection set."""
    return builtin_patterns() + list_custom_patterns() + list_org_patterns()


def find_credentials(text: str) -> List[str]:
    """Credentials in ``text`` that the cloak patterns recognise, masked to a
    short prefix and length so the caller can report them without leaking."""
    hits: List[str] = []
    for p in all_patterns():
        try:
            found = re.finditer(p, text)
        except re.error:
            continue   # an ERE Python can't compile; the bash hooks still use it
        for m in found:
            v = m.group(0)
            masked = f"{v[:6]}…({len(v)} chars)"
            if masked not in hits:
                hits.append(masked)
    return hits


_MASK = "[REDACTED:secret]"
_mask_cache: tuple = ((), [])


def _mask_res() -> List["re.Pattern[str]"]:
    """The effective patterns compiled once per change of the pattern set.

    Each is held to a token start, so ``vcp_…`` inside ``foo_vcp_…`` or a key
    prefix glued to a longer identifier does not fire. DB URLs are left to
    ``redaction._URL_PASSWORD``, which knows placeholder passwords.
    """
    global _mask_cache
    pats = tuple(p for p in all_patterns() if "://" not in p)
    if pats != _mask_cache[0]:
        out = []
        for p in pats:
            try:
                out.append(re.compile(r"(?<![A-Za-z0-9_.+/-])(?:" + p + ")"))
            except re.error:
                continue
        _mask_cache = (pats, out)
    return _mask_cache[1]


def mask_credentials(text: str) -> tuple:
    """``(text, n)`` with every cloak-pattern credential replaced by a marker.

    For text the agent did not write (tool output): a value nobody registered
    is still a credential when it has a vendor's shape.
    """
    if not text:
        return text, 0
    n = 0
    for r in _mask_res():
        text, k = r.subn(_MASK, text)
        n += k
    text, k = _BEARER.subn(_bearer, text)
    return text, n + k


# `Authorization: Bearer <token>` holds a credential whatever its format. Only
# a value that looks random (upper, lower and a digit) is masked, so docs'
# `Bearer YOUR_API_KEY` and `Bearer $TOKEN` stay readable.
_BEARER = re.compile(r"(?i)(\bbearer[ \t]+)([A-Za-z0-9._~+/-]{20,}=*)")


def _bearer(m: "re.Match[str]") -> str:
    v = m.group(2)
    if re.search(r"[a-z]", v) and re.search(r"[A-Z]", v) and re.search(r"[0-9]", v):
        return m.group(1) + _MASK
    return m.group(0)


def write_org_patterns(patterns: List[str]) -> int:
    """Materialize the org's ``settings.cloak_patterns`` for the bash hooks.

    The hooks are pure bash and read pattern files, not policy YAML, so the
    verified remote policy is projected to a file here. Invalid regexes are
    skipped rather than failing the whole list - one bad org entry must not
    switch off the others. An empty list removes the file. Returns the number
    of patterns written.
    """
    path = org_patterns_file()
    kept: List[str] = []
    for raw in patterns or []:
        regex = str(raw).strip()
        if not regex or regex.startswith("#") or regex in kept:
            continue
        try:
            re.compile(regex)
        except re.error:
            continue
        kept.append(regex)
    if not kept:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    body = (
        "# Prismor cloaking - patterns pushed by your org's signed policy.\n"
        "# Managed by `prismor` on policy refresh; edits here are overwritten.\n"
        + "\n".join(kept) + "\n"
    )
    path.write_text(body, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return len(kept)


def add_pattern(regex: str) -> bool:
    """Append ``regex`` to the custom pattern file.

    Validates that the regex compiles before saving. Returns True if added,
    False if it was already present (built-in or custom). Raises ``ValueError``
    on an invalid regex.
    """
    regex = regex.strip()
    if not regex:
        raise ValueError("Pattern is empty.")
    try:
        re.compile(regex)
    except re.error as exc:
        raise ValueError(f"Invalid regex {regex!r}: {exc}") from exc

    if regex in builtin_patterns() or regex in list_custom_patterns() or regex in list_org_patterns():
        return False

    path = custom_patterns_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        path.parent.chmod(0o700)
    except PermissionError:
        pass
    if not path.exists():
        header = (
            "# Prismor cloaking — custom (org-specific) secret patterns.\n"
            "# One POSIX ERE per line. Managed by `prismor cloak pattern add/remove`.\n"
        )
        path.write_text(header, encoding="utf-8")
    with path.open("a", encoding="utf-8") as f:
        f.write(regex + "\n")
    return True


def remove_pattern(regex: str) -> bool:
    """Remove ``regex`` from the custom pattern file.

    Returns True if a line was removed. Built-in patterns cannot be removed
    (raises ``ValueError`` if ``regex`` is a built-in).
    """
    regex = regex.strip()
    if regex in builtin_patterns():
        raise ValueError(
            f"{regex!r} is a built-in pattern and cannot be removed."
        )
    if regex in list_org_patterns():
        raise ValueError(
            f"{regex!r} is pushed by your org's policy and cannot be removed here."
        )
    path = custom_patterns_file()
    if not path.exists():
        return False
    lines = path.read_text(encoding="utf-8").splitlines()
    kept = [ln for ln in lines if ln.strip() != regex]
    if len(kept) == len(lines):
        return False
    path.write_text("\n".join(kept) + "\n", encoding="utf-8")
    return True
