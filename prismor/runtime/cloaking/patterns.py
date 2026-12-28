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
from typing import Iterable, List, Tuple

# builtin_patterns.txt lives one directory up from this module.
_BUILTIN_FILE = Path(__file__).resolve().parent / "builtin_patterns.txt"
_PROMPT_FILE = _BUILTIN_FILE.with_name("prompt_patterns.txt")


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


# ── Prompts ──────────────────────────────────────────────────────────────────
# What a person pastes, on top of the shared patterns. hooks/_patterns.sh has
# the same two steps for the bash guard; tests/test_prompt_secrets.py runs every
# sample through both.

_PEM_BEGIN = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")
_PEM_END = re.compile(r"-----END [A-Z0-9 ]+-----")
# ponytail: with no END line the last short line of the key (under 16
# characters) stays in the prompt; it does not help rebuild the key.
_PEM_RUN = re.compile(r"(?:[\s>]|\\[nr]|(?:Proc-Type|DEK-Info|Version|Comment): [^\n]*\n|[A-Za-z0-9+/=]{16,})*")
# A value under one of these names is a hash or an id, not a key.
_NOT_A_KEY = re.compile(r"(?i)tokenizer|(hash|sha[0-9]+|md5|digest|checksum|commit|[_-]id)([^a-z0-9]|$)")


def private_key_blocks(text: str) -> List[str]:
    """Every private key in ``text`` whole, BEGIN line to END line, as typed."""
    out: List[str] = []
    for m in _PEM_BEGIN.finditer(text):
        rest = text[m.end():].split("-----BEGIN ", 1)[0]
        end = _PEM_END.search(rest)
        body = rest[:end.end()] if end else _PEM_RUN.match(rest).group(0).rstrip("> \t\r\n")  # type: ignore[union-attr]
        if re.search(r"[A-Za-z0-9+/=]{40}", body):   # not a header quoted in prose
            out.append(m.group(0) + body)
    # Longest first: a cut-off copy handled before the whole key would split it.
    return sorted(dict.fromkeys(out), key=len, reverse=True)


def _random_looking(v: str) -> bool:
    if re.fullmatch(r"(sk-)?[a-fA-F0-9]{32,}", v):
        return True
    if re.fullmatch(r"[A-Za-z0-9]{24,}", v) and re.search(r"[A-Za-z]", v) and len(re.findall(r"[0-9]", v)) >= 5:
        return True   # one unbroken run with this many digits is not a word
    return bool(re.fullmatch(r"[A-Za-z0-9_+/-]{20,}={0,2}", v) and v[0] != "/" and len(re.findall(r"[0-9]", v)) >= 2
                and re.search(r"[a-z]", v) and re.search(r"[A-Z]", v))


def _password_looking(v: str) -> bool:
    if re.search(r"@@|[$<({\[]|://", v) or re.match(r"(?i)(password|passwd|changeme|example|test|your|xxx)", v):
        return False
    return bool(re.search(r"[A-Za-z]", v) and re.search(r"[0-9]", v)
                and (re.search(r"[!@#%^&*+?]", v) or (re.search(r"[a-z]", v) and re.search(r"[A-Z]", v))))


def prompt_secrets(text: str) -> List[str]:
    """Values in ``text`` that only the name next to them marks as secret."""
    out: List[str] = []
    # "my api key:" with the key on the next line, or in a code block below it.
    text = re.sub(r"[\r\t]", " ", text)
    text = re.sub(r": *\n(?: *(?:```[a-z]*)? *\n)* *", ": ", text)
    for p in _read_patterns(_PROMPT_FILE):
        good = _password_looking if p.startswith("(password") else _random_looking
        for line in text.split("\n"):
            for m in re.finditer(p, line, re.I):
                v = m.group(m.re.groups).rstrip(".!?:")
                if _NOT_A_KEY.search(line[m.start():m.start(m.re.groups)]):
                    continue
                if good(v) and v not in out:
                    out.append(v)
    return out


_MASK = "[REDACTED:secret]"

# ── Private key blocks ───────────────────────────────────────────────────────
# Not a line in builtin_patterns.txt: that list also decides what the guards
# vault and block, and one grep pattern sees only the first line of a key.
#
# A PEM or PGP marker, also with the spaces URL-encoded. Every label counts, so
# a certificate next to a key ends the key.
_KEY_MARK = re.compile(
    r"-{4,5}(?:[ +]|%20)?(BEGIN|END)((?:(?:[ +]|%20)[A-Z0-9]{1,20}){1,7})(?:[ +]|%20)?-{4,5}")
_KEY_RUN = re.compile(r"[A-Za-z0-9+/=%]+")
# What may stand between two runs of a key body: line breaks, the backslash of
# a literal \\n, and what quoting, diffs, `cat -n` or `grep -n` put around a
# line. No letters: a command placed after a fake BEGIN line must stay readable.
_KEY_GAP = re.compile(r"""[\s\\'",:>|()\-]*""")
_KEY_HEADERS = re.compile(
    r"""(?:[\s\\'",:>|()\-]|[nrt0-9])*(?:Proc-Type|DEK-Info|Version|Comment|Hash|Charset|MessageID)"""
    r""":[^\n\\'"]{0,200}""")
_KEY_FILLER = re.compile(r"[0-9]{1,6}|[+nrt]")   # a line number, a joining +, a lone \\n


def _keyish(run: str) -> bool:
    """Looks like base64 of random bytes, and not like a word or a path."""
    return (len(run) >= 16 and any(c.islower() for c in run)
            and any(c.isupper() for c in run) and any(c.isdigit() for c in run))


def _key_body(text: str, start: int, stop: int, forward: bool, closed: bool) -> Tuple[int, int]:
    """The base64 runs that follow ``start`` (or, backward, precede ``stop``)
    with nothing but separators between them; ``(0, 0)`` when there is no key."""
    runs: Iterable["re.Match[str]"] = _KEY_RUN.finditer(text, start, stop)
    if not forward:
        runs = reversed(list(runs))
    edge = start if forward else stop
    lo = hi = shorts = 0
    longs = found = False
    for m in runs:
        gap = (edge, m.start()) if forward else (m.end(), edge)
        if not _KEY_GAP.fullmatch(text, *gap):
            break
        edge = m.end() if forward else m.start()
        run = m.group(0)
        if len(run) >= 16:
            if forward and not longs and not _keyish(run):
                break
            longs, found = True, found or _keyish(run)
        elif _KEY_FILLER.fullmatch(run):
            continue
        else:
            # The short last line of a body and a PGP checksum, nothing else:
            # any other word may be a command.
            # ponytail: up to 15 characters of a key cut off mid-line and then
            # followed by other text stay; they do not help rebuild the key.
            shorts += 1
            last = run[0] == "=" or run[-1] == "=" or (
                (closed or stop == len(text)) and _KEY_GAP.fullmatch(text, edge, stop))
            if shorts > 2 or longs != forward or (forward and not last):
                break
        lo, hi = (lo if hi else m.start(), m.end()) if forward else (m.start(), hi or m.end())
    if lo and text[lo - 1] == "\\" and text[lo] in "nrt":
        lo += 1  # the letter of a literal \\n: without it the JSON around the key breaks
    return (lo, hi) if found else (0, 0)


def private_key_spans(text: str) -> List[Tuple[int, int]]:
    """``(start, end)`` of the body of every PEM or PGP private key in ``text``.

    Also of a block cut off before its END line, of the rest of one whose start
    is gone (the guards vault the header and first line as one value), and of
    keys with literal ``\\n`` as in JSON. The BEGIN/END lines and any headers are
    left out, as are public keys and certificates. One pass over the text.
    """
    if "PRIVATE" not in text:
        return []
    marks = [(m.start(), m.end(), m.group(1) == "BEGIN", "PRIVATE" in m.group(2) and "KEY" in m.group(2))
             for m in _KEY_MARK.finditer(text)]
    spans: List[Tuple[int, int]] = []
    for i, (start, end, begin, private) in enumerate(marks):
        if not private:
            continue
        if begin:
            stop = marks[i + 1][0] if i + 1 < len(marks) else len(text)
            closed = i + 1 < len(marks) and not marks[i + 1][2]
            head = _KEY_HEADERS.match(text, end, stop)
            while head:
                end, head = head.end(), _KEY_HEADERS.match(text, head.end(), stop)
            span = _key_body(text, end, stop, True, closed)
        else:
            span = _key_body(text, marks[i - 1][1] if i else 0, start, False, True)
        if span[1]:
            spans.append(span)
    return spans


def mask_private_keys(text: str, registered: Iterable[str] = ()) -> str:
    """``text`` with the body of every private key replaced by a marker.

    Run it before any other masking: a pattern or a vault entry that takes only
    the first line leaves the rest with no BEGIN line to find it by. A key that
    is in ``registered`` whole is left for the caller to swap for its name.
    """
    spans = private_key_spans(text)
    if not spans:
        return text
    whole = [m.span() for v in (r.strip() for r in registered) if "PRIVATE" in v and "END" in v and v in text
             for m in re.finditer(re.escape(v), text)]
    out, pos = [], 0
    for lo, hi in sorted(spans):
        if hi <= pos or any(a <= lo and hi <= b for a, b in whole):
            continue
        if lo >= pos:
            out += [text[pos:lo], _MASK]
        pos = hi
    return "".join(out) + text[pos:]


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
    masked = mask_private_keys(text)
    n, text = int(masked != text), masked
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
