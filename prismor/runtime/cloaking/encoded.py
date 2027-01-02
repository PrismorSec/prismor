"""Encoded forms of a secret value, so the scrubbers also catch it re-encoded.

Exact-match scrubbing let ``printf %s @@SECRET:X@@ | base64`` (or ``| xxd -p``,
``| rev``) print the value in a form the scrubber did not recognise. Each
registered value is also matched as:

  - base64 and base64url at all three byte offsets, so the value is caught
    when it sits inside a longer encoded string (``Bearer <value>`` encoded),
  - lower- and upper-case hex,
  - URL (percent) encoding,
  - base32 at all five byte offsets, upper and lower case,
  - HTML character references, named (``&amp;``) and numeric (``&#65;``),
  - ``\\uXXXX`` escapes, for every character or only the ones JSON writers
    escape,
  - reversed.

Encoders wrap and space their output (``base64`` at 76 columns, ``xxd -p`` at
60, ``od -tx1`` with a space per byte), so each form is also matched with any
run of spaces, tabs or line breaks between its characters (``scrub_wrapped``).

This raises the bar, it does not close the door: a custom encoding (XOR, a
character split, a split across two commands) still gets past any scrubber.
Binding a secret to its hosts (``bindings.py``) is what stops a deliberate
leak.

Stdlib only: ``scrub-stream.sh`` runs this file as a script to write its
variant cache, without importing the prismor package.

    python3 encoded.py <secrets_dir>             # (re)write <secrets_dir>/.meta/encoded
    python3 encoded.py --wrapped <secrets_dir>   # stdin -> stdout, wrapped forms scrubbed
    python3 encoded.py --probe <secrets_dir>     # exit 10 when stdin holds no encoded or split form
    python3 encoded.py --lines <secrets_dir>     # stdin -> stdout per line, every form
"""
from __future__ import annotations

import base64
import html
import json
import os
import re
import sys
from functools import lru_cache
from pathlib import Path
from typing import List, Tuple
from urllib.parse import quote

# Below this a variant collides with ordinary output (a 6-char hex run is
# everywhere). Base64 of an 8-char value at offset 2 keeps only ~9 chars.
_MIN_VARIANT = 10


def _cores(raw: bytes, encode, bits: int, group: int) -> List[str]:
    """The chars that depend only on ``raw``, at each byte offset, for an encoding
    of ``bits`` bits per char that works on ``group`` bytes at a time."""
    out = []
    for k in range(group):
        enc = encode(b"\0" * k + raw).decode("ascii").rstrip("=")
        start = -(-8 * k // bits)               # first char fully inside raw
        end = (8 * (k + len(raw))) // bits      # chars wholly made of raw's bits
        out.append(enc[start:end])
    return out


def _u_escape(value: str, fmt: str, only: str = "") -> str:
    """``value`` with ``\\uXXXX`` for each UTF-16 unit, or just for the chars in ``only``."""
    out = []
    for c in value:
        if only and c not in only:
            out.append(c)
            continue
        units = c.encode("utf-16-be")
        out.extend("\\u" + format(units[i] << 8 | units[i + 1], fmt) for i in range(0, len(units), 2))
    return "".join(out)


def _markup_forms(value: str) -> List[str]:
    """HTML references and JSON / JavaScript escapes of ``value``."""
    named = html.escape(value)                  # & < > " and &#x27;
    js = json.dumps(value)[1:-1]                # " \ and non-ASCII
    forms = [named, html.escape(value, quote=False), named.replace("&#x27;", "&#39;"),
             "".join(f"&#{ord(c)};" for c in value), js]
    for fmt in ("04x", "04X"):
        forms += [
            "".join(f"&#x{ord(c):{fmt[-1]}};" for c in value),
            _u_escape(value, fmt),
            _u_escape(js, fmt, "<>&"),          # Go
            _u_escape(value, fmt, "<>&'\"+`"),  # .NET, PowerShell
        ]
    return forms


@lru_cache(maxsize=512)
def variants(value: str) -> Tuple[str, ...]:
    """Encoded forms of ``value`` worth scrubbing, longest first, value excluded."""
    raw = value.encode("utf-8")
    found = set()
    for core in _cores(raw, base64.b64encode, 6, 3):
        found.add(core)
        found.add(core.replace("+", "-").replace("/", "_"))
    for core in _cores(raw, base64.b32encode, 5, 5):
        found.update({core, core.lower()})
    hx = raw.hex()
    found.update({hx, hx.upper(), quote(value, safe=""), value[::-1]})
    found.update(_markup_forms(value))
    found.discard(value)
    keep = (v for v in found if len(v) >= _MIN_VARIANT and "\n" not in v and "\t" not in v)
    return tuple(sorted(keep, key=len, reverse=True))


def _scrubbable(v: str) -> bool:
    # Mirrors runtime.is_scrubbable_secret; kept here so this file stays
    # importable without the package. tests/test_cloak_bindings.py pins them equal.
    import re
    n = len(v)
    if n < 8 or n > 65536 or re.fullmatch(r"[A-Za-z][A-Za-z0-9+.-]*://[A-Za-z0-9.-]+(?::[0-9]+)?/?", v):
        return False
    if re.fullmatch(r"(?:~|\.\.?)/[A-Za-z0-9._/ -]*|/(?:Users|home|root|tmp|var|etc|opt|usr|private|mnt|Volumes|srv|Library|Applications|nix|snap)(?:/[A-Za-z0-9._ -]*)*|[A-Za-z]:[\\/][A-Za-z0-9._\\/ -]*", v):
        return False  # a filesystem path is config
    if re.fullmatch(r"(us|eu|ap|sa|ca|me|af|il|mx|cn)(-gov|-iso[a-z]?)?-(north|south|east|west|central|northeast|northwest|southeast|southwest)-[0-9]|(test|live|dev|prod|sandbox|staging|production|development|preview|local)([_-](mode|env|environment))?", v):
        return False  # a cloud region or deployment name is config
    if n >= 16:
        return True
    return (any(c.isdigit() for c in v) or any(not c.isalnum() for c in v)
            or (any(c.isupper() for c in v) and any(c.islower() for c in v)))


# Shorter forms matched across whitespace would hit ordinary text by chance.
_MIN_WRAPPED = 16
_GAP = "[ \\t\\r\\n]*"
_WS = re.compile(r"[ \t\r\n]+")


def scrub_wrapped(text: str, pairs) -> str:
    """Replace values and encoded forms split by whitespace or line breaks.

    ``pairs`` is ``(form, name)``: the raw value and its variants. Run after
    the contiguous pass; it only does regex work when the text with its
    whitespace removed still holds one of them.
    """
    if not _WS.search(text):
        return text
    flat = _WS.sub("", text)
    hits = [p for p in pairs if len(p[0]) >= _MIN_WRAPPED and p[0] in flat]
    for form, name in sorted(hits, key=lambda p: len(p[0]), reverse=True):
        if form not in flat:    # went with a longer form
            continue
        pattern = _GAP.join(re.escape(c) for c in form)
        text = re.sub(pattern, lambda _m, n=name: f"@@SECRET:{n}@@", text)
        flat = _WS.sub("", text)
    return text


def _vault_pairs(secrets_dir: str):
    sdir = Path(secrets_dir)
    for e in sorted(os.scandir(sdir), key=lambda e: e.name):
        if not e.is_file():
            continue
        try:
            value = (sdir / e.name).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            continue
        if _scrubbable(value):
            yield value, e.name
            for v in variants(value):
                yield v, e.name


def probe(secrets_dir: str, text: str) -> bool:
    """False when ``text`` holds no encoded form and no value or form split by
    whitespace. Raises when the cache does not match the vault."""
    sdir = Path(secrets_dir)
    names = sorted(e.name for e in os.scandir(sdir) if e.is_file())
    header, *lines = (sdir / ".meta" / "encoded").read_text(encoding="utf-8").split("\n")
    if header != _header(names):
        raise ValueError("stale cache")
    forms = [line.split("\t", 1)[1] for line in lines if line]
    values = []
    for name in names:
        try:
            values.append((sdir / name).read_text(encoding="utf-8").strip())
        except (OSError, UnicodeDecodeError):
            continue
    flat = _WS.sub("", text)
    for haystack, needles in ((text, forms), (flat, forms + [v for v in values if _scrubbable(v)])):
        # One pass over the text for the first 8 characters of any needle, then
        # a search per needle only if one was there. Every needle is that long.
        heads = {n[:8] for n in needles}
        if (not heads.isdisjoint(haystack[i:i + 8] for i in range(len(haystack) - 7))
                and any(n in haystack for n in needles)):
            return True
    return False


def _header(names: List[str]) -> str:
    # Bump the number when variants() gains a form: an old cache lacks it.
    return "#names2 " + " ".join(names)


def write_cache(secrets_dir: str) -> Path:
    """Write ``name<TAB>variant`` lines for every secret file, mode 0600.

    The first line lists the secret names, so the shell scrubber can tell a
    removed secret from an unchanged vault without forking. The cache sits in
    a dot-directory inside the vault: secret scans skip it (not a top-level
    file, not matched by ``*``) and the vault's read guard covers it.
    """
    sdir = Path(secrets_dir)
    names = sorted(e.name for e in os.scandir(sdir) if e.is_file())
    lines = [_header(names)]
    for name in names:
        try:
            value = (sdir / name).read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):   # one bad file must not drop the cache for all (CK-7)
            continue
        if _scrubbable(value):
            lines.extend(f"{name}\t{v}" for v in variants(value))
    cache_dir = sdir / ".meta"
    cache_dir.mkdir(mode=0o700, exist_ok=True)
    tmp = cache_dir / f"encoded.{os.getpid()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    final = cache_dir / "encoded"
    os.replace(tmp, final)
    return final


def scrub_lines(secrets_dir: str, src, dst) -> None:
    """Scrub each line as it arrives and flush it (Monitor streams its output
    as events). The vault is read again only when an entry came or went, e.g. a
    credential minted for the command being watched. A value split across lines is not
    matched: each line is scrubbed on its own."""
    pairs, seen = [], None
    for raw in iter(src.readline, b""):
        now = os.stat(secrets_dir).st_mtime_ns
        if now != seen:
            seen = now
            pairs = sorted(_vault_pairs(secrets_dir), key=lambda p: len(p[0]), reverse=True)
        line = raw.decode("utf-8", "surrogateescape")
        for form, name in pairs:
            if form in line:
                line = line.replace(form, f"@@SECRET:{name}@@")
        line = scrub_wrapped(line.rstrip("\n"), pairs) + ("\n" if line.endswith("\n") else "")
        dst.write(line.encode("utf-8", "surrogateescape"))
        dst.flush()


if __name__ == "__main__":
    if sys.argv[1] == "--lines":
        scrub_lines(sys.argv[2], sys.stdin.buffer, sys.stdout.buffer)
    elif sys.argv[1] == "--probe":
        sys.exit(0 if probe(sys.argv[2], sys.stdin.buffer.read().decode("utf-8", "surrogateescape")) else 10)
    elif sys.argv[1] == "--wrapped":
        data = sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
        out = scrub_wrapped(data, list(_vault_pairs(sys.argv[2])))
        sys.stdout.buffer.write(out.encode("utf-8", "surrogateescape"))
    else:
        write_cache(sys.argv[1])
