"""Prismor Sweep — scan AI tool configs for leaked secrets, redact with encrypted vault.

Vault: a single AES-256-CBC encrypted file (~/.prismor/sweep.vault.enc) that
accumulates every redacted secret with its exact file:line:col location.
Password required for all mutating operations.
"""
from __future__ import annotations

import functools
import json
import os
import platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from getpass import getpass
from pathlib import Path
from typing import Optional

from prismor.runtime.cloaking.secrets_store import is_console
from prismor.runtime.winutil import decode_bytes, restrict_to_current_user

# ── Constants ───────────────────────────────────────────────────────────

PRISMOR_HOME = Path(os.environ.get("PRISMOR_HOME", Path.home() / ".prismor"))
VAULT_PATH = PRISMOR_HOME / "sweep.vault.enc"
VAULT_SALT_PATH = PRISMOR_HOME / "sweep.vault.salt"  # existence = vault initialized

# Minimum gitleaks version tested against (rule set and JSON schema differ across majors)
GITLEAKS_MIN_VERSION = (8, 18, 0)

# Optional custom rule config for AI-tool-specific patterns
_SWEEP_CONFIG = Path(__file__).parent / "sweep-gitleaks.toml"

# Basic fallback patterns used when gitleaks is not installed
_FALLBACK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    # Project/service-account/admin keys (sk-proj-…) carry a dash after the
    # prefix, which the legacy sk-<alnum> shape never matched.
    ("openai-api-key",    re.compile(r'sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}|sk-[A-Za-z0-9]{20,48}')),
    ("anthropic-api-key", re.compile(r'sk-ant-[A-Za-z0-9\-_]{20,}')),
    ("huggingface-token", re.compile(r'hf_[A-Za-z0-9]{30,50}')),
    ("github-pat",        re.compile(r'ghp_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}')),
    ("aws-access-key",    re.compile(r'(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])')),
    ("replicate-api-key", re.compile(r'r8_[A-Za-z0-9]{32,}')),
    ("generic-api-key",   re.compile(
        r'(?i)(?:api[_-]?key|secret[_-]?key|auth[_-]?token)\s*[:=]\s*["\']?([A-Za-z0-9\-_\.]{20,})'
    )),
]

# The password in scheme://user:password@host. Kept out of _FALLBACK_PATTERNS,
# which `discover` reads as a list of vendors, and out of the gitleaks rules,
# because gitleaks also decodes %40 and then returns a value that is not in the
# file. Stricter than redaction._URL_PASSWORD: with quotes allowed, one-line JSON
# such as "http://localhost:3000","by":"a@b.io" is a match. Redis has no user.
_URL_RULE = "connection-password"
_URL_PASSWORD = re.compile(
    rb"://[A-Za-z0-9_.+%\-]{0,64}:(?P<secret>[^\s:/@\"'`<>\\]{3,512})@"
    rb"(?P<host>\[[0-9A-Fa-f:.]+\]|[^\s/:?#@\"'`<>\\,;)]+|(?=/))")      # no host: a socket
_BEFORE_URL_PASSWORD = re.compile(r"://[A-Za-z0-9_.+%\-]{0,64}:\Z")
_NOT_A_PASSWORD = re.compile(
    r"[$#%][{(].*|\{.*\}|\$\w+|%\w+%|%[sdrv]"               # ${db_pw}, $(cat f), {cfg.pw}, $pw, %PW%, %s
    r"|•+|.*(?:…|\.{3})|.*\[\^.*"                            # masked or cut short by others, regex source
    r"|(?:.{4})?\*{4,}[0-9a-f]*|\*+[0-9a-f]*"                 # sweep's own masks
    r"|\d{1,5}[,;&?#)\]}|].*", re.DOTALL)                     # a port, then other text up to an @

# Directories to scan, keyed by tool name
TOOL_DIRS: dict[str, Path] = {
    "windsurf": Path.home() / ".codeium",
    "codex": Path.home() / ".codex",
    "antigravity": Path.home() / ".antigravity",
    "cursor": Path.home() / ".config" / "Cursor",
    # Cursor keeps its MCP config (mcp.json, with server tokens) here, not
    # under ~/.config/Cursor, which only holds editor state.
    "cursor-mcp": Path.home() / ".cursor",
    "claude": Path.home() / ".claude",
    "trae": Path.home() / ".trae",
    "kilocode": Path.home() / ".kilocode",
    "grok": Path.home() / ".grok",
    "herdr": Path.home() / ".config" / "herdr",
    "kiro": Path.home() / ".kiro",
    "crush": Path.home() / ".config" / "crush",
    "openhands": Path.home() / ".openhands",
    "qwen": Path.home() / ".qwen",
    "muse": Path.home() / ".config" / "muse",
    "continue": Path.home() / ".continue",
    "goose": Path.home() / ".config" / "goose",
    # Session transcripts live here too (events.jsonl, chats, sessions).
    "copilot": Path.home() / ".copilot",
    "gemini": Path.home() / ".gemini",
    "opencode": Path.home() / ".local" / "share" / "opencode",
}

# Config files that should NEVER be redacted (they hold keys the tools need)
CONFIG_ALLOWLIST = {
    "settings.json",
    "config.json",
    "config.yaml",
    "config.yml",
    "credentials.json",
    "prefs.json",
    "auth.json",
    ".env",
    # Tokens the Gemini CLI and Copilot CLI need to keep working.
    "oauth_creds.json",
    "mcp-config.json",
    # Claude Code's login and per-machine settings, and the files that hold MCP
    # server tokens for Codex, Cursor, Windsurf, Kilo Code and Crush.
    ".credentials.json",
    ".claude.json",
    "settings.local.json",
    "config.toml",
    "mcp.json",
    ".mcp.json",
    "mcp_config.json",
    "mcp_settings.json",
    "crush.json",
    "secrets.yaml",
}

# ANSI
_RED = "\033[0;31m"
_GREEN = "\033[0;32m"
_YELLOW = "\033[1;33m"
_BLUE = "\033[0;34m"
_DIM = "\033[2m"
_BOLD = "\033[1m"
_NC = "\033[0m"


def _c(text: str, color: str) -> str:
    if not sys.stderr.isatty():
        return text
    return f"{color}{text}{_NC}"


def info(msg: str) -> None:
    print(_c("[sweep]", _BLUE) + f" {msg}")


def ok(msg: str) -> None:
    print(_c("[sweep]", _GREEN) + f" {msg}")


def warn(msg: str) -> None:
    print(_c("[sweep]", _YELLOW) + f" {msg}")


def err(msg: str) -> None:
    print(_c("[sweep]", _RED) + f" {msg}", file=sys.stderr)


# ── Vault crypto ────────────────────────────────────────────────────────
# Native implementation of the `openssl enc -aes-256-cbc -pbkdf2 -salt` file
# format ("Salted__" + 8-byte salt + CBC ciphertext; PBKDF2-HMAC-SHA256, 10000
# iterations -> 32-byte key + 16-byte IV), so existing vaults stay readable and
# no openssl binary or POSIX-only pass_fds is needed (Windows).

_OSSL_MAGIC = b"Salted__"
_OSSL_ITER = 10000


def _ossl_key_iv(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    import hashlib
    d = hashlib.pbkdf2_hmac("sha256", passphrase.encode(), salt, _OSSL_ITER, 48)
    return d[:32], d[32:]


def _vault_encrypt(plaintext: bytes, passphrase: str) -> bytes:
    """Encrypt bytes with AES-256-CBC + PBKDF2 (openssl enc compatible)."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    salt = os.urandom(8)
    key, iv = _ossl_key_iv(passphrase, salt)
    padder = padding.PKCS7(128).padder()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(padder.update(plaintext) + padder.finalize()) + enc.finalize()
    return _OSSL_MAGIC + salt + ct


def _vault_decrypt(ciphertext: bytes, passphrase: str) -> bytes:
    """Decrypt AES-256-CBC + PBKDF2 (openssl enc compatible)."""
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    try:
        if ciphertext[:8] != _OSSL_MAGIC or (len(ciphertext) - 16) % 16:
            raise ValueError("bad header")
        key, iv = _ossl_key_iv(passphrase, ciphertext[8:16])
        dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = dec.update(ciphertext[16:]) + dec.finalize()
        unp = padding.PKCS7(128).unpadder()
        return unp.update(padded) + unp.finalize()
    except Exception:
        raise RuntimeError("Wrong passphrase or corrupted vault.")


def _read_text(filepath: str) -> str:
    """Read a file BOM-aware (PowerShell writes UTF-16)."""
    raw = Path(filepath).read_bytes()
    try:
        return decode_bytes(raw, strict=True)
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


def _encoding(data: bytes) -> str:
    return {b"\xff\xfe": "utf-16-le", b"\xfe\xff": "utf-16-be"}.get(bytes(data[:2]), "utf-8")


def _patch_file(filepath: str, edits: list[tuple[int, bytes, bytes]]) -> int:
    """Overwrite byte ranges with replacements of the same length; return how many.

    The file is never rewritten or resized, so lines an agent appends meanwhile
    are kept, and so is every byte that is not part of a secret. A range that no
    longer holds the expected bytes is left alone.
    """
    done = 0
    with open(filepath, "r+b") as fh:
        for offset, old, new in edits:
            assert len(old) == len(new)
            fh.seek(offset)
            if fh.read(len(old)) != old:
                continue
            fh.seek(offset)
            fh.write(new)
            done += 1
    return done


def _with_vault_lock(fn):
    """One vault change at a time. Each run reads the vault, adds to it and
    replaces it, so two at once dropped the other's entries, after both had
    already masked the only other copy of those secrets."""
    @functools.wraps(fn)
    def locked(*args, **kwargs):
        from prismor.runtime.store import _locked
        PRISMOR_HOME.mkdir(parents=True, exist_ok=True)
        with open(PRISMOR_HOME / "sweep.lock", "a+b") as fh, _locked(fh):
            return fn(*args, **kwargs)
    return locked


def _vault_exists() -> bool:
    return VAULT_PATH.exists() and VAULT_PATH.stat().st_size > 0


def _read_vault(passphrase: str) -> list[dict]:
    """Decrypt and parse vault entries."""
    if not _vault_exists():
        return []
    try:
        os.chmod(VAULT_PATH, 0o600)     # vaults from older versions were left 0644
    except OSError:
        pass
    ciphertext = VAULT_PATH.read_bytes()
    try:
        # CBC has no integrity check: about 1 wrong passphrase in 256 unpads
        # cleanly, and only the JSON parse (a ValueError) shows it was wrong.
        return json.loads(_vault_decrypt(ciphertext, passphrase))
    except (RuntimeError, ValueError):
        err("Wrong passphrase or corrupted vault.")
        raise SystemExit(1)


def _write_vault(entries: list[dict], passphrase: str) -> None:
    """Encrypt and write vault entries."""
    PRISMOR_HOME.mkdir(parents=True, exist_ok=True)
    plaintext = json.dumps(entries, indent=2).encode()
    ciphertext = _vault_encrypt(plaintext, passphrase)
    if _vault_decrypt(ciphertext, passphrase) != plaintext:
        raise RuntimeError("vault self-check failed; nothing written")
    tmp = VAULT_PATH.with_name(VAULT_PATH.name + ".tmp")
    # 0600 from creation: the umask (often 002 or 022) left it readable by others.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(ciphertext)
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, VAULT_PATH)
    restrict_to_current_user(PRISMOR_HOME)
    # Mark vault as initialized
    VAULT_SALT_PATH.touch()


# A new vault's passphrase; existing vaults keep opening with theirs.
_MIN_PASSPHRASE = 8


def _prompt_passphrase(confirm: bool = False) -> str:
    """Prompt user for vault passphrase. If confirm=True, ask twice (new vault)."""
    if not is_console(sys.stdin):
        env_pass = os.environ.get("PRISMOR_SWEEP_PASS")
        if env_pass:
            if confirm and len(env_pass) < _MIN_PASSPHRASE:
                raise RuntimeError(f"PRISMOR_SWEEP_PASS is too short for a new vault "
                                   f"(min {_MIN_PASSPHRASE} characters).")
            return env_pass
        raise RuntimeError("No TTY and PRISMOR_SWEEP_PASS not set.")

    if confirm:
        print()
        print(_c("=" * 60, _YELLOW))
        info("Creating your Prismor Sweep vault.")
        print()
        print(f"  This vault encrypts every secret we redact so you can")
        print(f"  restore them later if needed. It is protected by a")
        print(f"  passphrase that {_c('only you know', _BOLD)}.")
        print()
        print(f"  {_c('IMPORTANT:', _RED)}")
        print(f"  {_c('This passphrase is not stored anywhere and cannot be recovered.', _RED)}")
        print(f"  {_c('If you lose it, the vault is permanently locked.', _RED)}")
        print()
        print(f"  Store it somewhere safe:")
        print(f"    - a password manager")
        print(f"    - an encrypted note")
        print(f"    - {_c('NOT', _RED)} in a file inside these config directories")
        print(_c("=" * 60, _YELLOW))
        print()
        p1 = getpass("  Choose vault passphrase: ")
        if len(p1) < _MIN_PASSPHRASE:
            err(f"Passphrase too short (min {_MIN_PASSPHRASE} characters).")
            raise SystemExit(1)
        p2 = getpass("  Confirm passphrase: ")
        if p1 != p2:
            err("Passphrases don't match.")
            raise SystemExit(1)
        print()
        ok("Vault passphrase set. Keep it safe.")
        print()
        return p1
    else:
        return getpass("  Vault passphrase: ")


# ── Gitleaks scanner ────────────────────────────────────────────────────

def _gitleaks_install_hint() -> str:
    """Return a platform-appropriate install hint for gitleaks."""
    system = platform.system()
    if system == "Darwin":
        return "brew install gitleaks"
    if system == "Linux":
        return (
            "go install github.com/gitleaks/gitleaks/v8@latest\n"
            "  Or download a pre-built binary from https://github.com/gitleaks/gitleaks/releases"
        )
    if system == "Windows":
        return (
            "choco install gitleaks  (or: winget install gitleaks.gitleaks)\n"
            "  Or download a pre-built binary from https://github.com/gitleaks/gitleaks/releases"
        )
    return "https://github.com/gitleaks/gitleaks/releases"


def _find_gitleaks() -> Optional[str]:
    """Return gitleaks binary path, or None if not installed."""
    return shutil.which("gitleaks")


def _check_gitleaks_version(path: str) -> None:
    """Warn (non-fatal) if installed gitleaks is below the minimum tested version."""
    try:
        result = subprocess.run(
            [path, "version"], capture_output=True, text=True, timeout=5
        )
        version_output = (result.stdout + result.stderr).strip()
        m = re.search(r'v?(\d+)\.(\d+)\.(\d+)', version_output)
        if m:
            found = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
            if found < GITLEAKS_MIN_VERSION:
                min_str = ".".join(str(v) for v in GITLEAKS_MIN_VERSION)
                found_str = ".".join(str(v) for v in found)
                warn(
                    f"gitleaks {found_str} is below minimum tested version {min_str} — "
                    "built-in rule set and JSON report schema have changed across major versions; "
                    "results may vary. Consider upgrading."
                )
    except (subprocess.TimeoutExpired, OSError, ValueError):
        pass  # Non-fatal; proceed with whatever version is present


# gitleaks skips files larger than this. Agent transcripts routinely pass 1 MB
# (over half of them on a busy laptop), so a 1 MB cap hid most of the leaks.
_GITLEAKS_MAX_MB = "256"


def _scan_directory(gitleaks: str, directory: Path) -> list[dict]:
    """Run gitleaks on a directory or file, return findings. RuntimeError if it fails."""
    # mkstemp creates with 0o600 perms — secrets are safe if the process crashes mid-scan
    fd, report_path = tempfile.mkstemp(suffix=".json")
    os.close(fd)  # gitleaks opens the file itself; we just need the path

    try:
        cmd = [
            gitleaks, "dir", str(directory),
            "--report-format", "json",
            "--report-path", report_path,
            "--no-banner",
            "--max-target-megabytes", _GITLEAKS_MAX_MB,
            "--exit-code", "0",
            "-l", "warn",
        ]
        if _SWEEP_CONFIG.exists():
            cmd += ["--config", str(_SWEEP_CONFIG)]

        result = subprocess.run(cmd, capture_output=True)
        if getattr(result, "returncode", 0):
            raise RuntimeError(f"gitleaks failed (exit {result.returncode})")
        skipped = (getattr(result, "stderr", None) or b"").count(b"skipping file")
        if skipped:
            err(f"gitleaks could not read or skipped {skipped} file(s) in {directory}.")
        report = Path(report_path)
        if report.exists() and report.stat().st_size > 0:
            return json.loads(report.read_text(encoding="utf-8"))
        return []
    finally:
        Path(report_path).unlink(missing_ok=True)


_FALLBACK_EXTS = {
    '.json', '.jsonl', '.ndjson', '.jsonc', '.yaml', '.yml', '.toml', '.env', '.txt', '.md',
    '.log', '.conf', '.cfg', '.ini', '.py', '.js', '.ts', '.sh', '.csv', '.xml',
}
_FALLBACK_MAX_BYTES = 8 * 1024 * 1024


def _is_utf16(filepath: str) -> bool:
    try:
        if os.path.getsize(filepath) > _FALLBACK_MAX_BYTES:
            return False
        with open(filepath, "rb") as fh:
            return fh.read(2) in (b"\xff\xfe", b"\xfe\xff")
    except OSError:
        return False


def _fallback_wanted(filepath: str, filename: str) -> bool:
    """Text files the basic scanner reads: known extensions, plus files with no
    extension (shell histories, agent logs) that are not binary."""
    if any(filename.endswith(ext) for ext in _FALLBACK_EXTS):
        return True
    if "." in filename.lstrip("."):
        return False
    try:
        if os.path.getsize(filepath) > _FALLBACK_MAX_BYTES:
            return False
        with open(filepath, "rb") as fh:
            head = fh.read(4096)
    except OSError:
        return False
    return b"\0" not in head or _is_utf16(filepath)


def _walk(path: Path):
    """os.walk that also accepts a single file."""
    if path.is_file():
        return [(str(path.parent), [], [path.name])]
    return os.walk(path)


_DATABASE = re.compile(r"\.(?:db|sqlite3?|vscdb)(?:-wal)?$", re.IGNORECASE)


def _database_scan(directory: Path) -> list[dict]:
    """Keys in SQLite files, which gitleaks skips as binary. Reported only:
    changing a database behind its application's back can corrupt it."""
    findings: list[dict] = []
    # ponytail: vendor patterns over the raw file. A key split across two pages
    # is missed; read the tables with sqlite3 if that shows up.
    patterns = [(r, re.compile(p.pattern.encode(), p.flags & re.IGNORECASE))
                for r, p in _FALLBACK_PATTERNS if r != "generic-api-key"]
    for root, dirs, files in _walk(directory):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
        for filename in files:
            if not _DATABASE.search(filename):
                continue
            filepath = os.path.join(root, filename)
            seen: set[tuple[str, bytes]] = set()
            try:
                with open(filepath, "rb") as fh:
                    chunk = fh.read(_DB_CHUNK)
                    while chunk:
                        seen.update((r, m.group(0)) for r, p in patterns for m in p.finditer(chunk))
                        seen.update((_URL_RULE, m.group("secret"))
                                    for m, placeholder in _connection_passwords(chunk) if not placeholder)
                        more = fh.read(_DB_CHUNK)
                        # Overlap, so a key on the boundary is still seen whole.
                        chunk = chunk[-512:] + more if more else b""
            except OSError:
                continue
            # A key cut short at a chunk's end is a prefix of the whole one.
            findings.extend({
                "File": filepath, "RuleID": rule, "Secret": secret.decode("latin-1"),
                "StartLine": 0, "StartColumn": 0, "EndColumn": 0, "Database": True,
            } for rule, secret in sorted(seen)
                if rule == _URL_RULE or not any(o != secret and o.startswith(secret) for r, o in seen if r == rule))
    return findings


_DB_CHUNK = 16 * 1024 * 1024


def _fallback_scan(directory: Path, *, only_utf16: bool = False) -> list[dict]:
    """Minimal built-in pattern scan used when gitleaks is not installed.

    Covers common AI-tool secret formats so `prismor sweep` still catches obvious
    leaks on a fresh machine before the user has installed the gitleaks dependency.
    Agent transcripts are ``.jsonl``; a scan that skipped them missed the main
    place secrets leak to. With ``only_utf16`` it reads just UTF-16 files, which
    gitleaks does not decode (PowerShell redirects write them).
    """
    findings: list[dict] = []
    skip_dirs = {'.git', '__pycache__', 'node_modules', '.tox', 'venv', '.venv'}

    for root, dirs, files in _walk(directory):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for filename in files:
            filepath = os.path.join(root, filename)
            if only_utf16:
                if not _is_utf16(filepath):
                    continue
            elif not _fallback_wanted(filepath, filename):
                continue
            try:
                for lineno, line in enumerate(_read_text(filepath).splitlines(), 1):
                    for rule_id, pattern in _FALLBACK_PATTERNS:
                        for m in pattern.finditer(line):
                            findings.append({
                                "File": filepath,
                                "RuleID": rule_id,
                                "Secret": m.group(1) if m.lastindex else m.group(0),
                                "StartLine": lineno,
                                "StartColumn": m.start(),
                                "EndColumn": m.end(),
                                "Match": line.strip()[:200],
                                "Description": "basic-mode finding (gitleaks not installed)",
                            })
            except (OSError, PermissionError):
                pass

    return findings


def _connection_passwords(data: bytes):
    """(match, is_placeholder) for each password in a connection address."""
    from prismor.runtime.data_boundary import _PLACEHOLDER_CREDS
    from prismor.runtime.redaction import is_placeholder_password
    for m in _URL_PASSWORD.finditer(data):
        secret, host = (m.group(g).decode("utf-8", "replace") for g in ("secret", "host"))
        yield m, bool(is_placeholder_password(secret, host) or _NOT_A_PASSWORD.fullmatch(secret)
                      # "password" on a bare name is an example; on a full host it may be real.
                      or secret.lower() in _PLACEHOLDER_CREDS and "." not in host)


def _connection_scan(directory: Path) -> list[dict]:
    """Passwords in connection addresses, in every text file whatever its name.
    Runs with and without gitleaks, whose rules do not cover them."""
    findings: list[dict] = []
    for root, dirs, files in _walk(directory):
        dirs[:] = [d for d in dirs if d not in {".git", "node_modules"}]
        for filename in files:
            filepath = os.path.join(root, filename)
            if _DATABASE.search(filename):
                continue            # _database_scan reads these
            try:
                if not os.path.isfile(filepath) or os.path.getsize(filepath) > int(_GITLEAKS_MAX_MB) << 20:
                    continue        # a pipe or socket would hang; gitleaks reports the large ones
                if _is_utf16(filepath):
                    data = _read_text(filepath).encode("utf-8", "replace")
                else:
                    with open(filepath, "rb") as fh:
                        data = fh.read(4096)
                        if b"\0" in data:
                            continue
                        data += fh.read()
            except OSError:
                continue
            line, at = 1, 0
            for m, placeholder in _connection_passwords(data):
                line += data.count(b"\n", at, m.start("secret"))
                at = m.start("secret")
                col = at - (data.rfind(b"\n", 0, at) + 1)
                findings.append({
                    "File": filepath, "RuleID": _URL_RULE,
                    "Secret": m.group("secret").decode("utf-8", "replace"),
                    "StartLine": line, "StartColumn": col, "EndColumn": col + len(m.group("secret")),
                    "Placeholder": placeholder,
                })
    return findings


_GIT_ID_KEY = re.compile(
    r'(?:"(?:sha|sha1|[a-z_]*commit|commitsha|commit_sha|gitcommitsha|oid|head|tree|parent|revision|ref)\\*"\s*:\s*\\*"'
    r'|commit\s+)([0-9a-f]{40})(?![0-9a-z])',     # `git log`, and JSON quoted inside a transcript
    re.IGNORECASE,
)


def _is_git_object_id(finding: dict) -> bool:
    """A 40-hex "secret" sitting in a ``"sha": "…"``-style JSON field is a git
    commit id. gitleaks' sourcegraph-access-token rule accepts any 40-hex
    string near the word "sourcegraph", so plugin marketplace caches produced
    dozens of false findings."""
    secret = str(finding.get("Secret") or "")
    if not re.fullmatch(r"[0-9a-fA-F]{40}", secret):
        return False
    line = str(finding.get("Line") or "")
    if secret not in line:
        try:
            with open(finding["File"], encoding="utf-8", errors="replace") as fh:
                for n, text in enumerate(fh, 1):
                    if n == int(finding.get("StartLine") or 0):
                        line = text
                        break
        except (OSError, KeyError, ValueError):
            return False
    return any(m.group(1).lower() == secret.lower() for m in _GIT_ID_KEY.finditer(line))


def _is_config_file(filepath: str) -> bool:
    """Check if a file is in the config allowlist (should not be redacted)."""
    name = Path(filepath).name
    return name in CONFIG_ALLOWLIST


# A value that says which vendor issued it. Judged on the value, not the rule:
# several gitleaks rules match any word near a vendor's name.
_VENDOR_KEY = re.compile(
    r"(?:Bearer\s+|token\s+)?(?:"
    r"sk-(?:ant|proj|svcacct|admin|or-v1|lf)-|sk-[A-Za-z0-9]{20}|gsk_[A-Za-z0-9]{20}|xai-[A-Za-z0-9]{20}|pplx-[A-Za-z0-9]{20}"
    r"|AIza[\w-]{30}|hf_[A-Za-z0-9]{30}|r8_[A-Za-z0-9]{30}|(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{30}|github_pat_\w{30}|gl(?:pat|dt|rt|ptt|cbt)-[\w-]{20}"
    r"|xox[abeoprs]-[\w-]{10}|xapp-\d|https://hooks\.slack\.com/services/T"
    r"|(?:sk|rk|whsec)_(?:live|test|prod)_\w{10}|whsec_[\w+/]{20}|sq0[a-z]{3}-|SG\.[\w-]{16}|SK[0-9a-f]{32}$"
    r"|npm_[A-Za-z0-9]{30}|pypi-AgE|dckr_(?:pat|oat)_|do[opr]_v1_[a-f0-9]{20}|shp(?:at|ca|pa|ss)_[a-fA-F0-9]{20}"
    r"|hv[sb]\.[\w-]{20}|dapi[a-f0-9]{32}|lin_api_|ntn_[A-Za-z0-9]{20}|PMAK-|fig[duo]_|sntry[su]_|ph[cx]_\w{20}|dp\.pt\."
    r"|\d{8,10}:AA[\w-]{33}|tskey-|AGE-SECRET-KEY-1|glsa_|glc_|pul-[a-f0-9]{20}|rubygems_[a-f0-9]{20}|EAAC\w{20}|key-[0-9a-f]{32}$"
    r"|eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.|-----BEGIN[A-Z ]*PRIVATE KEY)"
)

# Rules that match any value after a word like "key" or "token".
_LOOSE_RULES = {"generic-api-key", "mcp-bearer-token", "windsurf-mcp-token", "cursor-mcp-token",
                "claude-mcp-env-secret", "curl-auth-header"}
_NOT_A_KEY = re.compile(
    r"@@SECRET:[\w-]+@@"                                      # our own placeholder
    r"|[A-Za-z_]+"                                            # a field or function name
    r"|(?:[A-Za-z]+|\d{1,8})(?:[-_.,:/](?:[A-Za-z]+|\d{1,8}))+"  # interleaved-thinking-2025-05-14
)
_ID_SHAPE = re.compile(
    r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}|[0-9a-f]{40}|[0-9a-f]{64}"    # UUID, SHA-1, SHA-256
    r"|(?:[a-z_]+=)?\d{4}-\d\d-\d\d(?:[T ][\d:.+Z-]*)?|\d+", re.IGNORECASE)             # date, number


def _is_vendor_key(finding: dict) -> bool:
    return bool(_VENDOR_KEY.match(str(finding.get("Secret") or "")))


def _is_noise(finding: dict) -> bool:
    """A name, an id or a date: 97% of what a scan of real transcripts returned."""
    secret = str(finding.get("Secret") or "")
    if finding.get("RuleID") == _URL_RULE:      # a password may well be a plain word
        return bool(finding.get("Placeholder"))
    if _VENDOR_KEY.match(secret):
        return False
    return bool(_NOT_A_KEY.fullmatch(secret)
                or finding.get("RuleID") in _LOOSE_RULES and _ID_SHAPE.fullmatch(secret))


def _residue(findings: list[dict], include_weak: bool = True) -> list[dict]:
    """Findings sweep may change: not live configs, not databases, and unless
    ``include_weak`` only values in a known vendor's key format."""
    return [f for f in findings if not f.get("Database") and not _is_config_file(f["File"])
            and (include_weak or _is_vendor_key(f))]


# ── Core operations ─────────────────────────────────────────────────────

def scan(custom_dirs: Optional[list[str]] = None) -> list[dict]:
    """Scan AI tool directories and return findings.

    Falls back to built-in regex patterns when gitleaks is not installed so the
    command still provides basic coverage on a fresh machine.
    """
    gitleaks = _find_gitleaks()
    if gitleaks:
        _check_gitleaks_version(gitleaks)
    else:
        warn("gitleaks not found — running in basic mode (limited secret coverage).")
        warn(f"Install for full coverage: {_gitleaks_install_hint()}")

    scan_dirs: list[tuple[str, Path]] = []

    if custom_dirs:
        for d in custom_dirs:
            p = Path(d).expanduser().resolve()
            if not p.exists():
                err(f"No such file or folder: {d}")
                raise SystemExit(1)
            scan_dirs.append((str(p), p))
    else:
        for tool, path in TOOL_DIRS.items():
            if path.is_dir():
                # Resolved: gitleaks finds nothing in a folder that is itself a
                # symlink, which is how dotfile managers set up ~/.claude.
                scan_dirs.append((tool, path.resolve()))
                info(f"Found {tool} config: {_c(str(path), _DIM)}")

    if not scan_dirs:
        ok("No AI tool config directories found. Nothing to scan.")
        return []

    all_findings: list[dict] = []
    noise = 0
    for label, directory in scan_dirs:
        info(f"Scanning {directory}...")
        if gitleaks:
            try:
                findings = _scan_directory(gitleaks, directory)
                findings += _fallback_scan(directory, only_utf16=True)
            except RuntimeError as exc:
                warn(f"{exc}; using basic mode here (limited secret coverage).")
                findings = _fallback_scan(directory)
        else:
            findings = _fallback_scan(directory)
        # A token used as the password is listed once. Only findings that will be
        # shown count: a hex password seen elsewhere as a "hash" is ignored there.
        known = {(f["File"], f["Secret"]) for f in findings if not _is_noise(f) and not _is_git_object_id(f)}
        findings += [f for f in _connection_scan(directory) if (f["File"], f["Secret"]) not in known]
        findings += _database_scan(directory)
        real = [f for f in findings if not _is_noise(f) and not _is_git_object_id(f)]
        noise += len(findings) - len(real)
        all_findings.extend(real)

    if noise:
        info(f"Ignored {noise} match(es) that look like names, ids, hashes, dates or example passwords.")
    return all_findings


# ── Stop hook ───────────────────────────────────────────────────────────

#: Read per file per turn, so the hook stays quick. More than this in one turn is
#: finished on the next ones. A transcript seen for the first time is read from
#: this far before its end; what is older is for a manual sweep.
_STOP_MAX_BYTES = 2 * 1024 * 1024


def stop_hook_message(payload: dict) -> Optional[str]:
    """What to tell the user after a turn, or None when nothing leaked.

    Checks only what was added to this session's transcript, and its subagents',
    since the last turn, for registered secrets (each named once per session) and
    for the sweep's vendor patterns. Names and rule ids only, never a value.
    """
    from prismor.runtime.cloaking.runtime import secret_names_in

    main = Path(str(payload.get("transcript_path") or "")).expanduser()
    if not main.is_file():
        return None
    # ponytail: one state file, last writer wins. Two sessions ending a turn at
    # the same instant can repeat a warning; use a file per session if it shows.
    state_path = PRISMOR_HOME / "stop-sweep.json"
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
        state = {p: s for p, s in state.items() if os.path.exists(p)}
    except (OSError, ValueError, AttributeError):
        state = {}

    names: set[str] = set()
    rules: set[str] = set()
    gitleaks = _find_gitleaks()
    for path in [main, *sorted(main.with_suffix("").glob("subagents/**/*.jsonl"))]:
        size = path.stat().st_size
        seen = state.setdefault(str(path), {"at": max(0, size - _STOP_MAX_BYTES), "told": []})
        if seen["at"] > size:       # rewritten, e.g. by `sweep --redact`
            seen["at"] = 0
        with open(path, "rb") as fh:
            fh.seek(max(0, seen["at"] - 1))
            if seen["at"]:
                fh.readline()       # to the next line start; nothing when already at one
            data = fh.read(_STOP_MAX_BYTES)
            data += fh.readline()           # never cut a line, or a secret, in two
            seen["at"] = fh.tell()
        if not data:
            continue
        names.update(secret_names_in(data.decode("utf-8", "replace")))
        with tempfile.TemporaryDirectory() as tmp:      # 0700
            (Path(tmp) / "new.jsonl").write_bytes(data)
            try:
                found = _scan_directory(gitleaks, Path(tmp)) if gitleaks else _fallback_scan(Path(tmp))
            except RuntimeError:
                found = _fallback_scan(Path(tmp))
            rules.update(str(f.get("RuleID")) for f in found if _is_vendor_key(f))
    names -= set(state[str(main)]["told"])
    state[str(main)]["told"] += sorted(names)

    state_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=state_path.parent, prefix="stop-sweep.")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(tmp_name, state_path)

    if not names and not rules:
        return None
    said = [f"Prismor checked the session transcript {main}."]
    if names:
        said.append(f"It holds registered secrets: {', '.join(sorted(names))}. "
                    "Replace any that is a real key; the old value stays in the file.")
    if rules:
        # Only these: `sweep` looks for patterns and does not know the vault.
        said.append(f"It holds text that looks like a credential: {', '.join(sorted(rules))}. "
                    "Replace any real key. To remove it from every session in that folder: "
                    f"prismor sweep --redact {shlex.quote(str(main.parent))}")
    return " ".join(said)


def _print_by_rule(findings: list[dict], color: str, limit: Optional[int] = 3) -> None:
    by_rule: dict[str, list[dict]] = {}
    for f in findings:
        by_rule.setdefault(f["RuleID"], []).append(f)

    for rule, items in sorted(by_rule.items()):
        print(f"  {_c('●', color)} {_c(rule, _BOLD)}  ({len(items)} occurrences)")
        shown = set()
        for item in items[:limit]:
            short = item["File"].replace(str(Path.home()), "~")
            key = f"{short}:{item['StartLine']}"
            if key not in shown:
                print(f"    {_c(short, _DIM)}:{item['StartLine']}")
                shown.add(key)
        if limit and len(items) > limit:
            print(f"    {_c(f'...and {len(items) - limit} more', _DIM)}")


def report_findings(findings: list[dict]) -> None:
    """Print a summary of findings."""
    if not findings:
        ok("No secrets found. Clean.")
        return

    # Separate config vs residue
    residue = _residue(findings)
    databases = [f for f in findings if f.get("Database")]
    config = [f for f in findings if not f.get("Database") and _is_config_file(f["File"])]

    warn(f"Found {len(findings)} secret(s): {len(residue)} in residue, {len(config)} in config files"
         + (f", {len(databases)} in databases" if databases else ""))
    print()

    _print_by_rule([f for f in residue if _is_vendor_key(f)], _RED)
    weak = [f for f in residue if not _is_vendor_key(f)]
    if weak:
        print()
        info(f"{len(weak)} possible secret(s), not in a known vendor's key format. "
             "--redact and --clean leave these alone unless you add --include-weak:")
        _print_by_rule(weak, _YELLOW)

    if config:
        print()
        info(f"{len(config)} secret(s) found in config files and left unchanged. Sweep never edits these files, "
             "because a tool may need the key.")
        info("Check each one. If the tool does not need it, for example a key saved inside a permission "
             "rule, delete it from the file and replace the key at its provider:")
        _print_by_rule(config, _YELLOW, limit=None)     # all of them: each needs a look

    if databases:
        print()
        info(f"{len(databases)} secret(s) in databases (reported only — sweep does not edit databases; rotate these keys):")
        for f in databases[:5]:
            short = f["File"].replace(str(Path.home()), "~")
            print(f"    {_c('○', _YELLOW)} {short}  {f['RuleID']}")
        if len(databases) > 5:
            print(f"    {_c(f'...and {len(databases) - 5} more', _DIM)}")


def _plain_mask(secret: str) -> str:
    return secret[:4] + "*" * (len(secret) - 4) if len(secret) > 8 else "*" * len(secret)


def _unique_mask(secret: str) -> str:
    """A mask only one vault entry owns, so restore puts each value back in its
    own place. As long as the secret, so it can be written over it in place."""
    import secrets as _secrets
    n = len(secret.encode())
    head = secret[:4] if n >= 16 and secret[:4].isascii() else ""
    if n >= 32:
        tag = f"[prismor-sweep:{_secrets.token_hex(4)}]"
        return head + "*" * (n - len(head) - len(tag)) + tag
    stars = "*" * min(4, n // 2)
    return head + stars + _secrets.token_hex(n)[:n - len(head) - len(stars)]


def _find(data: bytes, text: str, enc: str, start: int, rule: str) -> int:
    """Offset of ``text`` in ``data``, or -1. A connection password counts only
    where a URL holds its password: it is often also the user name or a plain word."""
    old = text.encode(enc)
    if rule != _URL_RULE:
        return data.find(old, start)
    colon, end = ":".encode(enc), "@".encode(enc)
    at = data.find(colon + old + end, max(0, start - len(colon)))
    while at >= 0:
        here = at + len(colon)
        if _BEFORE_URL_PASSWORD.search(bytes(data[max(0, here - 160):here]).decode(enc, "replace")):
            return here
        at = data.find(colon + old + end, here)
    return -1


_JSON_NAME = re.compile(rb'\\*"\s*:')


@_with_vault_lock
def redact(findings: list[dict], passphrase: str, purge: bool = False, include_weak: bool = False) -> int:
    """Redact secrets in residue files. Returns count of redacted secrets.

    - Appends each redacted secret to the encrypted vault.
    - Skips config files (allowlisted) and databases, and unless include_weak
      anything that is not in a known vendor's key format.
    - If purge=True, skips vault entirely (no recovery).
    - Exits 1 if a file could not be redacted.
    """
    residue = _residue(findings, include_weak)
    if not residue:
        ok("Nothing to redact: no known vendor keys outside config files and databases.")
        return 0

    # Load existing vault (or start fresh)
    vault_entries = _read_vault(passphrase) if not purge and _vault_exists() else []

    pending: list[tuple[str, list[tuple[int, bytes, bytes]]]] = []
    failed = 0
    now = datetime.now(timezone.utc).isoformat()

    # Group findings by file for efficient processing
    by_file: dict[str, list[dict]] = {}
    for f in residue:
        by_file.setdefault(f["File"], []).append(f)

    for filepath, file_findings in by_file.items():
        if not Path(filepath).exists():
            continue
        try:
            with open(filepath, "r+b") as fh:   # writable too, or nothing goes in the vault
                data = bytearray(fh.read())
        except OSError as e:
            warn(f"Cannot redact {filepath}: {e.strerror or e}")
            failed += 1
            continue

        enc = _encoding(data)
        original = bytes(data)
        edits: list[tuple[int, bytes, bytes]] = []
        missing = False
        # Longest first: a key inside a longer match goes with it.
        for finding in sorted(file_findings, key=lambda f: -len(f["Secret"] or "")):
            secret, rule = finding["Secret"], finding["RuleID"]
            if not secret:
                continue
            old = secret.encode(enc)
            missing = missing or old not in original
            at = _find(data, secret, enc, 0, rule)
            while at >= 0:
                if not _is_vendor_key(finding) and _JSON_NAME.match(data, at + len(old)):
                    at = _find(data, secret, enc, at + len(old), rule)      # a field name, not a value
                    continue
                # One vault entry and one unique mask per occurrence: a shared
                # mask made restore put back only the first copy, or the wrong key.
                mask = _plain_mask(secret) if purge else _unique_mask(secret)
                new = mask.encode(enc)
                # A short mask can repeat, and restore would then mix two values up.
                tries = 0
                while not purge and new in data and tries < 1000:
                    mask, tries = _unique_mask(secret), tries + 1
                    new = mask.encode(enc)
                if tries == 1000:
                    missing = True
                    break
                if len(new) != len(old):    # non-ASCII text: length differs by encoding
                    mask = "*" * (len(old) // len("*".encode(enc)))
                    new = mask.encode(enc)
                edits.append((at, old, new))
                if not purge:
                    vault_entries.append({
                        "file": filepath,
                        "line": data.count("\n".encode(enc), 0, at) + 1,
                        "col": finding["StartColumn"],
                        "end_col": finding["EndColumn"],
                        "secret": secret,
                        "mask": mask,
                        "rule": finding["RuleID"],
                        "redacted_at": now,
                    })
                data[at:at + len(old)] = new
                at = _find(data, secret, enc, at + len(new), rule)
        if missing:     # gitleaks also reads base64 and URL-encoded text
            warn(f"{filepath} holds a secret that sweep cannot mask: it is in an encoded form, or too short. Edit it by hand.")
            failed += 1
        if edits:
            pending.append((filepath, edits))

    # Write and verify the vault BEFORE touching any file: a failure here must
    # leave every secret where it is (the vault is the only copy afterwards).
    if not purge and pending:
        try:
            _write_vault(vault_entries, passphrase)
        except Exception as e:
            err(f"Could not write the vault ({e}). No files were modified.")
            raise SystemExit(1)

    redacted_count = 0
    for filepath, edits in pending:
        short = filepath.replace(str(Path.home()), "~")
        try:
            done = _patch_file(filepath, edits)
        except OSError as e:
            warn(f"Cannot write {filepath}: {e}")
            failed += 1
            continue
        redacted_count += done
        if done:
            print(f"  {_c('✓', _GREEN)} Redacted {done} secret(s) in {_c(short, _DIM)}")
        if done < len(edits):
            failed += 1
            warn(f"{short} changed while it was being redacted. Run the same command again.")

    if not purge and redacted_count > 0:
        ok(f"Vault updated: {len(vault_entries)} total entries")
        short_vault = str(VAULT_PATH).replace(str(Path.home()), "~")
        print(f"  {_c(short_vault, _DIM)}")
        print()
        print(f"  {_c('Reminder:', _YELLOW)} You need your vault passphrase to restore these secrets.")
        print(f"  Run {_c('prismor sweep --restore', _BOLD)} to recover them later.")

    if purge and redacted_count > 0:
        print()
        warn("Purge mode — no vault backup was created. These secrets are gone.")
        print(f"  If these keys are still active, rotate them now.")

    if failed:
        err(f"{failed} file(s) still hold secrets.")
        raise SystemExit(1)
    return redacted_count


def _unmask(filepath: str, mask: str, secret: str, rule: str = "") -> bool:
    """Put one secret back over its mask. False if the mask is not in the file."""
    data = Path(filepath).read_bytes()
    enc = _encoding(data)
    old, new = mask.encode(enc), secret.encode(enc)
    at = _find(data, mask, enc, 0, rule)
    if at < 0:
        return False
    if len(old) == len(new):
        return _patch_file(filepath, [(at, old, new)]) == 1
    # ponytail: masks from 1.95.0 and older differ in length, so the rest of the
    # file has to move; a line appended in this instant can be lost.
    with open(filepath, "r+b") as fh:
        fh.seek(at + len(old))
        rest = fh.read()
        fh.seek(at)
        fh.write(new + rest)
        fh.truncate()
    return True


@_with_vault_lock
def restore(passphrase: str, target_file: Optional[str] = None, all_entries: bool = False) -> int:
    """Restore redacted secrets from the vault. Returns count restored; exits 1
    if a file could not be written."""
    if not _vault_exists():
        err("No vault found. Nothing to restore.")
        return 0

    all_vault = _read_vault(passphrase)
    if not all_vault:
        ok("Vault is empty.")
        return 0
    entries = all_vault

    # Filter entries
    if target_file:
        target = Path(target_file).expanduser().resolve()
        entries = [e for e in entries if Path(e["file"]).resolve() == target]
        if not entries:
            err(f"No vault entries for {target_file}")
            raise SystemExit(1)
    elif not all_entries:
        # Show what's in the vault and let user decide
        _show_vault_summary(entries)
        print()
        info("Use --all to restore everything, or --file <path> to restore a specific file.")
        return 0

    done: set[int] = set()
    deleted_files: set[str] = set()
    failed: set[str] = set()
    for entry in entries:
        filepath = entry["file"]
        if entry.get("action") == "deleted" or not entry.get("mask"):
            deleted_files.add(filepath)
            continue
        if filepath in failed:
            continue
        if not Path(filepath).exists():
            warn(f"File gone: {filepath}")
            continue
        try:
            if not _unmask(filepath, entry["mask"], entry["secret"], entry["rule"]):
                continue
        except OSError as e:
            warn(f"Cannot restore {filepath}: {e.strerror or e}")
            failed.add(filepath)
            continue
        short = filepath.replace(str(Path.home()), "~")
        print(f"  {_c('✓', _GREEN)} Restored {entry['rule']} in {_c(short, _DIM)}:{entry['line']}")
        done.add(id(entry))

    for filepath in sorted(deleted_files):
        short = filepath.replace(str(Path.home()), "~")
        warn(f"{short} was deleted by --clean: its secrets are kept in the vault, but the file cannot be rebuilt.")

    if done:
        # A restored entry has nothing left to restore; keeping it made later
        # restores report it again and the vault grow without bound.
        _write_vault([e for e in all_vault if id(e) not in done], passphrase)
        ok(f"Restored {len(done)} secret(s)")
    elif not deleted_files and not failed:
        warn("No masks found in files — secrets may have already been restored or files changed.")

    if failed:
        err(f"{len(failed)} file(s) could not be restored; their secrets are still in the vault.")
        raise SystemExit(1)
    return len(done)


@_with_vault_lock
def clean(findings: list[dict], passphrase: str, include_weak: bool = False) -> int:
    """Delete residue files that contain leaked secrets. Returns count deleted."""
    residue = _residue(findings, include_weak)
    if not residue:
        ok("Nothing to clean: no known vendor keys outside config files and databases.")
        return 0

    # Unique files
    files = sorted(set(f["File"] for f in residue if Path(f["File"]).exists()))
    if not files:
        ok("No residue files found on disk.")
        return 0

    # Record secrets in vault before deleting
    vault_entries = _read_vault(passphrase) if _vault_exists() else []
    now = datetime.now(timezone.utc).isoformat()

    for finding in residue:
        if finding["Secret"]:
            vault_entries.append({
                "file": finding["File"],
                "line": finding["StartLine"],
                "col": finding["StartColumn"],
                "end_col": finding["EndColumn"],
                "secret": finding["Secret"],
                "mask": None,
                "rule": finding["RuleID"],
                "redacted_at": now,
                "action": "deleted",
            })

    try:  # vault first: the file is the only other copy of the secret
        _write_vault(vault_entries, passphrase)
    except Exception as e:
        err(f"Could not write the vault ({e}). Nothing was deleted.")
        raise SystemExit(1)

    deleted = 0
    for filepath in files:
        try:
            Path(filepath).unlink()
            short = filepath.replace(str(Path.home()), "~")
            print(f"  {_c('✗', _RED)} Deleted {_c(short, _DIM)}")
            deleted += 1
        except (OSError, PermissionError) as e:
            warn(f"Cannot delete {filepath}: {e}")

    if deleted:
        ok(f"Deleted {deleted} file(s). Their secret values are kept in the vault; the files themselves cannot be restored.")
    if deleted < len(files):
        err(f"{len(files) - deleted} file(s) still hold secrets.")
        raise SystemExit(1)

    return deleted


def show_vault(passphrase: str) -> None:
    """Show vault contents."""
    if not _vault_exists():
        err("No vault found.")
        return
    entries = _read_vault(passphrase)
    _show_vault_summary(entries)


def _show_vault_summary(entries: list[dict]) -> None:
    """Print a grouped summary of vault entries."""
    if not entries:
        ok("Vault is empty.")
        return

    info(f"Vault contains {len(entries)} entries:")
    print()

    # Group by file
    by_file: dict[str, list[dict]] = {}
    for e in entries:
        by_file.setdefault(e["file"], []).append(e)

    for filepath, file_entries in sorted(by_file.items()):
        short = filepath.replace(str(Path.home()), "~")
        action = file_entries[0].get("action", "redacted")
        marker = _c("✗", _RED) if action == "deleted" else _c("●", _YELLOW)
        print(f"  {marker} {_c(short, _DIM)}  ({len(file_entries)} secrets)")
        for e in file_entries[:3]:
            rule = e["rule"]
            line = e["line"]
            ts = e["redacted_at"][:10]
            print(f"      line {line}: {rule}  [{ts}]")
        if len(file_entries) > 3:
            print(f"      {_c(f'...and {len(file_entries) - 3} more', _DIM)}")
