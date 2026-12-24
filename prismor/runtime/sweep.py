"""Prismor Sweep — scan AI tool configs for leaked secrets, redact with encrypted vault.

Vault: a single AES-256-CBC encrypted file (~/.prismor/sweep.vault.enc) that
accumulates every redacted secret with its exact file:line:col location.
Password required for all mutating operations.
"""
from __future__ import annotations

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
    """Read a file BOM-aware (PowerShell writes UTF-16); remember its encoding."""
    raw = Path(filepath).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        _ENC[filepath] = "utf-16"
    elif raw[:3] == b"\xef\xbb\xbf":
        _ENC[filepath] = "utf-8-sig"
    try:
        return decode_bytes(raw, strict=True)
    except UnicodeDecodeError:
        return raw.decode("utf-8", errors="replace")


_ENC: dict[str, str] = {}


def _write_text(filepath: str, text: str) -> None:
    # newline="" keeps the file's line endings; the original BOM/encoding is kept.
    with open(filepath, "w", encoding=_ENC.get(filepath, "utf-8"), newline="") as fh:
        fh.write(text)


def _vault_exists() -> bool:
    return VAULT_PATH.exists() and VAULT_PATH.stat().st_size > 0


def _read_vault(passphrase: str) -> list[dict]:
    """Decrypt and parse vault entries."""
    if not _vault_exists():
        return []
    ciphertext = VAULT_PATH.read_bytes()
    try:
        plaintext = _vault_decrypt(ciphertext, passphrase)
    except RuntimeError:
        err("Wrong passphrase or corrupted vault.")
        raise SystemExit(1)
    return json.loads(plaintext)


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
        print(f"  {_c('This passphrase is shown ONCE and cannot be recovered.', _RED)}")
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
        ok("Vault passphrase set. Keep it safe — it will not be shown again.")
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
    """Run gitleaks on a directory, return findings."""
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

        subprocess.run(cmd, capture_output=True)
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

    for root, dirs, files in os.walk(directory):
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
                        m = pattern.search(line)
                        if not m:
                            continue
                        secret = m.group(1) if m.lastindex else m.group(0)
                        findings.append({
                            "File": filepath,
                            "RuleID": rule_id,
                            "Secret": secret,
                            "StartLine": lineno,
                            "StartColumn": m.start(),
                            "EndColumn": m.end(),
                            "Match": line.strip()[:200],
                            "Description": "basic-mode finding (gitleaks not installed)",
                        })
            except (OSError, PermissionError):
                pass

    return findings


_GIT_ID_KEY = re.compile(
    r'"(?:sha|sha1|commit|commitsha|commit_sha|gitcommitsha|oid|head|tree|parent|revision|ref)"\s*:\s*"([0-9a-f]{40})"',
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
            if p.is_dir():
                scan_dirs.append((str(p), p))
    else:
        for tool, path in TOOL_DIRS.items():
            if path.is_dir():
                scan_dirs.append((tool, path))
                info(f"Found {tool} config: {_c(str(path), _DIM)}")

    if not scan_dirs:
        ok("No AI tool config directories found. Nothing to scan.")
        return []

    all_findings: list[dict] = []
    for label, directory in scan_dirs:
        info(f"Scanning {directory}...")
        if gitleaks:
            findings = _scan_directory(gitleaks, directory)
            findings += _fallback_scan(directory, only_utf16=True)
        else:
            findings = _fallback_scan(directory)
        all_findings.extend(f for f in findings if not _is_git_object_id(f))

    return all_findings


# ── Stop hook ───────────────────────────────────────────────────────────

#: Read per file per turn, so the hook stays quick. More than this in one turn is
#: finished on the next ones. A transcript seen for the first time is read from
#: this far before its end; what is older is for a manual sweep.
_STOP_MAX_BYTES = 2 * 1024 * 1024

#: Rules that match ordinary transcripts: hashes and ids next to a word like
#: "key", and our own placeholder, which is what should be there.
_STOP_SKIP_RULES = {"generic-api-key", "prismor-secret-placeholder-leak"}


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
            found = _scan_directory(gitleaks, Path(tmp)) if gitleaks else _fallback_scan(Path(tmp))
            rules.update(str(f.get("RuleID")) for f in found if not _is_git_object_id(f))
    rules -= _STOP_SKIP_RULES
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


def report_findings(findings: list[dict]) -> None:
    """Print a summary of findings."""
    if not findings:
        ok("No secrets found. Clean.")
        return

    # Separate config vs residue
    residue = [f for f in findings if not _is_config_file(f["File"])]
    config = [f for f in findings if _is_config_file(f["File"])]

    warn(f"Found {len(findings)} secret(s): {len(residue)} in residue, {len(config)} in config files")
    print()

    # Group by rule
    by_rule: dict[str, list[dict]] = {}
    for f in residue:
        by_rule.setdefault(f["RuleID"], []).append(f)

    for rule, items in sorted(by_rule.items()):
        print(f"  {_c('●', _RED)} {_c(rule, _BOLD)}  ({len(items)} occurrences)")
        # Show first 3 files
        shown = set()
        for item in items[:3]:
            short = item["File"].replace(str(Path.home()), "~")
            key = f"{short}:{item['StartLine']}"
            if key not in shown:
                print(f"    {_c(short, _DIM)}:{item['StartLine']}")
                shown.add(key)
        if len(items) > 3:
            print(f"    {_c(f'...and {len(items) - 3} more', _DIM)}")

    if config:
        print()
        info(f"{len(config)} secret(s) in config files (skipped — these are intentional):")
        for f in config[:5]:
            short = f["File"].replace(str(Path.home()), "~")
            print(f"    {_c('○', _YELLOW)} {short}")
        if len(config) > 5:
            print(f"    {_c(f'...and {len(config) - 5} more', _DIM)}")


def _plain_mask(secret: str) -> str:
    return secret[:4] + "*" * (len(secret) - 4) if len(secret) > 8 else "*" * len(secret)


def _unique_mask(secret: str) -> str:
    """A mask only one vault entry owns, so restore puts each value back in its own place."""
    import secrets as _secrets
    head = secret[:4] if len(secret) > 8 else ""
    return f"{head}****[prismor-sweep:{_secrets.token_hex(4)}]"


def redact(findings: list[dict], passphrase: str, purge: bool = False) -> int:
    """Redact secrets in residue files. Returns count of redacted secrets.

    - Appends each redacted secret to the encrypted vault.
    - Skips config files (allowlisted).
    - If purge=True, skips vault entirely (no recovery).
    """
    residue = [f for f in findings if not _is_config_file(f["File"])]
    if not residue:
        ok("Nothing to redact (all findings are in config files).")
        return 0

    # Load existing vault (or start fresh)
    if not purge:
        vault_entries = _read_vault(passphrase) if _vault_exists() else []

    redacted_count = 0
    pending: list[tuple[str, str, int]] = []
    now = datetime.now(timezone.utc).isoformat()

    # Group findings by file for efficient processing
    by_file: dict[str, list[dict]] = {}
    for f in residue:
        by_file.setdefault(f["File"], []).append(f)

    for filepath, file_findings in by_file.items():
        if not Path(filepath).exists():
            continue

        try:
            content = _read_text(filepath)
        except (OSError, PermissionError) as e:
            warn(f"Cannot read {filepath}: {e}")
            continue

        modified = content
        for finding in file_findings:
            secret = finding["Secret"]
            if not secret or secret not in modified:
                continue
            if purge:
                redacted_count += modified.count(secret)
                modified = modified.replace(secret, _plain_mask(secret))
                continue
            # One vault entry and one unique mask per occurrence: a shared mask
            # (first 4 chars + stars) made restore put back only the first
            # copy, and put the wrong key back when two same-length keys of
            # one type were in the file and it was edited in between.
            parts = modified.split(secret)
            out = [parts[0]]
            for part in parts[1:]:
                mask = _unique_mask(secret)
                vault_entries.append({
                    "file": filepath,
                    "line": "".join(out).count("\n") + 1,
                    "col": finding["StartColumn"],
                    "end_col": finding["EndColumn"],
                    "secret": secret,
                    "mask": mask,
                    "rule": finding["RuleID"],
                    "redacted_at": now,
                })
                out += [mask, part]
                redacted_count += 1
            modified = "".join(out)

        if modified != content:
            pending.append((filepath, modified, len(file_findings)))

    # Write and verify the vault BEFORE touching any file: a failure here must
    # leave every secret where it is (the vault is the only copy afterwards).
    if not purge and redacted_count > 0:
        try:
            _write_vault(vault_entries, passphrase)
        except Exception as e:
            err(f"Could not write the vault ({e}). No files were modified.")
            raise SystemExit(1)

    for filepath, modified, count in pending:
        try:
            _write_text(filepath, modified)
            short = filepath.replace(str(Path.home()), "~")
            print(f"  {_c('✓', _GREEN)} Redacted {count} secret(s) in {_c(short, _DIM)}")
        except (OSError, PermissionError) as e:
            warn(f"Cannot write {filepath}: {e}")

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

    return redacted_count


def restore(passphrase: str, target_file: Optional[str] = None, all_entries: bool = False) -> int:
    """Restore redacted secrets from the vault. Returns count restored."""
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
        target = str(Path(target_file).resolve())
        entries = [e for e in entries if e["file"] == target]
        if not entries:
            err(f"No vault entries for {target_file}")
            return 0
    elif not all_entries:
        # Show what's in the vault and let user decide
        _show_vault_summary(entries)
        print()
        info("Use --all to restore everything, or --file <path> to restore a specific file.")
        return 0

    restored = 0
    done: list[int] = []
    deleted_files: set[str] = set()
    for entry in entries:
        filepath = entry["file"]
        if entry.get("action") == "deleted" or not entry.get("mask"):
            deleted_files.add(filepath)
            continue
        if not Path(filepath).exists():
            warn(f"File gone: {filepath}")
            continue

        try:
            content = _read_text(filepath)
        except (OSError, PermissionError):
            continue

        mask = entry["mask"]
        secret = entry["secret"]

        if mask in content:
            content = content.replace(mask, secret, 1)
            _write_text(filepath, content)
            short = filepath.replace(str(Path.home()), "~")
            print(f"  {_c('✓', _GREEN)} Restored {entry['rule']} in {_c(short, _DIM)}:{entry['line']}")
            restored += 1
            done.append(id(entry))

    for filepath in sorted(deleted_files):
        short = filepath.replace(str(Path.home()), "~")
        warn(f"{short} was deleted by --clean: its secrets are kept in the vault, but the file cannot be rebuilt.")

    if done:
        # A restored entry has nothing left to restore; keeping it made later
        # restores report it again and the vault grow without bound.
        _write_vault([e for e in all_vault if id(e) not in set(done)], passphrase)

    if restored:
        ok(f"Restored {restored} secret(s)")
    elif not deleted_files:
        warn("No masks found in files — secrets may have already been restored or files changed.")

    return restored


def clean(findings: list[dict], passphrase: str) -> int:
    """Delete residue files that contain leaked secrets. Returns count deleted."""
    residue = [f for f in findings if not _is_config_file(f["File"])]
    if not residue:
        ok("Nothing to clean.")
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
