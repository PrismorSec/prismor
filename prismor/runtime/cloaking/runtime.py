"""Runtime helpers for Prismor cloaking.

Codex hooks are currently block-only: they can deny a tool call, but they
cannot rewrite Bash input or scrub Bash output the way Claude cloaking hooks can.
This module keeps that limitation explicit and provides a Prismor-owned runner
for commands that need local placeholder resolution.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import time
from collections import deque
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from prismor.runtime.cloaking.encoded import scrub_wrapped, variants
from prismor.runtime.cloaking.secrets_store import is_registered, secrets_dir

# Escape form: a backslash before the colon (``@@SECRET\:name@@``) is not a
# valid placeholder — names may not contain a backslash — so the regex skips it
# and no substitution touches it. This is how docs, commit messages, and test
# fixtures write the literal placeholder syntax without tripping the guard.
_PLACEHOLDER_RE = re.compile(r"@@SECRET:([a-zA-Z0-9_-]{1,64})@@")
_ENV_ASSIGNMENT_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
# Recognize a literal `prismor cloak run -- ...` invocation with static
# arguments (and optional `2>&1`). Leave shell expansions, redirections, and
# compound commands to the regular guard.
_STATIC_CLOAK_ARG = r"""(?:[-\w./,:+@=%]|'[^'\r\n]*'|"[^"\\$`\r\n!]*")+"""
_STATIC_CLOAK_RUN_RE = re.compile(
    rf"""\A[ \t]*prismor[ \t]+cloak[ \t]+run[ \t]+--"""
    rf"""(?:[ \t]+{_STATIC_CLOAK_ARG})+"""
    rf"""(?:[ \t]+2>&1)?"""
    rf"""[ \t]*(?=\Z|\|(?![|&]))"""
)

_READER_UTILS = frozenset({
    "cat", "bat", "less", "more", "head", "tail", "grep", "egrep", "fgrep",
    "zgrep", "bzgrep", "xzgrep", "rg", "ag", "ack", "ugrep", "ug", "pt", "sift",
    "base64", "xxd", "od", "hexdump", "strings", "nl", "tac",
    "sort", "uniq", "awk", "sed", "cut", "source", ".",
})
_ALWAYS_RECURSIVE_READERS = frozenset({"rg", "ag", "ack", "ugrep", "ug", "pt", "sift"})
_GREP_UTILS = frozenset({"grep", "egrep", "fgrep", "zgrep", "bzgrep", "xzgrep"})
_SHELL_SEPS = frozenset({";", "&", "&&", "|", "||", "|&", "\n"})
_CMD_WRAPPERS = frozenset({"env", "command", "nice", "nohup", "sudo", "time"})
# Short/long flags on grep/rg/ag/ack/git-grep that consume the next argument.
_SEARCH_VALUE_FLAGS = frozenset({
    "-A", "-B", "-C", "-D", "-d", "-e", "-f", "-g", "-m", "-t", "-T",
    "--after-context", "--before-context", "--context", "--devices",
    "--directories", "--regexp", "--file", "--glob", "--iglob",
    "--max-count", "--max-depth", "--type", "--type-not", "--include",
    "--exclude", "--exclude-dir", "--exclude-from", "--color", "--colour",
    "--encoding", "--engine", "--label", "--path-separator", "--sort",
    "--sortr", "--threads",
})
_SEARCH_PATTERN_FLAGS = frozenset({"-e", "-f", "--regexp", "--file"})
_SKIP_WALK_DIRS = frozenset({
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", ".tox",
    "target", ".next", ".nuxt", ".testscope",
})
_SKIP_BINARY_EXTS = frozenset({
    ".pyc", ".pyo", ".so", ".dylib", ".dll", ".exe", ".o", ".a",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".pdf",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".whl", ".jar",
    ".sqlite", ".sqlite3", ".db", ".mp3", ".mp4", ".mov", ".woff", ".woff2",
})
_MAX_DIR_SCAN_FILES = 2000
_MAX_DIR_SCAN_SECONDS = 0.5


# The two shapes decloak.sh rewrites a Bash command into (see `wrapped=` there).
# The scrubber tail carries PRISMOR_CLOAK_SESSION since #849; older hooks omit it.
# A `printf %q` word cannot contain bare shell syntax: stripping a wrapper
# with a substitution or another command in its paths would hide that action.
_BARE = r"(?:[A-Za-z0-9_%+./:=@~,#-]|[^\x00-\x7f]|\\[^\n])"
_ANSI = r"(?:\\.|[^'\\])*"
_Q = rf"(?:''|\$'{_ANSI}'|{_BARE}+)"


def _script_path(name: str) -> str:
    # With a control character in the install path, bash quotes the entire path.
    suffix = "/" + re.escape(name)
    return rf"(?:{_BARE}*{suffix}|\$'{_ANSI}{suffix}')"


_DECLOAK_TAIL_RE = re.compile(
    r" 2>&1 \| PRISMOR_SECRETS_DIR=" + _Q + r"(?: PRISMOR_CLOAK_SESSION=" + _Q + r")?(?: PRISMOR_CLOAK_LINES=1)? "
    + _script_path("scrub-stream.sh") + r"; exit \$\{PIPESTATUS\[0\]\}\s*\Z")
_DECLOAK_GROUP_RE = re.compile(r"\A\{\n:\n(.*)\n\n\}\Z", re.DOTALL)  # before the eval form
_DECLOAK_INLINE_GROUP_RE = re.compile(r"\A\{ (.*); \}\Z", re.DOTALL)  # earliest hooks
_DECLOAK_EVAL_RE = re.compile(
    r"\A\{ __prismor_cmd=(" + _Q + r"); eval \"\$__prismor_cmd\"\$'\\n'; \}\Z", re.DOTALL)
_DECLOAK_RESOLVE_RE = re.compile(
    r"\APRISMOR_SECRETS_DIR=" + _Q + r" PRISMOR_CLOAK_CMD=(" + _Q + r") bash " + _script_path("decloak-exec.sh") + r"\Z",
    re.DOTALL)


def unwrap_decloak(command: str) -> str:
    """The command the agent asked for, if ``command`` is decloak.sh's rewrite of it.

    The rewritten form names the vault directory and Prismor's own scripts,
    so rules judging it flagged Prismor's plumbing (the vault guard fired on
    every cloaked Bash call recorded after it ran). Anything that is not
    exactly that wrapper comes back unchanged, and the inner command is still
    judged in full, so spelling out a fake wrapper hides nothing.
    """
    import codecs
    tail = _DECLOAK_TAIL_RE.search(command or "")
    if not tail:
        return command
    runner = command[:tail.start()]
    group = _DECLOAK_GROUP_RE.match(runner)
    if group:
        return group.group(1)
    resolve = _DECLOAK_RESOLVE_RE.match(runner) or _DECLOAK_EVAL_RE.match(runner)
    if not resolve:
        inline = _DECLOAK_INLINE_GROUP_RE.match(runner)
        if inline:
            return inline.group(1).strip()
        return command
    word = resolve.group(1)
    try:
        if word.startswith("$'"):
            return codecs.escape_decode(word[2:-1].encode("utf-8"))[0].decode("utf-8")
        return shlex.split(word)[0]
    except (ValueError, IndexError, UnicodeDecodeError):
        return command


# How an agent whose hook can rewrite a call but has no decloak shell hook
# (OpenCode's plugin) runs a command that names secrets: the same resolver
# Claude Code's decloak hook uses. It turns each placeholder into a quoted
# reference to a non-exported shell variable, so a value is never parsed as
# shell text: `cloak run -- bash -c` pasted it in, which dropped a backslash
# (the mangled value then escaped output masking) and would have executed a
# `$(...)` inside one. The call's arguments keep the placeholders; the output
# is masked by the post-call hook.
_DECLOAK_EXEC = Path(__file__).resolve().parent / "hooks" / "decloak-exec.sh"
_DIR_ENV, _CMD_ENV = "PRISMOR_SECRETS_DIR=", "PRISMOR_CLOAK_CMD="


def decloak_exec_wrap(command: str) -> Optional[str]:
    """``command`` rewritten to resolve its placeholders in decloak-exec.sh, or
    None when it names none (or there is no bash to run it with)."""
    if os.name == "nt" or not placeholder_names(command) or unwrap_decloak_exec(command) != command:
        return None
    from prismor.runtime.egress import _only_prismor_dry_runs
    if _is_cloak_run_command(command):
        return None  # fills them itself; a value put in its `bash -c` text would be parsed as shell
    if _only_prismor_dry_runs(command):
        return None  # `prismor check "<cmd>"` judges the placeholder; it needs no value
    return (f"{_DIR_ENV}{shlex.quote(str(secrets_dir()))} {_CMD_ENV}{shlex.quote(command)} "
            f"bash {shlex.quote(str(_DECLOAK_EXEC))}")


def unwrap_decloak_exec(command: str) -> str:
    """The command the agent asked for, if ``command`` is exactly
    :func:`decloak_exec_wrap`'s rewrite of it. Anything else comes back
    unchanged: a look-alike naming another script is judged whole."""
    try:
        words = shlex.split(command or "")
    except ValueError:
        return command
    if (len(words) == 4 and words[0].startswith(_DIR_ENV) and words[1].startswith(_CMD_ENV)
            and words[2] == "bash" and words[3] == str(_DECLOAK_EXEC)):
        return words[1][len(_CMD_ENV):]
    return command


def placeholder_names(text: str) -> List[str]:
    """Return unique placeholder names in encounter order."""
    seen = set()
    out: List[str] = []
    for match in _PLACEHOLDER_RE.finditer(text or ""):
        name = match.group(1)
        if name not in seen:
            seen.add(name)
            out.append(name)
    return out


#: (directory, per-file (name, mtime_ns, ctime_ns, size) signature) -> secret map. Masking
#: reads the map once per *string*, and a model request holds dozens: re-reading
#: every secret file each time cost ~4ms a string, a few hundred ms in front of
#: every proxied turn. The signature is re-taken on every call, so an added,
#: rewritten or removed secret is seen on the very next read -- never stale.
_SECRET_MAP_CACHE: Dict[str, Any] = {}


def _read_secret_map(sdir: Optional[Path] = None) -> Dict[str, str]:
    sdir = sdir or secrets_dir()
    if not sdir.is_dir():
        return {}
    try:
        entries = sorted((e for e in os.scandir(sdir) if e.is_file()), key=lambda e: e.name)
        signature = tuple((e.name, e.stat().st_mtime_ns, e.stat().st_ctime_ns, e.stat().st_size) for e in entries)
    except OSError:
        signature = None
    cached = _SECRET_MAP_CACHE.get(str(sdir))
    if signature is not None and cached and cached[0] == signature:
        return dict(cached[1])
    values: Dict[str, str] = {}
    for child in sorted(sdir.iterdir()):
        if not child.is_file():
            continue
        try:
            values[child.name] = child.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):   # skip a non-UTF-8 file, keep the rest (CK-7)
            continue
    if signature is not None:
        _SECRET_MAP_CACHE[str(sdir)] = (signature, dict(values))
    return values


def decloak_text(text: str, *, secrets: Optional[Dict[str, str]] = None) -> str:
    """Replace registered placeholders with their secret values.

    Raises ``KeyError`` if the text references an unknown placeholder. The
    caller should fail closed rather than letting a literal placeholder execute.
    """
    secrets = _read_secret_map() if secrets is None else secrets

    def repl(match: re.Match[str]) -> str:
        name = match.group(1)
        if name not in secrets:
            raise KeyError(name)
        return secrets[name]

    return _PLACEHOLDER_RE.sub(repl, text)


# Minimum length before a raw secret value is eligible for substring masking.
# The scrubbers/read-guard replace a value wherever it appears as a SUBSTRING,
# so short or low-entropy values collide with ordinary source and prose — a
# 4-char value blocked reads of 20+ project source files and mangled command
# output. Keep this in sync with the Bash `_prismor_scrubbable` helper in
# cloaking/hooks/*.sh.
_MIN_SCRUB_LEN = 8
# A value this large is not a credential; matching it stalls every hook.
_MAX_SCRUB_LEN = 64 * 1024
# A bare origin (`http://localhost:3000`, `https://app.example.com/`) is config,
# not a credential: no userinfo, path or query that could carry a token. Masking
# it blocked reads of every test and doc that used the same base URL (#930).
# A URL with a path stays eligible: webhook URLs hold their token there.
_BARE_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[A-Za-z0-9.-]+(?::[0-9]+)?/?")
# A filesystem path (`~/.claude`, `./data`, `/Users/me/x`, `C:\\tools`) is config
# too: an env file's path values were masked in every command output and
# blocked reads of files that mention them. Only home/relative paths, common
# absolute roots and drive paths match, and `+`/`=` never do, so a base64 key
# that happens to start with `/` stays eligible.
_CONFIG_PATH = re.compile(r"(?:~|\.\.?)/[A-Za-z0-9._/ -]*|/(?:Users|home|root|tmp|var|etc|opt|usr|private|mnt|Volumes|srv|Library|Applications|nix|snap)(?:/[A-Za-z0-9._ -]*)*|[A-Za-z]:[\\/][A-Za-z0-9._\\/ -]*")

# A cloud region (`us-east-1`) or a deployment name (`test_mode`, `production`)
# is config as well. Imported from an env file, `AWS_REGION` blocked the read of
# every file that names the region. A closed list, so a real password that
# happens to be two lowercase words stays eligible.
_CONFIG_WORD = re.compile(r"(us|eu|ap|sa|ca|me|af|il|mx|cn)(-gov|-iso[a-z]?)?-(north|south|east|west|central|northeast|northwest|southeast|southwest)-[0-9]|(test|live|dev|prod|sandbox|staging|production|development|preview|local)([_-](mode|env|environment))?")


def is_scrubbable_secret(value: str) -> bool:
    """Whether a registered secret VALUE is distinctive enough to mask by raw
    substring match without unacceptable false positives.

    A value is eligible when it is either long (>= 16 chars — realistic tokens)
    or short-but-distinctive: it carries a digit, a symbol, or mixed case. A
    short, single-case, all-alphabetic value (a dictionary word, a common
    identifier) is NOT masked, because substring-matching it corrupts unrelated
    text. Realistic API keys/tokens satisfy the shape check; only genuinely
    weak, word-like secrets are skipped.
    """
    v = value or ""
    n = len(v)
    if (n < _MIN_SCRUB_LEN or n > _MAX_SCRUB_LEN or _BARE_URL.fullmatch(v)
            or _CONFIG_PATH.fullmatch(v) or _CONFIG_WORD.fullmatch(v)):
        return False
    if n >= 16:
        return True
    has_digit = any(c.isdigit() for c in v)
    has_symbol = any(not c.isalnum() for c in v)
    has_mixed_case = any(c.isupper() for c in v) and any(c.islower() for c in v)
    return has_digit or has_symbol or has_mixed_case


#: Every needle is at least this long: is_scrubbable_secret and encoded._MIN_VARIANT.
_HEAD = 8


@lru_cache(maxsize=4)
def _needles(items: Tuple[Tuple[str, str], ...]) -> Tuple[Tuple[Tuple[str, str], ...], frozenset]:
    """``(needle, name)`` pairs, the raw values longest first and then their
    encoded forms (encoded.py), and the first ``_HEAD`` characters of each. Kept
    per vault content: a proxied request scrubs thousands of strings."""
    # A vault file often ends in a newline that the text being scrubbed lacks.
    eligible = [(v.strip(), n) for n, v in items if is_scrubbable_secret(v.strip())]
    encoded = [(form, n) for v, n in eligible for form in variants(v)]
    by_length = {"key": lambda pair: len(pair[0]), "reverse": True}
    pairs = tuple(sorted(eligible, **by_length) + sorted(encoded, **by_length))
    return pairs, frozenset(needle[:_HEAD] for needle, _ in pairs)


def _may_hold(text: str, heads: frozenset) -> bool:
    """False when no needle can be in ``text``: one pass instead of one per needle."""
    return not heads.isdisjoint(text[i:i + _HEAD] for i in range(len(text) - _HEAD + 1))


def secret_names_in(text: str) -> List[str]:
    """Names of the registered secrets whose value, raw or encoded, is in ``text``."""
    pairs, heads = _needles(tuple(_read_secret_map().items()))
    if not _may_hold(text, heads):
        return []
    return sorted({name for needle, name in pairs if needle in text})


def scrub_text(text: str, *, secrets: Optional[Dict[str, str]] = None) -> str:
    """Replace registered raw secret values with placeholders."""
    pairs, heads = _needles(tuple((_read_secret_map() if secrets is None else secrets).items()))
    out = text
    if _may_hold(out, heads):
        for needle, name in pairs:
            if needle in out:
                out = out.replace(needle, f"@@SECRET:{name}@@")
    # The same forms split by line wraps or spacing (base64, xxd -p, od).
    return scrub_wrapped(out, pairs) if _may_hold("".join(out.split()), heads) else out


def mask_unregistered_keys(text: str) -> str:
    """Mask private keys that are not in the vault whole. Goes before
    :func:`scrub_text`: the guards vault a pasted key's header and first line,
    and swapping those for a placeholder would leave the other lines readable."""
    if "PRIVATE" not in text:
        return text
    from prismor.runtime.cloaking.patterns import mask_private_keys
    return mask_private_keys(text, (v for v in _read_secret_map().values() if is_scrubbable_secret(v.strip())))


def mask_response_main() -> None:
    """For recloak-mcp.sh: a tool response as JSON on stdin, printed back with
    unregistered private keys masked in every string."""
    import json

    def walk(x):
        if isinstance(x, str):
            return mask_unregistered_keys(x)
        if isinstance(x, list):
            return [walk(v) for v in x]
        return {k: walk(v) for k, v in x.items()} if isinstance(x, dict) else x

    sys.stdin.reconfigure(encoding="utf-8")
    sys.stdout.reconfigure(encoding="utf-8")
    json.dump(walk(json.load(sys.stdin)), sys.stdout, ensure_ascii=False, separators=(",", ":"))


def _split_env_assignments(args: List[str]) -> tuple[Dict[str, str], List[str]]:
    """Split leading shell-style env assignments from the command argv."""
    env_updates: Dict[str, str] = {}
    index = 0
    for arg in args:
        match = _ENV_ASSIGNMENT_RE.fullmatch(arg)
        if not match:
            break
        env_updates[match.group(1)] = match.group(2)
        index += 1
    return env_updates, args[index:]


def _is_cloak_run_command(command: str) -> bool:
    """True iff ``command`` is a single ``prismor cloak run`` invocation.

    Rejects any unquoted shell chaining (``;``, ``&&``, ``||``, ``|``, newlines,
    command substitution) so a second command carrying a raw placeholder cannot
    piggyback on a leading ``prismor cloak run``.
    """
    import shlex

    # Quick check for unquoted shell separators/substitutions by tokenizing with
    # punctuation_chars=True so unquoted `;`, `|`, `&`, `\n` split out as tokens.
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        raw_tokens = list(lex)
    except ValueError:
        return False
    if not raw_tokens:
        return False
    for tok in raw_tokens:
        if tok in (";", "&", "&&", "|", "||", "\n"):
            return False
    # Also reject unquoted command substitution (`$(` or backticks) outside single quotes.
    in_sq = False
    in_dq = False
    i = 0
    while i < len(command):
        ch = command[i]
        if ch == "\\" and not in_sq:
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = not in_sq
        elif ch == '"' and not in_sq:
            in_dq = not in_dq
        elif not in_sq:
            if ch == "`" or (ch == "$" and i + 1 < len(command) and command[i + 1] == "("):
                return False
        i += 1

    try:
        tokens = shlex.split(command, posix=True)
    except ValueError:
        return False
    idx = 0
    # Allow leading env assignments only if they don't carry placeholders themselves.
    while idx < len(tokens) and _ENV_ASSIGNMENT_RE.fullmatch(tokens[idx]):
        if placeholder_names(tokens[idx]):
            return False
        idx += 1
    if idx >= len(tokens):
        return False
    exe = Path(tokens[idx]).name.lower()
    if exe in ("prismor", "prismor.exe", "immunity", "immunity.exe", "immunity-agent"):
        rest = tokens[idx + 1:]
    elif exe.startswith("python") and idx + 2 < len(tokens) and tokens[idx + 1] == "-m" and tokens[idx + 2] in (
        "prismor.runtime.immunity_cli",
        "prismor.runtime.cli",
    ):
        rest = tokens[idx + 3:]
    else:
        return False
    if len(rest) < 3 or rest[0] != "cloak" or rest[1] != "run":
        return False
    return True


def codex_cloak_finding(event: Dict[str, Any], session_id: str) -> Optional[Dict[str, Any]]:
    """Return a blocking finding for Codex cloak limitations, if applicable."""
    if event.get("type") != "shell":
        return None
    command = str(event.get("command") or "")
    if not command.strip():
        return None

    names = placeholder_names(command)
    if names:
        missing = [name for name in names if not is_registered(name)]
        if missing:
            reason = (
                "Codex cannot execute cloaked placeholders directly, and "
                f"{', '.join('@@SECRET:' + name + '@@' for name in missing)} "
                "is not registered."
            )
            remediation = f"Register it first with: prismor cloak add {missing[0]}"
            return _finding(session_id, reason, remediation, "codex-cloak-placeholder")
        # `prismor cloak run -- <cmd>` is the exact remediation we instruct Codex
        # to use: it decloaks placeholders and scrubs stdout/stderr itself (#1068).
        if _is_cloak_run_command(command):
            return None
        reason = (
            "Codex hooks cannot rewrite Bash commands or scrub Bash output. "
            "Executing this command would send the literal placeholder "
            f"{', '.join('@@SECRET:' + name + '@@' for name in names)} "
            "to the downstream process."
        )
        remediation = "Run it through Prismor instead: prismor cloak run -- <command>"
        return _finding(session_id, reason, remediation, "codex-cloak-placeholder")

    read_reason = _codex_secret_read_reason(event)
    if read_reason:
        return _finding(
            session_id,
            read_reason,
            "Use a placeholder with: prismor cloak run -- <command>",
            "codex-cloak-read-guard",
        )
    return None


def _finding(session_id: str, evidence: str, remediation: str, suffix: str,
             title: str = "Codex cannot safely auto-decloak this command") -> Dict[str, Any]:
    return {
        "id": f"{session_id}:{suffix}",
        "ruleId": suffix,
        "severity": "HIGH",
        "category": "secret_exfiltration",
        "title": title,
        "evidence": evidence,
        "remediation": remediation,
        "action": "block",
        "mode": "enforce",
    }


def _codex_secret_read_reason(event: Dict[str, Any], agent: str = "Codex") -> Optional[str]:
    """Deny reason if a Bash command would print a registered secret."""
    try:
        registered = _read_secret_map()
        secrets = {
            k: v.strip()
            for k, v in registered.items()
            if len(v.strip()) >= _MIN_SCRUB_LEN
        }
        if not secrets:
            return None
        command = str(event.get("command") or "").rstrip(" \t\r\n")
        cwd = (event.get("metadata") or {}).get("cwd") or os.getcwd()
        wrapped = _STATIC_CLOAK_RUN_RE.match(command)
        if wrapped:
            # The runner only masks eligible exact values. Keep checking for
            # everything else, including values the guard sees after stripping.
            unmasked = {
                name: value
                for name, value in secrets.items()
                if registered[name] != value or not is_scrubbable_secret(value)
            }
            reason = _secret_read_reason(wrapped.group(), cwd, unmasked, agent)
            if reason:
                return reason
            remainder = command[wrapped.end():]
            if remainder.startswith("|"):
                remainder = remainder[1:]
            command = remainder
        return _secret_read_reason(command, cwd, secrets, agent)
    except Exception:
        return None


def _split_shell_segments(command: str) -> List[List[str]]:
    """Split a shell command into pipeline/list segments while respecting quotes."""
    try:
        lex = shlex.shlex(command, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        raw_tokens = list(lex)
    except ValueError:
        return [command.split()] if command.strip() else []
    segments: List[List[str]] = []
    cur: List[str] = []
    for tok in raw_tokens:
        if tok in _SHELL_SEPS:
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


def _strip_cmd_prefix(seg: List[str]) -> List[str]:
    """Drop leading env assignments and transparent command wrappers."""
    i = 0
    while i < len(seg):
        tok = seg[i]
        if _ENV_ASSIGNMENT_RE.fullmatch(tok):
            i += 1
            continue
        base = os.path.basename(tok)
        if base in _CMD_WRAPPERS:
            i += 1
            while i < len(seg) and seg[i].startswith("-"):
                i += 1
            continue
        break
    return seg[i:]


def _grep_is_recursive(args: List[str]) -> bool:
    """True when grep-family flags request recursive directory traversal."""
    i = 0
    while i < len(args):
        tok = args[i]
        if tok == "--":
            break
        if tok in ("--recursive", "--dereference-recursive", "--directories=recurse", "-drecurse"):
            return True
        if tok in ("-d", "--directories") and i + 1 < len(args) and args[i + 1] == "recurse":
            return True
        if tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
            flags = tok[1:]
            if "r" in flags or "R" in flags:
                return True
        i += 1
    return False


def _search_path_args(args: List[str]) -> List[str]:
    """Return path operands of a grep/rg/ag/ack/git-grep invocation."""
    positionals: List[str] = []
    has_explicit_pattern = False
    after_dd = False
    i = 0
    while i < len(args):
        tok = args[i]
        if after_dd:
            positionals.append(tok)
            i += 1
            continue
        if tok == "--":
            after_dd = True
            i += 1
            continue
        if tok.startswith("--"):
            flag = tok.split("=", 1)[0]
            if flag in _SEARCH_PATTERN_FLAGS:
                has_explicit_pattern = True
            if "=" not in tok and flag in _SEARCH_VALUE_FLAGS:
                i += 2
                continue
            i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            if tok in _SEARCH_PATTERN_FLAGS:
                has_explicit_pattern = True
                i += 2
                continue
            if tok in _SEARCH_VALUE_FLAGS:
                i += 2
                continue
            # Bundled short flags, e.g. `-rn`, `-ePAT`, `-re PAT`.
            if tok[:2] in ("-e", "-f"):
                has_explicit_pattern = True
            elif tok[-1] in ("e", "f"):
                has_explicit_pattern = True
                i += 2
                continue
            i += 1
            continue
        positionals.append(tok)
        i += 1
    return positionals if has_explicit_pattern else positionals[1:]


def _find_path_args(args: List[str]) -> List[str]:
    """Return starting paths of a ``find`` invocation (before expressions)."""
    paths: List[str] = []
    i = 0
    while i < len(args) and args[i] in ("-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"):
        i += 1
    while i < len(args):
        tok = args[i]
        if not tok or tok.startswith("-") or tok in ("(", ")", "!", ",", "+"):
            break
        paths.append(tok)
        i += 1
    return paths


_FIND_EXEC_FLAGS = frozenset({"-exec", "-execdir", "-ok", "-okdir"})
_NON_DOT_READER_UTILS = _READER_UTILS - {"."}


def _find_reads_files(find_seg: List[str], all_segments: List[List[str]]) -> bool:
    """True when ``find`` feeds discovered paths to a file reader (not just listing names)."""
    for idx, tok in enumerate(find_seg[1:], start=1):
        if tok in _FIND_EXEC_FLAGS and idx + 1 < len(find_seg):
            exec_cmd = os.path.basename(find_seg[idx + 1])
            if exec_cmd in _NON_DOT_READER_UTILS or exec_cmd in ("sh", "bash", "zsh", "python", "python3"):
                return True
    for raw_seg in all_segments:
        seg = _strip_cmd_prefix(raw_seg)
        if not seg:
            continue
        if os.path.basename(seg[0]) in ("xargs", "parallel"):
            for tok in seg[1:]:
                if not tok.startswith("-") and os.path.basename(tok) in _NON_DOT_READER_UTILS:
                    return True
    return False


def _recursive_read_targets(
    command: str, cwd: str
) -> List[Tuple[str, Path]]:
    """Directory targets that a recursive reader in ``command`` would traverse."""
    targets: List[Tuple[str, Path]] = []
    seg_cwd = Path(cwd)
    all_segments = _split_shell_segments(command)
    for raw_seg in all_segments:
        seg = _strip_cmd_prefix(raw_seg)
        if not seg:
            continue
        cmd = os.path.basename(seg[0])
        if cmd == "cd" and len(seg) >= 2 and not seg[1].startswith("-"):
            target = Path(seg[1])
            seg_cwd = target if target.is_absolute() else seg_cwd / target
            continue

        path_args: Optional[List[str]] = None
        search_cwd = seg_cwd

        if cmd in _ALWAYS_RECURSIVE_READERS:
            if cmd == "rg" and "--files" in seg[1:]:
                continue
            path_args = _search_path_args(seg[1:])
        elif cmd == "git":
            rest = seg[1:]
            gi = None
            j = 0
            while j < len(rest):
                if rest[j] == "-C" and j + 1 < len(rest):
                    target = Path(rest[j + 1])
                    search_cwd = target if target.is_absolute() else search_cwd / target
                    j += 2
                    continue
                if rest[j] == "grep":
                    gi = j
                    break
                if rest[j].startswith("-"):
                    j += 1
                    continue
                break
            if gi is not None:
                path_args = _search_path_args(rest[gi + 1:])
        elif cmd in _GREP_UTILS and _grep_is_recursive(seg[1:]):
            path_args = _search_path_args(seg[1:])
        elif cmd == "find" and _find_reads_files(seg, all_segments):
            path_args = _find_path_args(seg[1:])

        if path_args is None:
            continue

        if not path_args:
            targets.append((".", search_cwd))
            continue

        matched_any_path = False
        has_glob = False
        for p in path_args:
            cand = Path(p) if os.path.isabs(p) else search_cwd / p
            if cand.is_dir():
                targets.append((p, cand))
                matched_any_path = True
            elif cand.is_file():
                matched_any_path = True
            elif any(ch in p for ch in "*?["):
                has_glob = True
        if not matched_any_path and has_glob:
            targets.append((".", search_cwd))
    return targets


def _secret_file_priority(name: str) -> Tuple[int, str]:
    low = name.lower()
    if low == ".env" or low.startswith(".env.") or low.endswith(".env"):
        return (0, low)
    if any(k in low for k in ("secret", "cred", "token", "key", "passwd")):
        return (1, low)
    return (2, low)


def _dir_secret_hit(root: Path, secrets: Dict[str, str]) -> Optional[Tuple[Path, str]]:
    """Return ``(file_path, secret_name)`` for the first vaulted file under ``root``."""
    if not root.is_dir():
        return None
    visited_dirs = set()
    try:
        st = root.stat()
        visited_dirs.add((st.st_dev, st.st_ino))
    except OSError:
        pass
    queue: deque[Path] = deque([root])
    scanned = 0
    deadline = time.monotonic() + _MAX_DIR_SCAN_SECONDS
    while queue:
        if scanned >= _MAX_DIR_SCAN_FILES or time.monotonic() >= deadline:
            break
        cur = queue.popleft()
        try:
            entries = list(os.scandir(cur))
        except OSError:
            continue
        files = []
        dirs = []
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    if entry.name not in _SKIP_WALK_DIRS:
                        dirs.append(entry)
                elif entry.is_file(follow_symlinks=True):
                    files.append(entry)
            except OSError:
                continue
        files.sort(key=lambda e: _secret_file_priority(e.name))
        for entry in files:
            if scanned >= _MAX_DIR_SCAN_FILES or time.monotonic() >= deadline:
                return None
            if Path(entry.name).suffix.lower() in _SKIP_BINARY_EXTS:
                continue
            scanned += 1
            path = Path(entry.path)
            name = _file_secret_name(path, secrets)
            if name:
                return (path, name)
        dirs.sort(key=lambda e: e.name)
        for entry in dirs:
            try:
                st = entry.stat(follow_symlinks=False)
                key = (st.st_dev, st.st_ino)
                if key in visited_dirs:
                    continue
                visited_dirs.add(key)
            except OSError:
                continue
            queue.append(Path(entry.path))
    return None


def _display_path(path: Path, cwd: str) -> str:
    try:
        return str(path.resolve().relative_to(Path(cwd).resolve()))
    except (OSError, ValueError):
        return path.name


def _secret_read_reason(command: str, cwd: str, secrets: Dict[str, str],
                        agent: str = "Codex") -> Optional[str]:
    if not secrets or not command.strip():
        return None
    try:
        tokens = shlex.split(command, comments=False, posix=True)
    except ValueError:
        tokens = command.split()
    cleaned = [t.strip(";|&<>()`'\" ") for t in tokens]
    uses_reader = any(
        os.path.basename(t) in _READER_UTILS for t in cleaned if t and not t.startswith("-")
    )
    if not uses_reader and "<" not in tokens:
        return None
    for tok in cleaned:
        if not tok:
            continue
        name = _file_secret_name(Path(tok) if os.path.isabs(tok) else Path(cwd) / tok, secrets)
        if name:
            return (
                f"'{tok}' contains the registered secret '{name}'. {agent} cannot "
                "scrub shell output, so reading it would place the raw value in "
                "model context."
            )
    for dir_tok, dir_path in _recursive_read_targets(command, cwd):
        hit = _dir_secret_hit(dir_path, secrets)
        if hit:
            secret_path, name = hit
            rel = _display_path(secret_path, cwd)
            return (
                f"'{dir_tok}' contains '{rel}' with the registered secret '{name}'. "
                f"{agent} cannot scrub shell output, so a recursive read would place "
                "the raw value in model context."
            )
    return None


def _file_secret_name(path: Path, secrets: Dict[str, str]) -> Optional[str]:
    """Name of the first registered secret whose value is in the file at path."""
    if not path.is_file():
        return None
    try:
        with open(path, "rb") as fh:
            content = fh.read(1_000_000).decode("utf-8", errors="ignore")
    except OSError:
        return None
    return next((name for name, value in secrets.items() if value in content), None)


def antigravity_cloak_finding(event: Dict[str, Any], session_id: str) -> Optional[Dict[str, Any]]:
    """Block Antigravity reads of a file holding a registered secret.

    Antigravity hooks can deny a call but cannot redact its output (#1203), so
    a read of a vaulted value would land in model context unmasked. Shell reads
    use the Codex check; agy's own read tools arrive as file_read events.
    """
    try:
        if event.get("type") == "shell":
            reason = _codex_secret_read_reason(event, "Antigravity")
        elif event.get("type") == "file_read" and event.get("path"):
            secrets = {k: v.strip() for k, v in _read_secret_map().items() if len(v.strip()) >= _MIN_SCRUB_LEN}
            cwd = (event.get("metadata") or {}).get("cwd") or os.getcwd()
            path = str(event["path"])
            # ponytail: a directory (grep_search) is not opened; recursive reads are #1204.
            name = _file_secret_name(Path(cwd) / path, secrets) if secrets else None
            reason = name and (
                f"'{path}' contains the registered secret '{name}'. Antigravity cannot "
                "redact tool output, so reading it would place the raw value in model context."
            )
        else:
            return None
    except Exception:
        return None
    if not reason:
        return None
    finding = _finding(session_id, reason, "Use a placeholder with: prismor cloak run -- <command>",
                       "antigravity-cloak-read-guard", "Antigravity cannot redact this read")
    # secret_access: file_read findings only block in a read category (hooks._read_may_block).
    finding["category"] = "secret_access"
    return finding


def _cloak_run_workspace() -> Path:
    """The workspace `prismor allow` writes to when run from this folder."""
    from prismor.runtime.store import infer_default_workspace
    named = os.environ.get("PRISMOR_WORKSPACE")
    return Path(named).resolve() if named else infer_default_workspace(Path.cwd())


def _command_finding(argv: List[str]) -> Optional[Dict[str, Any]]:
    """The finding that refuses this command, or None.

    The hook only sees the placeholder text. The resolved argv is what
    actually runs, so it has to meet the same policy.
    """
    from prismor.runtime.hooks import should_block
    from prismor.runtime.policy_engine import PolicyEngine

    command = shlex.join(argv)
    engine = PolicyEngine(workspace=_cloak_run_workspace())
    # Its policy is loaded. The command runs here, so its scripts are found here.
    engine.workspace = Path.cwd()
    findings = engine.evaluate(
        {"type": "shell", "command": command}, index=0
    )
    # The secrets are meant to be in the resolved argv, so a secret rule fires
    # on every `cloak run curl -H "Authorization: ..."`. The hook already ran
    # those rules on the placeholder text; here only the action matters.
    findings = [f for f in findings if f.get("category") != "secret_exfiltration"]
    return should_block(findings, {"type": "shell", "agent_event": "PreToolUse"})


def _resolved_command_block(argv: List[str]) -> Optional[str]:
    """The id of the rule that refuses this resolved command, or None."""
    hit = _command_finding(argv)
    return None if hit is None else str(hit.get("ruleId") or "blocked")


def _refusal_help(rule_id: str, argv: List[str], secrets: Dict[str, str]) -> str:
    """What the rule matched and how to unblock it, for the terminal.

    ``argv`` is the command with its placeholders. Evidence from the resolved
    command is cut and requoted, so scrubbing it could leave part of a secret.
    """
    try:
        from prismor.runtime.canary import agent_view
        from prismor.runtime.enterprise import identity, workspace_scope
        from prismor.runtime.unblock import format_unblock
        hit = _command_finding(argv)
        if hit is None or hit.get("ruleId") != rule_id:
            hit = {"ruleId": rule_id}
            matched = "only matches once the placeholders are filled in, so the text is not shown"
        else:
            hit = agent_view(hit)
            matched = str(hit.get("evidence") or "")
        workspace = _cloak_run_workspace()
        steps = format_unblock(
            # An exception naming a placeholder could never match the real command.
            {**hit, "evidence": ""} if placeholder_names(str(hit.get("evidence") or "")) else hit,
            workspace=workspace,
            org_managed=workspace_scope.is_managed(workspace),
            enrolled=identity.is_enrolled(),
        )
        lines = [str(hit.get("title") or ""), f"Matched: {matched}" if matched else "", steps]
        from prismor.runtime.tui_format import safe_text
        text = scrub_text("\n".join(line for line in lines if line), secrets=secrets)
        return "".join(f"{safe_text(line)}\n" for line in text.split("\n"))
    except Exception:
        return ""  # the refusal never depends on its help text


def _shell_script(argv: List[str]) -> Optional[str]:
    """The script of a ``bash -c`` call whose placeholders decloak-exec.sh can
    fill, or None. That resolver reads bash, so a zsh script is left alone."""
    if (os.name == "nt" or len(argv) not in (3, 4) or os.path.basename(argv[0]) not in ("bash", "sh")
            or argv[1] not in ("-c", "-lc", "-cl", "-ic") or not placeholder_names(argv[2])
            or placeholder_names(argv[0]) or placeholder_names("".join(argv[3:]))):
        return None
    from prismor.runtime.cloaking import mint
    # ponytail: the resolver revokes and forgets a minted value before its output
    # could be masked here, so minted names keep the old path. They are plain tokens.
    if set(placeholder_names(argv[2])) & mint.stand_ins().keys():
        return None
    return argv[2]


def run_decloaked_command(argv: Iterable[str]) -> int:
    """Run a command with placeholders resolved locally and output scrubbed."""
    args = list(argv)
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        raise ValueError("Usage: prismor cloak run -- <command> [args...]")
    from prismor.runtime.cloaking import mint
    # Minted placeholders get a stand-in until every check below has passed.
    secrets = {**_read_secret_map(), **mint.stand_ins()}
    env_updates, command_args = _split_env_assignments(args)
    if not command_args:
        raise ValueError("Usage: prismor cloak run -- <command> [args...]")
    try:
        resolved_env = {
            name: decloak_text(value, secrets=secrets) for name, value in env_updates.items()
        }
        resolved = [decloak_text(arg, secrets=secrets) for arg in command_args]
    except KeyError as exc:
        name = str(exc).strip("'")
        raise ValueError(
            f"Prismor cloaking: secret '{name}' is not registered. "
            f"Run: prismor cloak add {name} (list registered names: prismor cloak list). "
            f"To write the literal placeholder syntax instead of resolving it, "
            f"escape the colon: @@SECRET\\:{name}@@"
        ) from exc

    from prismor.runtime.agent_env import caller_agents
    from prismor.runtime.cloaking.secrets_store import agent_allowed
    me = caller_agents()
    names = {n for a in args for n in placeholder_names(a)}
    denied = sorted(n for n in names if not agent_allowed(n, me))
    if denied:
        sys.stderr.write(f"error: prismor cloak run refused: {', '.join(denied)} is not shared with "
                         f"{' / '.join(me) or 'this agent'} (Vault in the dashboard)\n")
        return 2

    script = _shell_script(command_args)
    from prismor.runtime.cloaking import bindings
    bound = bindings.load(secrets_dir())
    if bound:
        names_in_env = {n for v in env_updates.values() for n in placeholder_names(v)}
        if names_in_env & bound.keys():
            sys.stderr.write("error: prismor cloak run refused: a secret bound to its hosts "
                             "can't go into an environment variable\n")
            return 2
        why = (bindings.check_argv(command_args, bound, {**os.environ, **env_updates})
               if script is None else None)  # decloak-exec.sh checks a script
        if why:
            sys.stderr.write(f"error: prismor cloak run refused: {why}\n")
            return 2

    blocked = _resolved_command_block(resolved)
    if blocked is not None:
        sys.stderr.write(f"error: prismor cloak run refused: {blocked}\n"
                         + _refusal_help(blocked, command_args, secrets))
        return 2
    from prismor.runtime.cloaking.sources import SourceError
    old_term = None
    if names & mint.stand_ins().keys():
        # A timeout must still reach the revoke, so SIGTERM unwinds instead of killing.
        import signal
        old_term = signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    try:
        with mint.minted(sorted(names)) as fresh:
            if fresh:
                secrets.update(fresh)
                resolved_env = {k: decloak_text(v, secrets=secrets) for k, v in env_updates.items()}
                resolved = [decloak_text(arg, secrets=secrets) for arg in command_args]
            if script is not None:
                # Pasted into the script, a value is parsed as shell: `$(...)` in
                # one ran, and a dropped backslash got past the output masking.
                resolved_env.update(PRISMOR_CLOAK_CMD=script, PRISMOR_SECRETS_DIR=str(secrets_dir()))
                resolved = (["bash", str(_DECLOAK_EXEC)] if command_args[1] == "-c" else
                            [*command_args[:2], f"exec bash {shlex.quote(str(_DECLOAK_EXEC))}"])
            proc = subprocess.run(resolved, capture_output=True, check=False, env={**os.environ, **resolved_env})
    except SourceError as exc:
        sys.stderr.write(f"error: prismor cloak run refused: no credential could be minted: {exc}\n")
        return 2
    finally:
        if old_term is not None:
            signal.signal(signal.SIGTERM, old_term)
    # Stand-ins are not secrets: mask what was stored or minted, nothing else.
    secrets = {**_read_secret_map(), **fresh}
    if proc.stdout:
        sys.stdout.write(scrub_bytes(proc.stdout, secrets))
    if proc.stderr:
        sys.stderr.write(scrub_bytes(proc.stderr, secrets))
    return int(proc.returncode)


def scrub_bytes(raw: bytes, secrets: Dict[str, str]) -> str:
    """Decode command output and scrub it, including UTF-16 (PowerShell, Windows
    tools) forms of each secret, which a utf-8 decode would turn into NUL-laced text."""
    import locale
    # Windows console tools often print in the ANSI or OEM code page (cp1252,
    # cp437), where a non-ASCII secret has other bytes than in UTF-8: scrub
    # those byte forms too, before any decode can turn them into U+FFFD.
    local = [locale.getpreferredencoding(False)]
    if os.name == "nt":
        try:
            import ctypes
            local.append(f"cp{ctypes.windll.kernel32.GetOEMCP()}")
        except Exception:
            pass
    codecs_ = ["utf-16-le", "utf-16-be", *dict.fromkeys(c for c in local if c)]
    for name, value in secrets.items():
        value = value.strip()
        if is_scrubbable_secret(value):
            for codec in codecs_:
                try:
                    form = value.encode(codec)
                except (UnicodeError, LookupError):
                    continue
                raw = raw.replace(form, f"@@SECRET:{name}@@".encode(codec, errors="replace"))
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16", errors="replace")
    else:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:  # not UTF-8: the tool wrote the local code page
            text = raw.decode(local[0] or "utf-8", errors="replace")
    return scrub_text(text, secrets=secrets)


_PLACEHOLDER_SPAN_RE = re.compile(r"@@SECRET:[A-Za-z0-9_-]{1,64}@@")
_STASH_TTL_SECONDS = 1800


def _sanitize_session_id(session_id: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in (session_id or "default")) or "default"


def _prompt_stash_path(session_id: str) -> Path:
    override = os.environ.get("PRISMOR_PROMPT_STASH_DIR")
    if override:
        base = Path(override).expanduser()
    else:
        base = Path(os.environ.get("PRISMOR_HOME", Path.home() / ".prismor")) / "prompt_stash"
    return base / _sanitize_session_id(session_id)


def auto_cloak_prompt_with_sanitized(prompt: str) -> Tuple[List[str], str]:
    """Detect raw secrets pasted into a chat prompt, auto-vault them, and return
    ``(placeholder_names, sanitized_prompt)``.

    Existing vaulted values reuse their current placeholder name rather than
    creating duplicates. Prompts beginning with ``!!allow `` are skipped
    (matching ``userprompt-guard.sh``).
    """
    import hashlib
    from prismor.runtime.cloaking import patterns as _patterns, secrets_store as _store

    if not prompt or prompt.lstrip().startswith("!!allow "):
        return [], prompt

    # A value already in the vault, typed as is. The patterns only know the shapes
    # of common keys; a registered database password has none (userprompt-guard.sh
    # does the same for Claude Code). Longest first, so a value inside another
    # one does not break it up, and never inside a placeholder.
    names: List[str] = []
    existing = _read_secret_map()
    by_value = {v.strip(): k for k, v in existing.items() if v.strip()}

    def _vault(val: str) -> str:
        name = by_value.get(val)
        if not name:
            name = by_value[val] = "auto_" + hashlib.sha256(val.encode("utf-8")).hexdigest()[:8]
            _store.add_secret(name, val)
        if name not in names:
            names.append(name)
        return f"@@SECRET:{name}@@"

    # Private keys first and whole: any other step would take out one line of a
    # key and leave the rest in the prompt.
    for block in _patterns.private_key_blocks(prompt):
        prompt = prompt.replace(block, _vault(block))

    for name, value in sorted(existing.items(), key=lambda item: len(item[1]), reverse=True):
        value = value.strip()
        if not is_scrubbable_secret(value) or value not in prompt:
            continue
        parts = re.split(f"({_PLACEHOLDER_SPAN_RE.pattern})", prompt)
        if any(value in part for part in parts[::2]):
            names.append(name)
            prompt = "".join(part if i % 2 else part.replace(value, f"@@SECRET:{name}@@")
                             for i, part in enumerate(parts))

    placeholder_spans = [m.span() for m in _PLACEHOLDER_SPAN_RE.finditer(prompt)]

    def _in_placeholder(start: int, end: int) -> bool:
        return any(ps <= start and end <= pe for ps, pe in placeholder_spans)

    found_values: List[str] = []
    seen_values: set[str] = set()
    for pat in _patterns.all_patterns():
        try:
            for match in re.finditer(pat, prompt):
                if _in_placeholder(match.start(), match.end()):
                    continue
                val = match.group(0).strip()
                if len(val) < 8 or val in seen_values:
                    continue
                seen_values.add(val)
                found_values.append(val)
        except re.error:
            continue

    placeholders = [(val, _vault(val)) for val in found_values]
    for val, placeholder in sorted(placeholders, key=lambda item: len(item[0]), reverse=True):
        prompt = prompt.replace(val, placeholder)
    # Last, on what is left: these have no shape, only a name beside them.
    for val in _patterns.prompt_secrets(prompt):
        prompt = prompt.replace(val, _vault(val))
    return names, prompt


def auto_cloak_prompt(prompt: str) -> List[str]:
    """Detect raw secrets pasted into a chat prompt and auto-vault them."""
    names, _ = auto_cloak_prompt_with_sanitized(prompt)
    return names


def stash_sanitized_prompt(session_id: str, sanitized_prompt: str) -> Optional[Path]:
    """Write ``sanitized_prompt`` to ``$PRISMOR_HOME/prompt_stash/<session_id>`` (0600)."""
    if not session_id or not sanitized_prompt:
        return None
    path = _prompt_stash_path(session_id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        path.write_text(sanitized_prompt, encoding="utf-8")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return path
    except OSError:
        return None


def pop_stashed_prompt(session_id: str, current_prompt: str = "") -> Optional[str]:
    """Load and delete a fresh stashed sanitized prompt for ``session_id``."""
    import time

    if not session_id:
        return None
    path = _prompt_stash_path(session_id)
    if not path.is_file():
        return None
    try:
        ttl = int(os.environ.get("PRISMOR_PROMPT_STASH_TTL", str(_STASH_TTL_SECONDS)))
    except ValueError:
        ttl = _STASH_TTL_SECONDS
    try:
        mtime = path.stat().st_mtime
        stashed = path.read_text(encoding="utf-8")
    except OSError:
        return None
    finally:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
    if (time.time() - mtime) > ttl:
        return None
    if current_prompt and "".join(current_prompt.split()) == "".join(stashed.split()):
        return None
    return stashed


def resolve_transcript_path(
    agent: str,
    session_id: str,
    transcript_path: Optional[str] = None,
) -> Optional[Path]:
    """Resolve the active session transcript file on disk.

    Prefers ``transcript_path`` from the hook payload when present; otherwise
    falls back to locating ``session_id`` inside the agent's known local
    session cache (Codex ``~/.codex/sessions``, Claude ``~/.claude/projects``,
    Gemini ``~/.gemini/tmp``, Qwen ``~/.qwen/projects``).
    """
    if transcript_path:
        return Path(transcript_path).expanduser()
    sid = (session_id or "").strip()
    if not sid:
        return None

    home = Path.home()
    ag = (agent or "").lower()
    candidates: List[Path] = []
    try:
        if ag == "codex":
            codex_home = Path(os.environ.get("CODEX_HOME", home / ".codex")).expanduser()
            sess_root = codex_home / "sessions"
            if sess_root.is_dir():
                # Bound traversal to the 10 most recently modified date dirs.
                date_dirs = sorted(
                    (p for p in sess_root.glob("*/*/*") if p.is_dir()),
                    key=lambda p: p.stat().st_mtime,
                    reverse=True,
                )[:10]
                for d in date_dirs:
                    candidates.extend(d.glob(f"*{sid}*.jsonl"))
                    if candidates:
                        break
        elif ag == "claude":
            proj_root = home / ".claude" / "projects"
            if proj_root.is_dir():
                candidates.extend(proj_root.glob(f"*/{sid}.jsonl"))
        elif ag == "gemini":
            gem_root = home / ".gemini" / "tmp"
            if gem_root.is_dir():
                candidates.extend(gem_root.glob(f"*/chats/*{sid}*.json"))
        elif ag == "qwen":
            qwen_root = home / ".qwen" / "projects"
            if qwen_root.is_dir():
                candidates.extend(qwen_root.glob(f"*/{sid}.jsonl"))
    except OSError:
        return None

    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)
    return candidates[0]


def scrub_transcript_file(transcript_path: Path, names: Optional[List[str]] = None) -> bool:
    """Replace vaulted secret values in an agent transcript file with placeholders.

    Replaces both raw and JSON-escaped forms of each secret, longest value first,
    and writes back atomically while preserving file permissions. Returns True
    when the file was modified.
    """
    import json as _json
    import tempfile

    try:
        if not transcript_path.is_file():
            return False
        raw_text = transcript_path.read_text(encoding="utf-8", errors="surrogateescape")
    except OSError:
        return False

    all_secrets = _read_secret_map()
    if names is not None:
        selected = {k: all_secrets[k] for k in names if k in all_secrets}
    else:
        selected = all_secrets
    if not selected:
        return False

    # Longest values first so a shorter token never partially corrupts a longer one.
    pairs = sorted(
        ((k, v.strip()) for k, v in selected.items() if is_scrubbable_secret(v.strip())),
        key=lambda item: len(item[1]),
        reverse=True,
    )
    updated = raw_text
    for name, val in pairs:
        placeholder = f"@@SECRET:{name}@@"
        if val in updated:
            updated = updated.replace(val, placeholder)
        json_escaped = _json.dumps(val)[1:-1]
        if json_escaped != val and json_escaped in updated:
            updated = updated.replace(json_escaped, placeholder)

    if updated == raw_text:
        return False

    try:
        mode = transcript_path.stat().st_mode & 0o777
    except OSError:
        mode = 0o600
    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            errors="surrogateescape",
            dir=str(transcript_path.parent),
            prefix=".prismor-scrub-",
            delete=False,
        ) as tf:
            tmp_path = Path(tf.name)
            tf.write(updated)
        try:
            os.chmod(tmp_path, mode)
        except OSError:
            pass
        os.replace(tmp_path, transcript_path)
        return True
    except OSError:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        return False


def _scrub_marker_path(session_id: str) -> Path:
    safe = "".join(c if c.isalnum() or c in "._-" else "_" for c in (session_id or "default"))
    home = Path(os.environ.get("PRISMOR_HOME", Path.home() / ".prismor"))
    return home / "cloak_scrub" / f"{safe}.json"


def mark_session_for_scrub(session_id: str, names: List[str]) -> None:
    """Remember auto-cloaked placeholder names for ``session_id`` so later hooks
    (``PostToolUse`` / ``Stop`` / ``SessionEnd``) also scrub late-flushed entries
    like Claude Code's ``last-prompt`` record."""
    import json as _json

    if not session_id or not names:
        return
    marker = _scrub_marker_path(session_id)
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        existing: List[str] = []
        if marker.is_file():
            try:
                existing = _json.loads(marker.read_text(encoding="utf-8"))
            except Exception:
                existing = []
        merged = list(dict.fromkeys([*(existing if isinstance(existing, list) else []), *names]))
        marker.write_text(_json.dumps(merged), encoding="utf-8")
        try:
            os.chmod(marker, 0o600)
        except OSError:
            pass
    except OSError:
        pass


def scrub_session_if_marked(
    session_id: str,
    transcript_path: Optional[str] = None,
    *,
    agent: str = "",
) -> bool:
    """If ``session_id`` had an auto-cloaked prompt, scrub its transcript now.

    Fast no-op (single stat) for sessions that never pasted a raw secret.
    """
    import json as _json

    if not session_id:
        return False
    marker = _scrub_marker_path(session_id)
    if not marker.is_file():
        return False
    try:
        names = _json.loads(marker.read_text(encoding="utf-8"))
    except Exception:
        return False
    if not isinstance(names, list) or not names:
        return False
    path = resolve_transcript_path(agent, session_id, transcript_path)
    if path is None:
        return False
    return scrub_transcript_file(path, [str(n) for n in names])


def schedule_transcript_scrub(
    transcript_path: Optional[str],
    names: List[str],
    *,
    agent: str = "",
    session_id: str = "",
    spawn_background: bool = True,
) -> bool:
    """Scrub the session transcript now and (optionally) again after flush settles.

    Passes only the secret *names* (never raw secret values) to the detached
    scrubber subprocess so no secret ever appears in process arguments.
    """
    if session_id and names:
        mark_session_for_scrub(session_id, names)
    if not names:
        return False
    path = resolve_transcript_path(agent, session_id, transcript_path)
    scrubbed_now = scrub_transcript_file(path, names) if path is not None else False

    if spawn_background and (path is not None or (agent and session_id)):
        import json as _json

        code = (
            f"import json, sys, time; sys.path.insert(0, {str(Path(__file__).resolve().parents[3])!r}); "
            "from prismor.runtime.cloaking.runtime import resolve_transcript_path, scrub_transcript_file; "
            "ag, sid, tp, names = sys.argv[1], sys.argv[2], (sys.argv[3] or None), json.loads(sys.argv[4]); "
            "\nfor d in (1.5, 2.5):\n"
            "    time.sleep(d)\n"
            "    p = resolve_transcript_path(ag, sid, tp)\n"
            "    if p is not None:\n"
            "        scrub_transcript_file(p, names)\n"
        )
        try:
            subprocess.Popen(
                [sys.executable, "-I", "-c", code, agent, session_id, str(path) if path else "", _json.dumps(names)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        except Exception:
            pass
    return scrubbed_now
