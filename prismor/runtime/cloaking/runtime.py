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
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from prismor.runtime.cloaking.encoded import scrub_wrapped, variants
from prismor.runtime.cloaking.secrets_store import secrets_dir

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
    "rg", "ag", "base64", "xxd", "od", "hexdump", "strings", "nl", "tac",
    "sort", "uniq", "awk", "sed", "cut", "source", ".",
})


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
    r" 2>&1 \| PRISMOR_SECRETS_DIR=" + _Q + r"(?: PRISMOR_CLOAK_SESSION=" + _Q + r")? "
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


def _read_secret_map() -> Dict[str, str]:
    sdir = secrets_dir()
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


def scrub_text(text: str, *, secrets: Optional[Dict[str, str]] = None) -> str:
    """Replace registered raw secret values with placeholders."""
    secrets = _read_secret_map() if secrets is None else secrets
    out = text
    # A vault file often ends in a newline that the text being scrubbed lacks.
    eligible = [(n, v.strip()) for n, v in secrets.items() if is_scrubbable_secret(v.strip())]
    for name, value in sorted(eligible, key=lambda item: len(item[1]), reverse=True):
        out = out.replace(value, f"@@SECRET:{name}@@")
    # Then its base64 / hex / URL-encoded / reversed forms (encoded.py).
    encoded = [(v, n) for n, value in eligible for v in variants(value)]
    for variant, name in sorted(encoded, key=lambda item: len(item[0]), reverse=True):
        if variant in out:
            out = out.replace(variant, f"@@SECRET:{name}@@")
    # The same forms split by line wraps or spacing (base64, xxd -p, od).
    return scrub_wrapped(out, [(v, n) for n, v in eligible] + [(v, n) for v, n in encoded])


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
        missing = [name for name in names if not (secrets_dir() / name).is_file()]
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
    return None


def _file_secret_name(path: Path, secrets: Dict[str, str]) -> Optional[str]:
    """Name of the first registered secret whose value is in the file at path."""
    if not path.is_file():
        return None
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")[:1_000_000]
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


def _resolved_command_block(argv: List[str]) -> Optional[str]:
    """Screen the command after placeholders are filled in.

    The hook only sees the placeholder text. The resolved argv is what
    actually runs, so it has to meet the same policy.
    """
    from prismor.runtime.hooks import should_block
    from prismor.runtime.policy_engine import PolicyEngine

    command = shlex.join(argv)
    findings = PolicyEngine(workspace=Path.cwd()).evaluate(
        {"type": "shell", "command": command}, index=0
    )
    # The secrets are meant to be in the resolved argv, so a secret rule fires
    # on every `cloak run curl -H "Authorization: ..."`. The hook already ran
    # those rules on the placeholder text; here only the action matters.
    findings = [f for f in findings if f.get("category") != "secret_exfiltration"]
    hit = should_block(findings, {"type": "shell", "agent_event": "PreToolUse"})
    if hit is None:
        return None
    return str(hit.get("ruleId") or "blocked")


def run_decloaked_command(argv: Iterable[str]) -> int:
    """Run a command with placeholders resolved locally and output scrubbed."""
    args = list(argv)
    if args and args[0] == "--":
        args = args[1:]
    if not args:
        raise ValueError("Usage: prismor cloak run -- <command> [args...]")
    secrets = _read_secret_map()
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

    from prismor.runtime.cloaking import bindings
    bound = bindings.load(secrets_dir())
    if bound:
        names_in_env = {n for v in env_updates.values() for n in placeholder_names(v)}
        if names_in_env & bound.keys():
            sys.stderr.write("error: prismor cloak run refused: a secret bound to its hosts "
                             "can't go into an environment variable\n")
            return 2
        why = bindings.check_argv(command_args, bound, {**os.environ, **env_updates})
        if why:
            sys.stderr.write(f"error: prismor cloak run refused: {why}\n")
            return 2

    env = os.environ.copy()
    env.update(resolved_env)
    blocked = _resolved_command_block(resolved)
    if blocked is not None:
        sys.stderr.write(f"error: prismor cloak run refused: {blocked}\n")
        return 2
    proc = subprocess.run(resolved, capture_output=True, check=False, env=env)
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
