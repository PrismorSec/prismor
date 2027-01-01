"""Resolve what a command will actually run, and inspect that content.

A rule only ever sees the command string. ``bash deploy.sh`` therefore looks
harmless no matter what ``deploy.sh`` contains, which makes the whole ruleset one
level of indirection away from irrelevant:

    rm -rf /                    -> destructive-command
    bash deploy.sh              -> nothing, whatever the file holds
    npm run build               -> nothing, whatever package.json holds

This module resolves the execution target from a command (a script argument, a
sourced file, an npm script, a make recipe, a Dockerfile) and returns its
runnable lines so the caller can evaluate them with the normal rule set.

Two things keep this from becoming a false-positive machine. First, only lines
that would actually run are returned: comments are dropped, and for non-shell
languages only the strings that reach a shell (``os.system``, ``subprocess``
with ``shell=True``, JSON script values) are considered, because a Python file
scanned line-wise as shell flags its own string literals. Second, the caller is
expected to run the same contextual check used for inline commands, so a rule
table or docstring that merely mentions a dangerous command stays inert.

Findings from this module are advisory by default: the intended rollout is
observe-only, gathering telemetry until the real false-positive rate on a fleet
is known.
"""
from __future__ import annotations

import json
import re
import shlex
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Set, Tuple

# Interpreters whose first non-flag argument is a script to run.
_SCRIPT_INTERPRETERS = frozenset({
    "bash", "sh", "zsh", "ksh", "dash", "csh", "tcsh", "fish",
    "python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php",
})

# Wrappers that delegate to the command that follows them.
# Shared with policy_engine.py (both basename-rewriting and script-content scan)
# so every command-unwrapping path recognises the same set of wrappers.
COMMAND_WRAPPERS: FrozenSet[str] = frozenset({
    "arch",
    "busybox",
    "caffeinate",
    "chrt",
    "command",
    "doas",
    "env",
    "exec",
    "flock",
    "gtimeout",
    "ionice",
    "nice",
    "nohup",
    "script",
    "setsid",
    "stdbuf",
    "sudo",
    "taskset",
    "time",
    "timeout",
    "unbuffer",
})
_PREFIXES = COMMAND_WRAPPERS

# Wrapper options that consume the next token as their argument.
_WRAPPER_VALUE_FLAGS: Dict[str, FrozenSet[str]] = {
    "arch": frozenset({"-arch", "-d", "-e"}),
    "caffeinate": frozenset({"-t", "-w"}),
    "chrt": frozenset({
        "-T", "-P", "-D", "--sched-runtime", "--sched-period", "--sched-deadline",
    }),
    "doas": frozenset({"-u", "-C"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "exec": frozenset({"-a"}),
    "flock": frozenset({
        "-w", "--wait", "--timeout", "-E", "--conflict-exit-code", "-c", "--command",
    }),
    "gtimeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
    "ionice": frozenset({"-c", "-n", "-p", "-P", "-u", "--class", "--classdata"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "script": frozenset({
        "-c", "--command", "-t", "--timing",
        "-B", "--log-io", "-I", "--log-in", "-O", "--log-out", "-T", "--log-timing",
        "-o", "--output-limit", "-E", "--echo",
    }),
    "stdbuf": frozenset({"-i", "-o", "-e", "--input", "--output", "--error"}),
    "sudo": frozenset({
        "-u", "-g", "-C", "-D", "-h", "-p", "-r", "-t", "-U", "-T",
        "--user", "--group", "--chdir", "--host", "--prompt", "--role",
        "--type", "--other-user", "--close-from",
    }),
    "taskset": frozenset({"-c", "--cpu-list"}),
    "time": frozenset({"-f", "--format", "-o", "--output"}),
    "timeout": frozenset({"-s", "--signal", "-k", "--kill-after"}),
}

# Wrapper options whose value is itself a command string to unwrap.
_WRAPPER_CMD_FLAGS: Dict[str, FrozenSet[str]] = {
    "env": frozenset({"-S", "--split-string"}),
    "flock": frozenset({"-c", "--command"}),
    "script": frozenset({"-c", "--command"}),
}

# Number of positional arguments a wrapper consumes before the wrapped command
# (e.g. `timeout 30 cmd`, `chrt -f 10 cmd`, `flock -n /tmp/lock cmd`,
# `script -q /dev/null cmd`). `taskset` is handled dynamically: it takes a
# positional bitmask only when `-c`/`--cpu-list` was not supplied.
_WRAPPER_POSITIONAL: Dict[str, int] = {
    "chrt": 1,
    "flock": 1,
    "gtimeout": 1,
    "script": 1,
    "timeout": 1,
}

# Wrappers whose single-dash flags are multi-letter words (e.g. `arch -arm64e`,
# `arch -x86_64`), not POSIX short-flag clusters.
_NO_CLUSTER_WRAPPERS: FrozenSet[str] = frozenset({"arch"})

_SOURCE_BUILTINS = frozenset({"source", "."})
_NODE_MANAGERS = frozenset({"npm", "pnpm", "yarn", "bun"})

# Largest file we will read. Bigger than any plausible hand-written script, and
# small enough that reading it is never a latency problem.
_MAX_BYTES = 256 * 1024

# How deep to follow a script that runs another script.
_MAX_DEPTH = 3

_SHELL_COMMENT = re.compile(r"^\s*#")
_MAKE_RECIPE = re.compile(r"^\t\s*[-@+]?(?P<body>.*)$")

# A `case` branch label -- `start|up|yes) do_thing ;;`. The label is a pattern
# list, not a command, but it is full of shell metacharacters, so scanning it
# raw produces matches like `yes|` (fork-bomb rule) on ordinary option parsing.
# Only the body after the label is a command, so the label is stripped.
_CASE_LABEL = re.compile(r"^\s*\(?\s*[A-Za-z0-9_*?.@%+:\[\]{}|\\/-]+\s*\)\s+(?P<body>.*)$")

# Python/Ruby/Node calls that hand a string to a shell. Only the quoted argument
# of one of these is treated as a command; every other string in the file is
# data and is deliberately ignored.
_SHELL_SINKS = re.compile(
    r"""(?:os\.system|os\.popen|subprocess\.(?:run|call|check_call|check_output|Popen)|
         commands\.getoutput|child_process\.(?:exec|execSync|spawn|spawnSync)|
         Kernel\.system|IO\.popen|shell_exec|passthru)\s*\(""",
    re.VERBOSE,
)
_QUOTED = re.compile(r"""(?P<q>['"])(?P<body>(?:\\.|(?!(?P=q)).)*)(?P=q)""")


class Target(NamedTuple):
    """A file a command will run, and how the command reaches it."""

    path: Path
    kind: str  # interpreter | source | direct | npm-script | make | docker


class Line(NamedTuple):
    """A runnable line recovered from a target, with where it came from."""

    text: str
    origin: str  # "<path>:<lineno>"
    # This line and the lines after it, so a lookahead in a rule (a `while
    # true` loop's `sleep`) can see past the line. Empty: only ``text``.
    tail: str = ""


_WRAPPER_ARG = re.compile(r"^\d+(\.\d+)?[smhd]?$")
_SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|\n]")


def _split_tokens(text: str) -> List[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _strip_one_wrapper(wrapper: str, tokens: List[str]) -> Tuple[List[str], Optional[str]]:
    """Consume ``wrapper``'s own options and positional args from ``tokens``.

    Returns ``(remaining_tokens, embedded_command_string)``. When a wrapper
    receives its payload via a command-string flag (e.g. ``script -q -c "cmd"
    /dev/null``, ``flock /tmp/lock -c "cmd"``, ``env -S "cmd"``), the string is
    returned as ``embedded_command_string`` so the caller can split and unwrap
    it too.
    """
    val_flags = _WRAPPER_VALUE_FLAGS.get(wrapper, frozenset())
    cmd_flags = _WRAPPER_CMD_FLAGS.get(wrapper, frozenset())
    short_val = (
        frozenset()
        if wrapper in _NO_CLUSTER_WRAPPERS
        else frozenset(f[1] for f in val_flags if len(f) == 2 and f.startswith("-"))
    )

    i = 0
    saw_cpu_list = False
    cmd_string: Optional[str] = None

    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            i += 1
            break
        if tok == "-" and wrapper == "env":
            i += 1
            continue
        if not tok.startswith("-") or tok == "-":
            break

        # Exact match against a value-taking flag (e.g. `-t`, `-arch`, `--command`).
        if tok in val_flags:
            if wrapper == "taskset" and tok in ("-c", "--cpu-list"):
                saw_cpu_list = True
            if tok in cmd_flags and i + 1 < len(tokens):
                cmd_string = tokens[i + 1]
            i += 2
            continue

        # Long option with inline `=value` (e.g. `--command=...`, `--cpu-list=0-3`).
        if tok.startswith("--") and "=" in tok:
            flag, val = tok.split("=", 1)
            if wrapper == "taskset" and flag == "--cpu-list":
                saw_cpu_list = True
            if flag in cmd_flags:
                cmd_string = val
            i += 1
            continue

        # Combined short flags (e.g. `-qc "cmd"`, `-it 300`, `-c0-3`, `-oL`).
        if not tok.startswith("--") and len(tok) > 2 and short_val:
            consumed = False
            for j, ch in enumerate(tok[1:]):
                if ch in short_val:
                    sflag = f"-{ch}"
                    if wrapper == "taskset" and sflag == "-c":
                        saw_cpu_list = True
                    attached = tok[j + 2:]
                    if attached:
                        if sflag in cmd_flags:
                            cmd_string = attached
                        i += 1
                    else:
                        if sflag in cmd_flags and i + 1 < len(tokens):
                            cmd_string = tokens[i + 1]
                        i += 2
                    consumed = True
                    break
            if consumed:
                continue

        # Boolean flag (e.g. `-i`, `-q`, `-arm64`, `-10`).
        i += 1

    if cmd_string is not None:
        return [], cmd_string

    # Consume wrapper-specific positional argument(s) before the wrapped command.
    positional = _WRAPPER_POSITIONAL.get(wrapper, 0)
    if wrapper == "taskset" and not saw_cpu_list:
        positional = 1
    while positional > 0 and i < len(tokens):
        i += 1
        positional -= 1

    # `flock [opts] <file> -c "<cmd>"` places `-c`/`--command` after <file>.
    if wrapper == "flock" and i < len(tokens):
        tok = tokens[i]
        if tok in cmd_flags and i + 1 < len(tokens):
            return [], tokens[i + 1]
        if tok.startswith("--command="):
            return [], tok.split("=", 1)[1]

    return tokens[i:], None


def strip_wrapper_prefixes(tokens: List[str]) -> List[str]:
    """Drop wrapper commands and leading VAR=value assignments.

    A wrapper may take its own flags, flag values, or positional arguments
    before the real command -- ``timeout 30 bash x.sh``, ``caffeinate -i -t 300
    python3 y.py``, ``chrt -f 10 cmd``, ``taskset -c 0-3 cmd``, ``taskset 0x1
    cmd``, ``flock -n /tmp/lock cmd``, ``script -q /dev/null cmd``,
    ``script -q -c "cmd" /dev/null`` -- so all of those are consumed along with
    the wrapper.
    """
    depth = 0
    while tokens and depth < 16:
        depth += 1
        head = tokens[0]
        if "=" in head and not head.startswith("=") and "/" not in head.split("=", 1)[0]:
            tokens = tokens[1:]
            continue
        base = head.rsplit("/", 1)[-1]
        if base in COMMAND_WRAPPERS:
            rest, cmd_string = _strip_one_wrapper(base, tokens[1:])
            if cmd_string is not None:
                tokens = _split_tokens(cmd_string)
            else:
                tokens = rest
            continue
        break
    return tokens


_strip_prefixes = strip_wrapper_prefixes


def unwrap_command_segments(command: str, _depth: int = 0) -> List[List[str]]:
    """Split ``command`` into shell segments and unwrap leading wrappers.

    When a wrapper carries a shell command string (e.g. ``script -q -c "a && b"
    /dev/null`` or ``flock /tmp/lock -c "a && b"``), the embedded command string
    is recursively split and unwrapped so every inner command is visible.
    """
    if _depth >= 4:
        return []
    try:
        segments = _SEGMENT_SPLIT.split(command)
    except Exception:  # noqa: BLE001
        return []

    out: List[List[str]] = []
    for segment in segments:
        segment = segment.strip()
        # Strip surrounding subshell/group punctuation (`(cmd)`, `{ cmd }`, `$(cmd)`).
        while segment.startswith(("$(" , "(", "{")):
            segment = segment[2:] if segment.startswith("$(") else segment[1:]
            segment = segment.lstrip()
        while segment.endswith((")", "}")):
            segment = segment[:-1].rstrip()
        if not segment:
            continue

        tokens = _split_tokens(segment)
        step = 0
        embedded: Optional[str] = None
        while tokens and step < 16:
            step += 1
            head = tokens[0]
            if "=" in head and not head.startswith("=") and "/" not in head.split("=", 1)[0]:
                tokens = tokens[1:]
                continue
            base = head.rsplit("/", 1)[-1]
            if base in COMMAND_WRAPPERS:
                rest, cmd_string = _strip_one_wrapper(base, tokens[1:])
                if cmd_string is not None:
                    embedded = cmd_string
                    tokens = []
                    break
                tokens = rest
                continue
            break

        if embedded is not None:
            out.extend(unwrap_command_segments(embedded, _depth + 1))
        elif tokens:
            out.append(tokens)
    return out


def build_lead_wrapper_pattern() -> str:
    """Build a regex fragment matching any wrapper in ``COMMAND_WRAPPERS`` plus
    its own flags and positional arguments, for ``policy_engine._ABS_COMMAND``.
    """
    tok = r"[^\s;&|<>'\"`]+"
    pos_tok = r"[^\s;&|<>'\"`-][^\s;&|<>'\"`]*"
    parts: List[str] = []
    for w in sorted(COMMAND_WRAPPERS):
        esc = re.escape(w)
        cmd_flags = _WRAPPER_CMD_FLAGS.get(w, frozenset())
        val_flags = sorted(
            f for f in _WRAPPER_VALUE_FLAGS.get(w, frozenset()) if f not in cmd_flags
        )
        opt_alts: List[str] = []
        if w == "taskset":
            opt_alts.append(rf"(?:-[a-zA-Z]*c|--cpu-list)(?:\s+{tok}|={tok})")
            opt_alts.append(rf"-{tok}")
            opt_alts.append(r"(?:0x)?[0-9a-fA-F]+")
        else:
            if val_flags:
                if w not in _NO_CLUSTER_WRAPPERS:
                    short_chars = "".join(
                        sorted(f[1] for f in val_flags if len(f) == 2 and f.startswith("-"))
                    )
                    other_flags = [f for f in val_flags if not (len(f) == 2 and f.startswith("-"))]
                    vf_parts: List[str] = []
                    if short_chars:
                        vf_parts.append(rf"-[a-zA-Z]*[{re.escape(short_chars)}]")
                    if other_flags:
                        vf_parts.extend(re.escape(f) for f in other_flags)
                    vf_pat = "|".join(vf_parts)
                else:
                    vf_pat = "|".join(re.escape(f) for f in val_flags)
                opt_alts.append(rf"(?:{vf_pat})\s+{tok}")
            opt_alts.append(rf"-{tok}")
            if w == "env":
                opt_alts.append(r"[A-Za-z_]\w*=[^\s;&|<>'\"`]*")
        opt_group = "|".join(opt_alts)
        pos = rf"(?:\s+{pos_tok})" * _WRAPPER_POSITIONAL.get(w, 0)
        parts.append(rf"{esc}(?:\s+(?:{opt_group}))*{pos}\s+")
    return r"(?:" + "|".join(parts) + r")"


# Python options that take no value. `python3 -W - x.py` runs x.py: there the
# `-` is the argument of -W.
_PY_BOOL_FLAGS = re.compile(r"-[bBdEiIOPqsSuvx]+")
# A quoted heredoc whose body is in the command, and one the shell expands first.
_VISIBLE_HEREDOC = re.compile(r"""<<-?[ \t]*['"\\][^\n]*\n\s*\S""")
_EXPANDED_HEREDOC = re.compile(r"<<-?[ \t]*\w")
# Ways a Python program starts another one, or runs text as code.
_PY_RUNS_CODE = re.compile(
    r"subprocess|\b(?:runpy|pty|importlib|import_module|__import__|ctypes)\b"
    r"|\bos\s*\.\s*(?:system|popen|exec|spawn|posix_spawn)|\bfrom\s+os\s+import\b"
    r"|\b(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*|eval)\s*\(",
    re.IGNORECASE,
)


def is_python_stdin_data(command: str, argv0: str, rest: List[str]) -> bool:
    """True when the file named after ``python3 -`` is data for a program we can
    read: ``python3 - notes.md <<'EOF'``.

    The operand stays a script to inspect when the program is out of sight (a
    pipe, ``< prog.py``) or could run the file itself (``subprocess``, ``exec``).
    Shells are left out on purpose: ``bash - x.sh`` runs x.sh, and
    ``bash -s x.sh`` can ``source "$1"``.
    """
    # ponytail: keyword check over the whole command, so a doc edit that also
    # calls subprocess is still inspected; parse the body with ast if that bites.
    if not argv0.startswith("python"):
        return False
    first = next((t for t in rest if not _PY_BOOL_FLAGS.fullmatch(t)), None)
    redirects = [t for t in rest if "<" in t]
    return (
        first == "-"
        and len(redirects) == 1
        and redirects[0].startswith("<<")
        and not redirects[0].startswith("<<<")
        and _VISIBLE_HEREDOC.search(command) is not None
        and _EXPANDED_HEREDOC.search(command) is None
        and _PY_RUNS_CODE.search(command) is None
    )


def _first_non_flag(tokens: Iterable[str]) -> Optional[str]:
    for tok in tokens:
        if not tok.startswith("-"):
            return tok
    return None


def resolve_targets(command: str, cwd: Path) -> List[Target]:
    """Return the files ``command`` would run. Never raises."""
    targets: List[Target] = []
    for tokens in unwrap_command_segments(command):
        argv0 = tokens[0].rsplit("/", 1)[-1]
        rest = tokens[1:]

        if argv0 in _SCRIPT_INTERPRETERS:
            script = None if is_python_stdin_data(command, argv0, rest) else _first_non_flag(rest)
            if script:
                targets.append(Target(cwd / script, "interpreter"))
        elif argv0 in _SOURCE_BUILTINS:
            script = _first_non_flag(rest)
            if script:
                targets.append(Target(cwd / script, "source"))
        elif argv0 in _NODE_MANAGERS and rest and rest[0] in ("run", "run-script"):
            if len(rest) > 1:
                targets.append(Target(cwd / "package.json", f"npm-script:{rest[1]}"))
        elif argv0 in _NODE_MANAGERS and rest and rest[0] in ("install", "i", "add", "ci"):
            # Installing a local package runs its lifecycle scripts.
            for arg in rest[1:]:
                if arg.startswith((".", "/", "file:")) and not arg.startswith("-"):
                    pkg = cwd / arg.removeprefix("file:") / "package.json"
                    targets.append(Target(pkg, "npm-script:preinstall,install,postinstall,prepare"))
        elif argv0 == "make":
            makefile = "Makefile"
            for i, tok in enumerate(rest):
                if tok == "-f" and i + 1 < len(rest):
                    makefile = rest[i + 1]
            targets.append(Target(cwd / makefile, "make"))
        elif argv0 == "docker" and rest and rest[0] == "build":
            dockerfile = "Dockerfile"
            for i, tok in enumerate(rest):
                if tok in ("-f", "--file") and i + 1 < len(rest):
                    dockerfile = rest[i + 1]
            targets.append(Target(cwd / dockerfile, "docker"))
        elif tokens[0].startswith("./") or tokens[0].startswith("/"):
            targets.append(Target(cwd / tokens[0], "direct"))

    return targets


def _read(path: Path) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        if path.stat().st_size > _MAX_BYTES:
            return None
        data = path.read_bytes()
        if b"\0" in data[:8192]:
            return None  # a compiled program: its strings are data, not shell (pg_ctl's "Shutdown modes")
        return data.decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return None


def _shell_lines(text: str, label: str) -> List[Line]:
    out: List[Line] = []
    rows = text.splitlines()
    for n, raw in enumerate(rows, 1):
        line = raw.strip()
        if not line or _SHELL_COMMENT.match(raw):
            continue
        m = _CASE_LABEL.match(line)
        if m:
            # Keep the branch body -- `*) rm -rf / ;;` must still be caught.
            line = m.group("body").strip()
            if not line:
                continue
        out.append(Line(line, f"{label}:{n}", "\n".join(x.strip() for x in rows[n - 1:n + 200])))
    return out


def _embedded_shell_lines(text: str, label: str) -> List[Line]:
    """Strings a Python/Ruby/Node file hands to a shell.

    Only the quoted argument of a known shell sink is returned. Scanning every
    line of such a file as if it were shell is what makes a security tool's own
    rule table look like an attack.
    """
    out: List[Line] = []
    for n, raw in enumerate(text.splitlines(), 1):
        if not _SHELL_SINKS.search(raw):
            continue
        for m in _QUOTED.finditer(raw):
            body = m.group("body").strip()
            if body:
                out.append(Line(body, f"{label}:{n}"))
    return out


def _make_lines(text: str, label: str) -> List[Line]:
    out: List[Line] = []
    for n, raw in enumerate(text.splitlines(), 1):
        m = _MAKE_RECIPE.match(raw)
        if not m:
            continue
        body = m.group("body").strip()
        if body and not body.startswith("#"):
            out.append(Line(body, f"{label}:{n}"))
    return out


def _dockerfile_lines(text: str, label: str) -> List[Line]:
    out: List[Line] = []
    for n, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        if stripped.upper().startswith("RUN "):
            out.append(Line(stripped[4:].strip(), f"{label}:{n}"))
    return out


def _npm_script_lines(text: str, label: str, wanted: str) -> List[Line]:
    try:
        scripts = json.loads(text).get("scripts") or {}
    except (ValueError, AttributeError):
        return []
    out: List[Line] = []
    for name, body in scripts.items():
        if wanted not in ("", "*") and name not in wanted.split(","):
            continue
        if isinstance(body, str) and body.strip():
            out.append(Line(body.strip(), f"{label}:scripts.{name}"))
    return out


_PY_LIKE = {".py", ".rb", ".js", ".mjs", ".cjs", ".ts", ".php"}


def runnable_lines(target: Target) -> List[Line]:
    """Lines from ``target`` that would run. Never raises."""
    text = _read(target.path)
    if text is None:
        return []
    label = target.path.name

    if target.kind.startswith("npm-script"):
        _, _, wanted = target.kind.partition(":")
        return _npm_script_lines(text, label, wanted)
    if target.kind == "make":
        return _make_lines(text, label)
    if target.kind == "docker":
        return _dockerfile_lines(text, label)
    if target.path.suffix in _PY_LIKE:
        return _embedded_shell_lines(text, label)
    return _shell_lines(text, label)


def collect(
    command: str,
    cwd: Path,
    _depth: int = 0,
    _seen: Optional[Set[str]] = None,
    targets: Optional[List[Target]] = None,
) -> List[Line]:
    """Runnable lines reachable from ``command``, following nested scripts.

    Recursion is bounded by ``_MAX_DEPTH`` and guarded against cycles by real
    path, so a script that sources itself terminates. ``targets`` replaces the
    files looked up from ``command`` in ``cwd``.
    """
    if _depth >= _MAX_DEPTH:
        return []
    seen = _seen if _seen is not None else set()

    lines: List[Line] = []
    for target in resolve_targets(command, cwd) if targets is None else targets:
        try:
            key = str(target.path.resolve())
        except (OSError, ValueError):  # ValueError: a NUL byte in the path
            continue
        if key in seen:
            continue
        seen.add(key)

        own = runnable_lines(target)
        lines.extend(own)
        for line in own:
            lines.extend(collect(line.text, target.path.parent, _depth + 1, seen))
    return lines
