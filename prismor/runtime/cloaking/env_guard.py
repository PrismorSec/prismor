"""Unprotected-entry check for env-guard.sh.

``env-guard.sh`` denies a Read or a content-reading Bash command that targets
a dotenv-style file *only while that file holds values not yet registered in
the cloak vault* — once every entry is imported (``prismor cloak add
--env-file``), the guard stands down and the existing hooks take over
(read-guard denies Reads of registered values; decloak's output scrub masks
them in Bash output).

The "is this file fully imported?" question must be answered with exactly the
same parsing the import path uses, or a file could look unprotected forever
after a successful import. That is why this lives in Python next to
``secrets_store`` instead of being re-implemented in the hook's bash: both
sides share ``_parse_env_line``.

Invoked by the hook as:

    python3 -c 'from prismor.runtime.cloaking.env_guard import main; main()' FILE...

and prints a JSON object: ``{"files": {path: [entry names...]}, "total": N}``
listing, per file, the KEY names (never values) whose values are absent from
the vault. Parse errors are treated leniently — a malformed line is skipped
rather than failing the whole file, so one odd line cannot mask real secrets
on the lines around it.
"""
from __future__ import annotations

import functools
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List, Set

from prismor.runtime.cloaking.runtime import _MAX_SCRUB_LEN, is_scrubbable_secret
from prismor.runtime.cloaking.secrets_store import _parse_env_line, secrets_dir
from prismor.runtime.winutil import decode_bytes

# Values shorter than this are ignored, mirroring read-guard.sh's minimum —
# tiny values ("1", "true", "dev") are config, not secrets, and matching them
# against the vault would be noise either way.
MIN_VALUE_LEN = 4


# ── Windows path handling ───────────────────────────────────────────────────
# Git Bash hands this module `C:\work\x`, `/c/work/x`, `.\.env`, 8.3 names,
# `.env.` and `.env::$DATA`; Windows opens all of them as the same file.
def _win() -> bool:
    return os.name == "nt"   # tests patch this to exercise the Windows branch on any OS


def _drive_root(letter: str) -> str:
    return f"{letter.upper()}:/"   # tests patch this to point a drive at a tmp dir


_MSYS_RE = re.compile(r"^/(?:cygdrive/)?([A-Za-z])(?=/|$)/?(.*)$")
_WIN_PREFIX = r"(?:[A-Za-z]:|\.{1,2}|[\w-]+~\d+)"
_WIN_QUOTED = re.compile(r"([\"'])(" + _WIN_PREFIX + r"\\[^\"'\n]*?)\1")
_WIN_BARE = re.compile(r"(?<![\w\\/\"'])(" + _WIN_PREFIX + r"\\[^\s;&|()<>\"']*)")
_WIN_REL = re.compile(r"(?<![\w\\/\"'.~-])([\w.~-]+(?:\\[\w.~*?-]+)+)")


def winslash(command: str) -> str:
    """``command`` with backslash paths turned to ``/`` (shlex would eat the
    backslashes: `cat .\\.env` lexes as `cat ..env`). Only path-shaped words move:
    a drive or `.\\` / `..\\` / 8.3 prefix, or a relative path ending in an env
    file name. `\\cat`, `a\\ b` and other escapes are left alone."""
    if not _win() or "\\" not in command:
        return command
    fwd = lambda m: m.group(0).replace("\\", "/")  # noqa: E731
    command = _WIN_QUOTED.sub(fwd, command)
    command = _WIN_BARE.sub(fwd, command)
    return _WIN_REL.sub(lambda m: m.group(0).replace("\\", "/")
                        if is_env_basename(m.group(1).replace("\\", "/")) else m.group(0), command)


def native_path(p: str) -> str:
    """Resolve the spellings Windows treats as one file: MSYS `/c/x`, `\\`,
    trailing dots/spaces, `::$DATA` / `:stream`, 8.3 short names."""
    if not _win() or not p:
        return p
    p = p.replace("\\", "/")
    m = _MSYS_RE.match(p) or re.match(r"^([A-Za-z]):/+(.*)$", p)
    if m:
        p = _drive_root(m.group(1)) + m.group(2)
    head, _, base = p.rpartition("/")
    if ":" in base and not (not head and len(base) == 2):
        base = base.split(":", 1)[0]
    parts = (head + "/" + base if head or p.startswith("/") else base).split("/")
    p = "/".join(c if c in ("", ".", "..") or (len(c) == 2 and c[1] == ":") else c.rstrip(". ") for c in parts)
    if "~" in p and os.name == "nt":
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(32768)
            if ctypes.windll.kernel32.GetLongPathNameW(p, buf, len(buf)):
                p = buf.value.replace("\\", "/")
        except Exception:
            pass
    return p


def vault_values() -> Set[str]:
    """Every registered secret value, read fresh from the vault."""
    values: Set[str] = set()
    sdir = secrets_dir()
    if not sdir.is_dir():
        return values
    for child in sdir.iterdir():
        if not child.is_file():
            continue
        try:
            values.add(decode_bytes(child.read_bytes(), strict=True))
        except (OSError, UnicodeDecodeError):
            continue
    return values


def unprotected_entries(path: Path, vault: Set[str] | None = None) -> List[str]:
    """KEY names in ``path`` whose values are not registered in the vault."""
    if vault is None:
        vault = vault_values()
    try:
        data = path.read_bytes()
    except OSError:
        return []
    # BOM / UTF-16 files too. Bytes that do not decode become U+FFFD so the
    # lines around them are still checked (CK-16).
    text = decode_bytes(data)
    names: List[str] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        try:
            item = _parse_env_line(raw_line, line_no)
        except ValueError:
            # A line the importer cannot parse (dotted name, `KEY: v`, bad
            # quote or escape) may still hold a value (CK-16). Its candidate
            # is the text after the first `=` or `:`, or a lone token that
            # looks like a pasted key. Empty values and direnv words
            # (`use flake`, `source_up`) carry none.
            line = raw_line.strip()
            sep = re.search(r"[=:]", line)
            # ponytail: lone-token heuristic (>=16 chars with a digit); a short all-letter pasted value is missed.
            lone = len(line) >= 16 and not re.search(r"\s", line) and re.search(r"\d", line)
            cand = line[sep.end():] if sep else (line if lone else "")
            cand = cand.strip().strip("\"'")
            if len(cand) >= MIN_VALUE_LEN and not any(len(v) >= MIN_VALUE_LEN and v in cand for v in vault):
                names.append(f"line {line_no}")
            continue
        if item is None:
            continue
        key, value = item
        if len(value) < MIN_VALUE_LEN:
            continue
        # A value no guard masks (a path, a bare origin, a region, a short plain
        # word) is as exposed after the import as before it: demanding it only
        # filled the vault with settings. Oversized values are still demanded.
        if not is_scrubbable_secret(value) and len(value) <= _MAX_SCRUB_LEN:
            continue
        if value not in vault:
            names.append(key)
    return names


def main(argv: List[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    vault = vault_values()
    files: Dict[str, List[str]] = {}
    total = 0
    for arg in args:
        names = unprotected_entries(Path(arg), vault)
        if names:
            files[arg] = names
            total += len(names)
    print(json.dumps({"files": files, "total": total}))


_WORD = re.compile(r"[A-Za-z0-9_.~/-]+")


def local_text(command: str) -> str:
    """``command`` with every word the LOCAL shell won't touch blanked out.

    A path inside ``ssh host '<cmd>'`` (or another context-switching command's
    quoted payload) names a file on the other machine; resolving it against
    this machine's cwd denied commands that never read a local file. Uses the
    same ``is_remote_payload`` the policy engine judges remote payloads with.
    """
    try:
        from prismor.runtime.shell_context import is_remote_payload
    except Exception:
        return command
    out = list(command)
    for m in _WORD.finditer(command):
        if is_remote_payload(command, m.start(), m.end()):
            out[m.start():m.end()] = " " * (m.end() - m.start())
    # A heredoc body that nothing executes (`cat > notes.md <<EOF`) is text
    # being written, not a file being read. Kept when any part of the command
    # could run it (`python3 - <<EOF` opening the file reads it for real).
    from prismor.runtime.egress import _network_text
    return _drop_line_comments(_network_text("".join(out))[0])


# A whole-line comment with no shell operator in it. Only these are dropped:
# an interactive zsh without `interactivecomments` runs `#` as a command, so a
# trailing `cat # .env` really reads the file there, and `# x; cat .env` runs
# cat. A line of plain words after `#` runs nothing in any shell.
_LINE_COMMENT = re.compile(r"(?m)^[ \t]*#[^\n;&|<>$`()]*$")


def _drop_line_comments(command: str) -> str:
    """``command`` with its operator-free whole-line comments blanked. A `#`
    line inside a quoted string or a heredoc body is data, and is kept."""
    if "#" not in command:
        return command
    from prismor.runtime.shell_context import heredocs, quoted_spans
    keep = [(h.body_start, h.body_end) for h in heredocs(command)]
    flat = list(command)   # quotes are found with the bodies blanked: `# don't` in a body opens none
    for a, b in keep:
        flat[a:b] = " " * (b - a)
    keep += [(s, e) for s, e, *_ in quoted_spans("".join(flat), guess=True)]

    def blank(m):
        i = m.start() + m.group(0).index("#")
        return m.group(0) if any(a <= i <= b for a, b in keep) else " " * len(m.group(0))
    return _LINE_COMMENT.sub(blank, command)


_CMD_SEP = {"&&", "||", ";", "|", "&", "\n", "(", ")", "|&", ";;"}
UNKNOWN = "?"
_PUNCT = ";&|()<>\n"
_OPS_RE = re.compile(r"&&|\|\||\|&|;;|&>>|&>|>>|>\||>&|<<<|<<-|<<|<>|<&|[;&|()<>\n]")
# Words that may precede the command name of a simple command.
_PREFIX_WORDS = {"{", "}", "!", "if", "then", "else", "elif", "fi", "do", "done",
                 "while", "until", "time", "command", "builtin"}
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\[[^]]*\])?\+?=")
# `$IFS` / `${IFS}` / `${IFS:0:1}` expand to whitespace: `cat${IFS}.env`.
_IFS_RE = re.compile(r"\$\{IFS[^}]*\}|\$IFS(?![A-Za-z0-9_])")
# The fd number of a redirect (`2>&1`, `1>out`): bash reads it as part of the
# operator, shlex as a word, which made `docker build . 2>&1` look like context `2`.
_FD_RE = re.compile(r"(?:(?<=[\s;&|])|^)\d+(?=[<>])")


def _tokens(command: str):
    """Shell words and operators of ``command`` (quotes removed, so `"cat"`,
    `\\cat` and `c""at` are all `cat`; newlines kept as separators), or None
    when it does not lex (unbalanced quotes)."""
    import shlex
    from prismor.runtime.shell_context import join_lines
    command = join_lines(command, "")   # shlex drops the newline after `# note \\`
    try:
        lex = shlex.shlex(_FD_RE.sub("", _IFS_RE.sub(" ", winslash(command))), posix=True, punctuation_chars=_PUNCT)
        lex.whitespace = " \t\r"
        lex.whitespace_split = True
        lex.commenters = ""   # a comment swallowed the newline that ends it
        tokens = []
        for t in lex:
            # shlex glues adjacent punctuation (`);`, `)&&`, `2>&1`); split it
            # back into operators so a subshell's `)` is seen.
            if t and set(t) <= set(_PUNCT):
                tokens += _OPS_RE.findall(t)
            else:
                tokens.append(t)
        return tokens
    except ValueError:
        return None


# The lexer drops quotes, so what they decide is marked first, with characters
# no command holds: a `$`, backtick or glob the shell will not expand, a
# `$(...)` lifted out as its own command, a heredoc's opener and body.
_LIVE = "$`*?[{"
_INERT = "\ue000\ue001\ue002\ue003\ue004\ue005"
_MASK = str.maketrans(_LIVE, _INERT)
_UNMASK = str.maketrans(_INERT, _LIVE)
_UNMASK_GLOBS = str.maketrans(_INERT[2:], _LIVE[2:])
_SUB_RE = re.compile("\\$\ue010(\\d+)\ue011")
_DOC_RE = re.compile("\ue012(\\d+)\ue013")      # the word after `<<`
_BODY_RE = re.compile("\ue014(\\d+)\ue015")     # the body and its closing line
# A value that is unknown but cannot be an env file: `$(which x)`, `$PWD`.
_OPAQUE = "$\ue016"
_MARKS = re.compile("[\ue000-\ue017]")
_ARRAY_SEP = "\ue017"
_MAX_DEPTH = 6


class _Parsed:
    """One command: its words, the commands inside its `$(...)` with the
    variables they see, and its heredoc bodies."""

    def __init__(self, tokens, lexed, subs, docs):
        self.tokens = tokens        # variables resolved; what the rest judges
        self.lexed = lexed          # as written, for following `cd`
        self.subs = subs            # [(command, {variable: values})]
        self.docs = docs            # {marker: (body, the variables it sees, or None when quoted)}


def _lift(text: str):
    """``text`` with everything the shell takes as plain text marked inert and
    each `$(...)` replaced by a marker, plus the commands lifted out."""
    from prismor.runtime.shell_context import _substitution_end
    out: List[str] = []
    subs: List[str] = []
    i, n, double, last = 0, len(text), False, "\n"
    while i < n:
        ch, end = text[i], i + 1
        if ch == "\\" and end < n:
            end = i + 2
            piece = text[i + 1].translate(_MASK) if text[i + 1] in _LIVE else text[i:end]
        elif ch == "'" and not double:
            ansi = last == "$"
            while end < n and text[end] != "'":
                end += 2 if ansi and text[end] == "\\" else 1
            if end >= n:
                return None, subs      # an open quote: the caller's fallback decides
            end += 1
            body = text[i + 1:end - 1].translate(_MASK)
            piece = "'" + (body.replace("\\'", "\ue001") if ansi else body) + "'"
        elif ch == "`" or text.startswith("$(", i):
            end = _substitution_end(text, i)
            body = text[i + (1 if ch == "`" else 2):end - 1]
            if body[:1] == "(" and body[-1:] == ")" and "$(" not in body and "`" not in body:
                piece = "0"            # `$((n + 1))` is a number
            else:
                subs.append(body.replace("\\`", "`").replace("\\$", "$") if ch == "`" else body)
                piece = f"$\ue010{len(subs) - 1}\ue011"
        elif ch == "#" and not double and (last.isspace() or last in ";&|()"):
            # A comment in bash. zsh may run it (`cat # .env`), so its words stay,
            # but `# don't` opens no quote.
            end = text.find("\n", i)
            end = n if end < 0 else end
            piece = re.sub("['\"\\\\]", " ", text[i:end])
        else:
            end = i + 1
            double ^= ch == '"'
            piece = ch.translate(_MASK) if double and ch in "*?[" else ch
        out.append(piece)
        last = text[end - 1]
        i = end
    return "".join(out), subs


# Programs that take a quoted `*` as that character. Any other may expand it
# itself (`find -name '*.env'`, a git pathspec), so it stays a glob for them.
_LITERAL_GLOBS = {"grep", "egrep", "fgrep", "rg", "ag", "echo", "printf", "sed", "awk", "jq", "gh",
                  "cat", "head", "tail", "cut", "tr", "sort", "uniq", "wc", "prismor", "case"}


def _parse(command: str, known: Dict[str, List[str]] | None = None) -> "_Parsed | None":
    """``command`` as words, or None when it does not lex."""
    from prismor.runtime.shell_context import heredocs, join_lines
    command = join_lines(_MARKS.sub("", command), "")
    raw: List[str] = []              # original text of every heredoc marker
    docs, parts, pos = {}, [], 0
    for h in heredocs(command):
        k = len(raw) // 2
        raw += [command[h.start:h.op_end], command[h.body_start:h.end]]
        docs[k] = (command[h.body_start:h.body_end], {} if h.expands else None)
        parts += [command[pos:h.start], f"<< \ue012{k}\ue013", command[h.op_end:h.body_start], f"\ue014{k}\ue015"]
        pos = h.end
    text, subs = _lift("".join(parts) + command[pos:])

    def restore(t: str) -> str:
        t = re.sub("<< " + _DOC_RE.pattern, lambda m: raw[2 * int(m[1])], t)
        return _BODY_RE.sub(lambda m: raw[2 * int(m[1]) + 1], _DOC_RE.sub(lambda m: raw[2 * int(m[1])], t))
    subs = [restore(x) for x in subs]
    tokens = _tokens(text) if text is not None else None
    if tokens is None:
        return None
    out: List[str] = []
    for t in tokens:
        if _BODY_RE.fullmatch(t):
            continue
        # `<<` inside a quoted string is that string's text, not a heredoc.
        out.append(t if _DOC_RE.fullmatch(t) and out[-1:] == ["<<"] else restore(t))
    lexed = _join_arrays(_drop_exclusions(out))
    # A shell run on quoted text expands it after all: `sh -c 'cat $F'`.
    start = 0
    for i in range(len(lexed) + 1):
        if i == len(lexed) or lexed[i] in _CMD_SEP and lexed[i] not in ("|", "|&"):
            words = lexed[start:i]
            if any(os.path.basename(w) in _RUNNERS for w in words):
                lexed[start:i] = [w.translate(_UNMASK) for w in words]
            start = i + 1
    start = 0
    for i in range(len(lexed) + 1):
        if i == len(lexed) or lexed[i] in _CMD_SEP:
            if _cmd_name(lexed[start:i])[1] not in _LITERAL_GLOBS:
                lexed[start:i] = [w.translate(_UNMASK_GLOBS) for w in lexed[start:i]]
            start = i + 1
    envs = [dict(known or {}) for _ in subs]
    return _Parsed(_resolve_vars(lexed, subs, envs, known, docs), lexed, list(zip(subs, envs)), docs)


def _join_arrays(tokens: List[str]) -> List[str]:
    """`A=(x y)` as one assignment word, so its items are not a subshell."""
    out: List[str] = []
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t.endswith("=") and _ASSIGN_RE.fullmatch(t) and tokens[i + 1:i + 2] == ["("] and ")" in tokens[i + 2:]:
            end = tokens.index(")", i + 2)
            items = [w for w in tokens[i + 2:end] if w != "\n"]
            if not any(w in _CMD_SEP for w in items):
                out.append(t + _ARRAY_SEP + _ARRAY_SEP.join(items))
                i = end + 1
                continue
        out.append(t)
        i += 1
    return out


# Commands that print a program's path, an id, a count or a date: never the
# name of an env file. Those in _PATH_ECHO print back the path they are given.
_NAMELESS = {"which", "mktemp", "date", "uname", "whoami", "id", "hostname", "nproc", "seq", "uuidgen",
             "pgrep", "kpsewhich", "true"}
_PATH_ECHO = {"readlink", "realpath", "dirname", "basename", "wc", "echo"}
_NAMELESS_GIT = {"rev-parse", "merge-base", "describe", "rev-list", "symbolic-ref"}
_LINE_FILTERS = {"head", "tail", "sort", "uniq"}
_ENV_SAMPLES = (".env", ".envrc", ".env.local", "prod.env")


def _may_match_env(glob: str) -> bool:
    import fnmatch
    base = glob.translate(_UNMASK).rpartition("/")[2]
    return not base or any(fnmatch.fnmatchcase(n, base) for n in _ENV_SAMPLES)


def _nameless(command: str, known: Dict[str, List[str]]) -> bool:
    """True when what ``command`` prints cannot be the name of an env file."""
    return _nameless_cached(command, tuple((k, tuple(v)) for k, v in known.items()))


@functools.lru_cache(maxsize=256)   # each level of a nested `$(...)` asks again
def _nameless_cached(command: str, known: tuple) -> bool:
    if command.count("$(") + command.count("`") // 2 > _MAX_DEPTH:
        return False
    p = _parse(command, {k: list(v) for k, v in known})
    if p is None or p.docs or any(t in _CMD_SEP and t not in ("|", "||") for t in p.tokens):
        return False
    first = True
    for seg in _segments(p.tokens):
        words = seg["words"]
        k, name = _cmd_name(words)
        args = [w for w in words[k + 1:] if not w.startswith("-")]
        if any(_ASSIGN_RE.match(w) for w in words[:k]) or seg["redir_in"]:
            return False
        if not first and seg.get("after") == "|":
            if name in _LINE_FILTERS or (name == "sed" and words[k + 1:k + 2] == ["-n"]
                                         and len(args) == 1 and re.fullmatch(r"[\d,$\ue000]+p", args[0])):
                continue
            return False
        first = False
        # `dirname .env/x` and `basename .env.example .example` both print `.env`.
        fixed = not any("\\" in w or not _unnamed(w) or any(map(is_env_basename, w.split("/"))) for w in args) \
            and (name != "basename" or len(words) == k + 2)
        if name in _NAMELESS and (fixed or name == "which") or words[max(k - 1, 0):k + 1] == ["command", "-v"]:
            continue
        if fixed and (name in _PATH_ECHO or name == "git" and _git_sub(args) in _NAMELESS_GIT):
            continue
        if name == "find":
            pats = [words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-name", "-iname")]
            if pats and not any(_may_match_env(x) for x in pats) \
                    and not any(w in ("-o", "-or", "!", "-not", ",") or w.startswith(("-exec", "-ok", "-print", "-fprint"))
                                and w != "-print" for w in words):
                continue
        if name == "ls" and args and not any(re.match(r"-\w*[aAfR]|--", w) for w in words) and all(re.search(r"\.\w+$", w) and not _may_match_env(w) for w in args):
            continue
        if fixed and name in _GREPPERS and any(re.fullmatch(r"-\w*l\w*|--files-with-matches", w) for w in words[k + 1:]):
            globs = _include_globs(words)
            if globs and not any(_may_match_env(x) for x in globs):
                continue
        return False
    return not first


def _git_sub(args: List[str]) -> str:
    # `git -C dir rev-parse`: the word after a value flag is its value.
    return next((a for a in args if a in _NAMELESS_GIT), "")


# Tools that skip what an exclusion argument names: `tar --exclude=.env`,
# `rsync --exclude .env`, `git stash push -- . ':!.env'`. Only these: any other
# program may read the file it is handed under that flag.
_EXCLUDERS = {"git", "tar", "gtar", "bsdtar", "rsync", "grep", "egrep", "fgrep", "du", "diff"}
_PATHSPEC_EXCLUDE = re.compile(r"^:(?:[!^]|\([^)]*\bexclude\b[^)]*\))")


def _read_tokens(command: str):
    """The words of ``command`` with variables resolved, for the question "which
    env files does this read or send?", or None when it does not lex."""
    p = _parse(command)
    return None if p is None else p.tokens


def _drop_exclusions(tokens: List[str]) -> List[str]:
    """``tokens`` without the exclusion arguments of ``_EXCLUDERS``. The publish
    gate keeps them: it hands them back to git (`git add --dry-run . ':!.env'`)."""
    out, name, skip = [], "", False
    for t in tokens:
        op = bool(t) and set(t) <= set(_PUNCT)
        if t in _CMD_SEP:
            name, skip = "", False
        elif skip and not op:
            skip = False
            continue
        elif not name and not op and not (t in _PREFIX_WORDS or _ASSIGN_RE.match(t)):
            name = os.path.basename(t)
        elif name in _EXCLUDERS:
            if t == "--exclude":
                skip = True
                continue
            if t.startswith("--exclude=") or (name == "git" and _PATHSPEC_EXCLUDE.match(t)):
                continue
        out.append(t)
    return out


# Commands that set a variable named in their arguments, and commands that run
# text which may set any variable.
_VAR_SETTERS = {"read", "mapfile", "readarray", "getopts", "printf", "declare", "typeset", "local",
                "export", "let", "unset", "env"}
_VAR_RUNNERS = {"eval", "source", "."}
# `$F`, `${F}`, zsh's `${=F}`, an array's `${F[@]}`.
_VAR_REF = re.compile(r"\$\{[=~]?([A-Za-z_][A-Za-z0-9_]*)(?:\[[@*]\])?\}|\$([A-Za-z_][A-Za-z0-9_]*)")
# A directory, a number or a name the shell sets itself; never a file.
_SHELL_VARS = {"PWD", "OLDPWD", "HOME", "SECONDS", "RANDOM", "PPID", "UID", "EUID", "USER", "LINENO", "HOSTNAME"}
_NUMBER_REF = re.compile(r"\$(?:[$?#!]|\{#[A-Za-z_][A-Za-z0-9_]*(?:\[[@*]\])?\})")
_ARG_REF = re.compile(r"\$(?:[0-9@*]|\{[0-9@*]\}|\{[0-9]:?-([^{}$`]*)\})")
# Part of a value (`${F##*/}`, `${sha:0:8}`): safe when all of it is.
_PART_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::[0-9: -]+|[#%][^{}$`]*)\}")


def _unnamed(word: str) -> bool:
    """The last path part of ``word``, and of each item in it, is fixed text or opaque."""
    return all("$" not in b.replace(_OPAQUE, "") and "`" not in b
               for b in (w.rpartition("/")[2] for w in re.split(r"[\s" + _ARRAY_SEP + "]", word)))
_VAR_DEFAULT = re.compile(r"\$\{[A-Za-z_][A-Za-z0-9_]*:?[=?]")
_VAR_MAX_WORDS = 64


def _resolve_vars(tokens: List[str], subs: List[str] = (), envs: List[dict] = (),
                  given: Dict[str, List[str]] | None = None, docs: Dict[int, tuple] | None = None) -> List[str]:
    """``tokens`` with `$NAME` / `${NAME}` replaced by the fixed text the same
    command gives NAME: `F=/tmp/out.txt; grep x $F | head` reads out.txt, not
    "any file, so maybe .env". A `for NAME in a b c` variable becomes one word
    per item, an array one word per element.

    A name is replaced only when the command alone fixes its value: every
    assignment to it is a standalone, unconditional one (not `F=x cmd`, not in a
    subshell, pipeline, background job, `if` or loop body, not after `&&`/`||`),
    every assigned value is fixed text or the output of a `_nameless` command,
    and the use comes after the first of them. A `for` inside a loop counts up
    to its own `done`. Anything else leaves the word as it was, so it is still
    treated as able to name an env file. `eval`, `source`, `((` and `${F:=x}`
    switch this off for the whole command.

    ``given`` holds the values a `$(...)` inherits; ``envs[n]`` and ``docs`` are
    filled with those the n-th substitution and each unquoted heredoc see."""
    if not docs and not any("$" in t for t in tokens):
        return tokens
    if any(_VAR_DEFAULT.search(t) for t in tokens) or any(a == b == "(" for a, b in zip(tokens, tokens[1:])):
        return tokens
    cmds, cur, start = [], [], 0          # (words, index of first token, separator before, separator after)
    before = ""
    for i, t in enumerate(tokens + [""]):
        if t in _CMD_SEP or i == len(tokens):
            cmds.append((cur, start, before, t))
            cur, start, before = [], i + 1, t
        else:
            cur.append(t)
    defs: Dict[str, List[str]] = {}
    first: Dict[str, int] = {}
    until: Dict[str, int] = {}            # a nested loop's variable: known up to its `done`
    bad: Set[str] = set()
    calls: List[str] = []                 # words that become `$1`, `$2`, ...
    funcs = {tokens[i] for i in range(len(tokens) - 2) if tokens[i + 1] == "(" and tokens[i + 2] == ")"}
    funcs |= {tokens[i + 1] for i, t in enumerate(tokens[:-1]) if t == "function"}
    loops: List[str] = []
    paren = ctrl = 0
    for var, values in (given or {}).items():
        defs[var], first[var] = list(values), -1
    for words, at, sep_before, sep_after in cmds:
        if sep_before == "(":
            paren += 1
        elif sep_before == ")":
            paren = max(paren - 1, 0)
        k, name = _cmd_name(words)
        lead = words[:k]
        ctrl -= sum(w in ("fi", "done", "esac") for w in lead)
        for w in lead:
            if w == "done" and loops:
                var = loops.pop()
                if var:
                    until[var] = at
        # `{ F=x; }` and `! F=x` are left out too: any keyword before the assignment.
        plain = (paren == 0 and ctrl <= 0 and sep_before in ("", ";", "\n")
                 and sep_after in ("", ";", "\n", "&&", "||") and not any(w in _PREFIX_WORDS for w in lead))
        ctrl += sum(w in ("if", "while", "until") for w in lead) + (name in ("for", "case", "select"))
        loops += ["" for w in lead if w in ("while", "until")]
        if name in ("fi", "done", "esac"):
            ctrl -= 1
        assigns = [w for w in lead if _ASSIGN_RE.match(w)]
        if name in _VAR_RUNNERS or os.path.basename(name) in ("eval", "source"):
            return tokens
        if name in ("for", "select"):
            var = words[k + 1] if len(words) > k + 1 else ""
            items = words[k + 3:] if words[k + 2:k + 3] == ["in"] else []
            nested = not plain and var not in defs and var not in bad
            loops.append(var if nested else "")
            if name == "for" and items and (plain or nested):
                if not plain:
                    until[var] = len(tokens)
                defs.setdefault(var, []).extend(items)
                first.setdefault(var, at + len(words))
            else:
                bad.add(var)
        elif name in _VAR_SETTERS:
            bad.update(w.split("=", 1)[0].rstrip("+") for w in words[k + 1:] if not w.startswith("-"))
        elif name in funcs or name == "set":
            calls += words[k + 1:]
        elif name in _RUNNERS:
            calls.append("$")             # a script's arguments are not in view
        for w in assigns:
            var, _, value = w.partition("=")
            if not name and plain and var not in until and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", var):
                defs.setdefault(var, []).extend(value[1:].split(_ARRAY_SEP) if value[:1] == _ARRAY_SEP else [value])
                first.setdefault(var, at + len(words))
            else:   # `F=x cmd` sets it for cmd only; `F+=x`, `a[i]=x`, a conditional one: unknown
                bad.add(re.split(r"[\[+=]", var, maxsplit=1)[0])
    known: Dict[str, List[str]] = {}

    def seen(upto: int) -> Dict[str, List[str]]:
        return {v: vals for v, vals in known.items() if first[v] < upto <= until.get(v, len(tokens))}

    def expand(word: str, upto: int) -> List[str] | None:
        """Every text ``word`` can be, or None if it can be too many."""
        have = seen(upto)

        def lifted(m):
            n = int(m[1])
            if n >= len(subs):
                return m[0]
            envs[n].update(have)
            # `which(){ echo .env; }`: a name this command redefines prints anything.
            own = "alias" in tokens or funcs & set(re.findall(r"[\w.-]+", subs[n]))
            return _OPAQUE if not own and _nameless(subs[n], have) else m[0]
        word = _NUMBER_REF.sub(_OPAQUE, _SUB_RE.sub(lifted, word))
        out = [word]
        for var in dict.fromkeys(m.group(1) or m.group(2) for m in _VAR_REF.finditer(word)):
            if var in _SHELL_VARS and var not in defs and var not in bad:
                values = [_OPAQUE]
            elif var in have:
                values = have[var]
            else:
                continue
            # By match, not by text: `$F` must not rewrite the start of `$FOO`.
            out = [_VAR_REF.sub(lambda m, v=v: v if (m.group(1) or m.group(2)) == var else m.group(0), w)
                   for w in out for v in values]
            if len(out) > _VAR_MAX_WORDS:
                return None
        return [_PART_REF.sub(lambda m: _OPAQUE if set(have.get(m[1], ["x"])) == {_OPAQUE} else m[0], w) for w in out]

    for var in sorted((v for v in defs if v not in bad), key=lambda v: first[v]):
        values: List[str] = []
        for value in defs[var]:
            # The shell expands a glob it kept quoted once `$F` is used bare.
            got = expand(value.translate(_UNMASK_GLOBS), first[var])
            if got is None or not all(_unnamed(v) for v in got):
                values = []
                break
            values += got
        if values:
            known[var] = list(dict.fromkeys(values))
    # `$1` is a word of a call in this command, and is judged there, unless one
    # of those words is itself unknown.
    calls_known = all(_ARG_REF.fullmatch(w) or _unnamed(w)
                      for c in calls for w in (expand(c, len(tokens)) or ["$"]))
    out: List[str] = []
    for i, t in enumerate(tokens):
        m = _DOC_RE.fullmatch(t)
        if m and docs and docs[int(m[1])][1] is not None:
            docs[int(m[1])][1].update(seen(i))
        got = expand(t, i) if "$" in t else None
        for w in got or [t]:
            m = _ARG_REF.fullmatch(w.rpartition("/")[2]) if calls_known else None
            if m and not is_env_basename(m[1] or ""):
                w = w[:len(w) - len(m[0])] + _OPAQUE
            out.append(w)
    return out


def is_env_basename(path: str) -> bool:
    """The Python twin of env-guard.sh's ``_is_env_basename``."""
    b = os.path.basename(path).lower()
    if any(x in b for x in ("example", "sample", "template", "dist")):
        return False
    return b in (".env", ".envrc") or b.startswith(".env.") or b.endswith(".env") or ".env." in b


def _cd_target(arg: str | None, cur: str, prev: str) -> str:
    """Where ``cd arg`` lands from ``cur``, or UNKNOWN if it can't be known statically."""
    if arg is None:
        return os.path.expanduser("~")
    if arg == "-":
        return prev
    target = os.path.expandvars(os.path.expanduser(arg)).translate(_UNMASK)
    if "$" in target or "`" in target:
        return UNKNOWN
    if cur == UNKNOWN and not os.path.isabs(target):
        return UNKNOWN
    return os.path.normpath(os.path.join(cur, target))


def word_dirs(command: str, cwd: str) -> List[tuple]:
    """``(word, dir, seg)`` for every word of ``command``: the directory the
    shell is in when that word runs, following ``cd``/``pushd``/``popd``
    (subshells and pipeline stages don't leak), and the number of the simple
    command it belongs to. ``dir`` is UNKNOWN after a ``cd`` whose target is a
    variable or command substitution.

    Unparseable input (unbalanced quotes) falls back to the session cwd for
    every word, which is the old behaviour, with ``seg`` -1 (no segments).
    """
    parsed = _parse(command)
    return _word_dirs(command, cwd, parsed.lexed if parsed else None)


def _word_dirs(command: str, cwd: str, tokens: List[str] | None) -> List[tuple]:
    if tokens is None:
        return [(w, cwd, -1) for w in command.split()]

    out: List[tuple] = []
    cur, prev, stack, dstack = cwd, cwd, [], []
    at_start = True
    seg = 0
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in _CMD_SEP:
            seg += 1
            if tok == "(":
                stack.append((cur, prev))
            elif tok == ")" and stack:
                cur, prev = stack.pop()
            at_start = True
            i += 1
            continue
        out.append((tok, cur, seg))
        # `{ cd x; }`, `if cd x`, `command cd x`, `X=1 cd x` all change dir.
        if at_start and (tok in _PREFIX_WORDS or _ASSIGN_RE.match(tok)):
            i += 1
            continue
        if at_start and tok in ("cd", "pushd", "popd"):
            args, j = [], i + 1
            while j < len(tokens) and tokens[j] not in _CMD_SEP:
                out.append((tokens[j], cur, seg))
                args.append(tokens[j])
                j += 1
            ends = tokens[j] if j < len(tokens) else ""
            if ends not in ("|", "&", "|&"):  # a pipeline stage or background job runs in a subshell
                args = [a for a in args if a not in ("-L", "-P", "-e", "-@", "--")]
                if tok == "popd":
                    new = dstack.pop() if dstack else cur
                else:
                    new = _cd_target(args[0] if args else None, cur, prev)
                    if tok == "pushd":
                        dstack.append(cur)
                prev, cur = cur, new
            i = j
            continue
        at_start = False
        i += 1
    return out


_GREPPERS = {"grep", "egrep", "fgrep", "rg", "ag", "ack"}
# Flags of the grep family that take the next word as their value.
_GREP_VALUE_FLAGS = {"-A", "-B", "-C", "-m", "-g", "-t", "-T", "--glob", "--include",
                     "--exclude", "--type", "--max-count", "--context"}


def _grep_pattern_words(segs: Dict[int, List[str]]) -> set:
    """``(seg, word)`` for the search pattern of each grep-family command.

    `grep -rn '<pattern>' src/` searches src/ for that text; it does not open a
    file named like the pattern. A pattern given with -e/--regexp is that
    flag's value, and -f/--file names a real file, so it is never skipped.
    """
    out = set()
    for seg, ws in segs.items():
        if seg < 0 or not ws:
            continue
        name = os.path.basename(ws[0])
        args = ws[1:]
        if name == "git":
            if not args or args[0] != "grep":
                continue
            args = args[1:]
        elif name not in _GREPPERS:
            continue
        i = 0
        while i < len(args):
            a = args[i]
            if a in ("-e", "--regexp"):
                if i + 1 < len(args):
                    out.add((seg, args[i + 1]))
                break
            if a in ("-f", "--file"):
                break
            m = re.match(r"-(?!-)[A-Za-z]*?([ef])(.*)", a, re.S)
            if m and m[1] == "e" and not m[2] and i + 1 < len(args):   # `-ie PATTERN`
                out.add((seg, args[i + 1]))
            if m or a.startswith(("--regexp=", "--file=")):   # `-ex`, `-fpats`: every other word is a file
                break
            if a.startswith("-"):
                i += 2 if a in _GREP_VALUE_FLAGS else 1
                continue
            out.add((seg, a))
            break
    return out


# ── which env files a Bash command READS ────────────────────────────────────
# Deny-by-default: any command that names an env file reads it, except these,
# which only look at its name or metadata, or write it. A reader list (`cat`,
# `sed`, ...) was bypassed by every reader it didn't list (`jq`, `dd`, `.`,
# `bash -x`) and by spelling a listed one differently (`"cat"`, `\cat`).
_SAFE_CMDS = {"ls", "stat", "test", "[", "[[", "touch", "rm", "rmdir", "chmod", "chown",
              "echo", "printf", "wc", "file", "mkdir", "du", "realpath", "readlink",
              "basename", "dirname", "tee", "true", "false", ":", "exit", "cd", "pushd",
              "popd", "which"}   # not `type`: cmd's `type .env` prints the file
_SAFE_GIT = {"add", "rm", "check-ignore", "ls-files", "status"}
_PRESENCE_RE = re.compile(r"^(-[A-Za-z]*[qclL][A-Za-z]*|--(quiet|silent|count|files-with-matches|files-without-match))$")
# These run text they are fed: an env path a "safe" command prints into them
# (`echo .env | xargs cat`) is read after all.
_RUNNERS = {"xargs", "parallel", "sh", "bash", "zsh", "dash", "ksh", "fish", "eval", "source", "."}
_EXPANSION_RE = re.compile("\\$\ue010\\d+\ue011|\\$\ue016|" r"\$\{[^}]*\}|\$\([^)]*\)?|\$[A-Za-z0-9_@*#?!$-]*|`[^`]*`?")
_WRITE_REDIRS = {">", ">>", ">|", "&>", "&>>", ">&"}
# A word that is only variables (`$q`, `${q}`, `"$@"`, the lone `$` left of a
# split `$(`): no literal text in it says it names a file.
_BARE_VAR_RE = re.compile("(?:\\$(?:\ue010\\d+\ue011|" r"\{[=~]?[A-Za-z0-9_]*(?:\[[@*]\]|[@*])?\}|[A-Za-z0-9_@*#?!-]*))+")
# ...so it counts as naming an env file only beside a word that reads or sends
# one. `gh search code "$q"` and `curl "$url"` do not.
# ponytail: a runtime value handed to a reader not listed here gets past this,
# as `curl -d @$F` already did; that needs the sandbox layer.
_BARE_READERS = _RUNNERS - {"."} | {
    "cat", "head", "tail", "less", "more", "bat", "nl", "wc", "sort", "uniq", "cut",
    "grep", "egrep", "fgrep", "rg", "sed", "awk", "jq", "dd", "base64", "xxd", "od",
    "strings", "rev", "cp", "mv", "scp", "rsync", "-T", "--upload-file"}


def _reads_bare(words: List[str]) -> bool:
    # Any word, not just the command name: `sudo cat $F`, `timeout 5 cat $F`.
    # `.` only as the command: elsewhere it is a directory.
    return _cmd_name(words)[1] == "." or any(
        os.path.basename(w) in _BARE_READERS or os.path.basename(w).startswith("python") for w in words)


def _segments(tokens: List[str]) -> List[Dict]:
    segs, cur = [], {"words": [], "redir_in": [], "skip": set()}
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t in _CMD_SEP:
            segs.append(cur)
            cur = {"words": [], "redir_in": [], "skip": set(), "after": t}
        elif t in _WRITE_REDIRS or t in ("<<", "<<-", "<<<", "<&"):
            i += 1   # write target, heredoc delimiter, here-string, fd: not a read
        elif t in ("<", "<>"):
            if i + 1 < len(tokens) and tokens[i + 1] not in _CMD_SEP:
                cur["redir_in"].append(tokens[i + 1])
            i += 1
        else:
            cur["words"].append(t)
        i += 1
    segs.append(cur)
    return segs


def _cmd_name(words: List[str]):
    """(index of the command name, name) after keywords and assignments."""
    for k, w in enumerate(words):
        if w in _PREFIX_WORDS or _ASSIGN_RE.match(w):
            continue
        return k, os.path.basename(w)
    return len(words), ""


def _is_safe(words: List[str], k: int, name: str) -> bool:
    args = words[k + 1:]
    if name in _SAFE_CMDS:
        return True
    if name == "git":
        return bool(args) and args[0] in _SAFE_GIT
    if name == "find":
        return not any(a.startswith(("-exec", "-ok", "-fprint", "-fls")) for a in args)
    if name in _GREPPERS:
        return any(_PRESENCE_RE.match(a) for a in args)
    if name == "prismor":
        # The ingestion path prints names and byte counts only; not when it
        # carries a substitution, which runs its own reader.
        return bool(args) and args[0] in ("cloak", "query") and not any("$" in w or "`" in w for w in words)
    return False


def _env_files_in(d: str) -> List[str]:
    try:
        return [n for n in os.listdir(d) if is_env_basename(n) and os.path.isfile(os.path.join(d, n))]
    except OSError:
        return []


def _pattern_hits(word: str, d: str, out: List[str], bare: bool) -> None:
    """Env files a word with a glob or an expansion could name."""
    import fnmatch
    head, _, base = word.rpartition("/")
    # Whitespace in a word comes from quotes: an awk program (`{print $2,$9}`),
    # a commit title, an SQL string. Those are text, not a glob over file names.
    # A command substitution is not text: `"$(cat $F)"` runs.
    if re.search(r"\s", base) and "$(" not in word and "`" not in word:
        return
    if not base.replace(_OPAQUE, ""):   # `$(which x)`, `$PWD`: unknown, but no env file
        return
    # A bare variable becomes `*`, which matches every env file (#1052).
    if not bare and _BARE_VAR_RE.fullmatch(base):
        return
    dynamic = "$" in base or "`" in base
    pat = _EXPANSION_RE.sub("*", base)
    pat = re.sub(r"\{[^}]*,[^}]*\}", "*", pat)
    if "$" in head or "`" in head:
        if is_env_basename(pat.replace("*", "")) and "*" not in pat:
            out.append(UNKNOWN + word)
        return
    if head:
        head = os.path.expanduser(native_path(head))
        d = head if os.path.isabs(head) else os.path.join(d, head)
    elif d == UNKNOWN:
        return
    if any(c in d for c in "*?["):   # `proj*/.env`: every directory the glob names
        import glob
        dirs = [x for x in glob.glob(d)[:200] if os.path.isdir(x)]
    else:
        dirs = [d]
    for d in dirs:
        for n in _env_files_in(d):
            # A variable may hold a dotfile name; a bare glob `*` skips dotfiles.
            if fnmatch.fnmatchcase(n, pat) and (dynamic or not n.startswith(".") or pat.startswith(".")):
                out.append(os.path.join(d, n))


# `process.env.NAME` in a script is a variable, not a file.
_JS_ENV = re.compile(r"(?:process|import\.meta|Bun)\.env\.[A-Za-z_]\w*$")


def _word_hits(word: str, d: str, out: List[str], *, dynamic: bool, bare: bool = True) -> None:
    toks = [m.group(0) for m in _WORD.finditer(word)]
    if _win() or " " in word:   # `"C:/my dir/.env"`: a quoted path is one word, not several
        toks.insert(0, word)
    for tok in toks:
        tok = native_path(tok)
        path = os.path.expanduser(tok)
        if not os.path.isabs(path):
            if d == UNKNOWN:
                if is_env_basename(tok) and not _JS_ENV.match(tok):
                    out.append(UNKNOWN + tok)
                continue
            path = os.path.join(d, path)
        if os.path.lexists(path):
            real = os.path.realpath(path)   # a symlink to .env reads .env
            if os.path.isfile(real) and (is_env_basename(path) or is_env_basename(real)):
                out.append(real)
    if dynamic and ("$" in word or "`" in word or any(c in word for c in "*?[{")):
        _pattern_hits(word, d, out, bare)


# Flags whose value `gh` and `git` publish as typed: a title or message that
# mentions .env opens nothing (a `$(cat .env)` in it is judged on its own).
_TEXT_FLAGS = {"gh": {"--title", "-t", "--body", "-b", "--comment", "-c", "--notes", "-n"},
               "git commit": {"-m", "-am", "--message"}, "git tag": {"-m", "--message"}}


def _data_words(words: List[str]) -> Set[int]:
    """Positions of the words a command takes as text: a grep pattern, a `gh` title."""
    k, name = _cmd_name(words)
    out: Set[int] = set()
    if name in _GREPPERS or name == "git" and words[k + 1:k + 2] == ["grep"]:
        # The first word equal to the pattern: `grep .env .env` reads the second.
        out = {words.index(w, k + 1) for _, w in _grep_pattern_words({0: words[k:]})}
    flags = _TEXT_FLAGS.get(f"git {words[k + 1]}" if name == "git" and len(words) > k + 1 else name, set())
    for i in range(k + 1, len(words)):
        if words[i - 1] in flags or words[i].startswith("--") and words[i].partition("=")[0] in flags:
            out.add(i)
    return out


def _recursive(name: str, words: List[str]) -> bool:
    if name in ("rg", "ag"):   # recursive, but skip dotfiles unless told not to
        return any(w in ("--hidden", "-uu", "-uuu", "-.") for w in words)
    return any(w in ("--recursive", "--dereference-recursive") or
               (w.startswith("-") and not w.startswith("--") and ("r" in w or "R" in w)) for w in words)


def _include_globs(words: List[str]) -> List[str]:
    """Every `--include=GLOB` / `--include GLOB` of a grep command: `grep -r
    KEY . --include='*.py'` can't print a dotenv file's lines."""
    out = []
    for i, w in enumerate(words):
        if w.startswith("--include="):
            out.append(w[len("--include="):].translate(_UNMASK))
        elif w == "--include" and i + 1 < len(words):
            out.append(words[i + 1].translate(_UNMASK))
    return out


def _pipeline(tokens: List[str], at: int) -> List[str]:
    """The words of the pipeline that position ``at`` is in."""
    ends = [i for i, t in enumerate(tokens) if t in _CMD_SEP and t not in ("|", "|&")]
    return tokens[max((i for i in ends if i < at), default=-1) + 1:min((i for i in ends if i > at), default=len(tokens))]


def _shell_reads_body(tokens: List[str], at: int) -> bool:
    """The heredoc opened at ``at`` is a script for a shell in its pipeline."""
    return any(os.path.basename(w) in _RUNNERS - {"."} for w in _pipeline(tokens, at))


def _bodies(p: "_Parsed"):
    """``(position of <<, body, variables)`` of each heredoc; the variables are
    None when its delimiter is quoted, so the shell expands nothing in it."""
    for i, t in enumerate(p.lexed[:-1]):
        m = _DOC_RE.fullmatch(p.lexed[i + 1]) if t in ("<<", "<<-") else None
        if m:
            yield (i, *p.docs[int(m[1])])


def _body_subs(body: str) -> List[str]:
    from prismor.runtime.shell_context import command_substitution_spans
    return [body[a + (1 if body[a] == "`" else 2):b - 1] for a, b in command_substitution_spans(body)]


def _opened(body: str, have: Dict[str, List[str]] | None) -> List[str]:
    """Path literals the script ``body`` opens. A `$` or backtick in it is the
    script's own text when the heredoc's delimiter is quoted."""
    found = _OPENED.findall(body)
    if have is None:
        return [w.translate(str.maketrans("$`", _INERT[:2])) for w in found]
    out: List[str] = []
    for w in found:
        words = [w]
        for var in dict.fromkeys(m.group(1) or m.group(2) for m in _VAR_REF.finditer(w)):
            words = [_VAR_REF.sub(lambda m, v=v: v if (m.group(1) or m.group(2)) == var else m.group(0), x)
                     for x in words for v in have.get(var, [f"${{{var}}}"])]
            if len(words) > _VAR_MAX_WORDS:
                words = [w]    # too many to list: left as a variable, which may be the file
                break
        out += words
    return out


def _piped_python(segs: List[Dict]) -> Set[int]:
    """The segments in a pipeline that has python in it."""
    out: Set[int] = set()
    start = 0
    for i in range(1, len(segs) + 1):
        if i == len(segs) or segs[i].get("after") not in ("|", "|&"):
            if any(_cmd_name(s["words"])[1].startswith("python") for s in segs[start:i]):
                out.update(range(start, i))
            start = i
    return out


def env_reads(command: str, cwd: str, known: Dict[str, List[str]] | None = None, depth: int = 0) -> List[str]:
    """Env files ``command`` would read, or ``?<word>`` for one whose directory
    can't be known before it runs (fail closed). Writes (`>> .env`), metadata
    commands (`ls`, `stat`, `test -f`), presence checks (`grep -q`) and the
    ``prismor cloak`` ingestion path don't count; anything else that names an
    env file does, however the command name is spelled or quoted. A `$(...)`
    and a heredoc a shell runs are commands of their own."""
    parsed = _parse(command, known) if depth < _MAX_DEPTH else None
    out: List[str] = []
    if parsed is None:   # unbalanced quotes: every word, against cwd
        for w in command.split():
            _word_hits(w, cwd, out, dynamic=True)
        return list(dict.fromkeys(out))
    # The directory each segment runs in comes from word_dirs' cd tracking.
    dirs: Dict[int, str] = {}
    for _, d, seg in _word_dirs(command, cwd, parsed.lexed):
        dirs.setdefault(seg, d)
    segs = _segments(parsed.tokens)
    names = [_cmd_name(s["words"]) for s in segs]
    runner = any(n in _RUNNERS or n.startswith("python") for _, n in names)
    shell = any(n in _RUNNERS for _, n in names)
    piped = _piped_python(segs)
    for idx, (s, (k, name)) in enumerate(zip(segs, names)):
        d = dirs.get(idx, cwd)
        safe = not runner and _is_safe(s["words"], k, name)
        data = _data_words(s["words"])
        for j, w in enumerate(s["words"]):
            if name in ("cd", "pushd", "popd") and j > k:
                continue
            # A substitution a shell will run (`sh -c '... $(cat $F)'`) is still in the word.
            if "$(" in w or "`" in w:
                _word_hits(w, d, out, dynamic=w.count("$") > 1 or any(c in w for c in "*?["))
            if safe or j in data:
                continue
            # `echo "$F" | xargs cat`: a runner may read what another segment prints.
            _word_hits(w, d, out, dynamic=True, bare=shell or idx in piped or _reads_bare(s["words"]))
            if name in _GREPPERS and j > k and _recursive(name, s["words"]) \
                    and not w.startswith("-") and d != UNKNOWN:
                p = os.path.join(d, os.path.expanduser(w))
                if os.path.isdir(p):   # `grep -r KEY .` prints .env's lines too
                    out.extend(grep_targets(p, _include_globs(s["words"])))
        for w in s["redir_in"]:
            # `< .env` feeds the file to whatever runs; `wc -l < .env` prints a count.
            if not safe or name not in _SAFE_CMDS:
                _word_hits(w, d, out, dynamic=True)
    seg = 0
    for t in parsed.lexed:   # every `$(...)`, wherever it stands, runs in its segment's directory
        seg += t in _CMD_SEP
        for m in _SUB_RE.finditer(t):
            body, have = parsed.subs[int(m[1])]
            out += env_reads(local_text(body), dirs.get(seg, cwd), have, depth + 1)
    for at, body, have in _bodies(parsed):
        d = dirs.get(sum(t in _CMD_SEP for t in parsed.lexed[:at]), cwd)
        if _shell_reads_body(parsed.lexed, at):
            out += env_reads(body, d, have, depth + 1)
            continue
        for text in _body_subs(body) if have is not None else ():
            out += env_reads(text, d, have, depth + 1)
        for w in body.split():
            _word_hits(w, d, out, dynamic=False)
        for w in _opened(body, have):
            _word_hits(w, d, out, dynamic=True)
    return list(dict.fromkeys(out))


# Commands whose only output is stdout, in a form the decloak scrub redacts.
_VIEWERS = {"cat", "head", "tail", "less", "more", "bat", "nl", "wc", "sort", "uniq", "cut",
            "grep", "egrep", "fgrep", "rg", "ls", "stat", "test", "[", "[[", "echo", "printf",
            "true", "false", ":", "cd", "pushd", "popd", "file",
            # touch the file, never its bytes
            "touch", "rm", "chmod", "chown", "mkdir", "realpath", "readlink", "basename", "dirname",
            "du", "which", "type", "exit"}


_SED_UNSAFE = re.compile(r"^-i|^--in-place|\by/|[;}\s]w\s|/[a-zA-Z0-9]*w(?:\s|$)|(?:^|;)\s*e\b")


# Print names, sizes or modes, never the bytes: what they pipe on is safe.
_METADATA = {"echo", "printf", "ls", "stat", "test", "[", "[[", "file", "touch", "rm", "chmod", "chown", "mkdir",
             "realpath", "readlink", "basename", "dirname", "du", "which", "type"}


def _viewer(words: List[str]) -> bool:
    k, name = _cmd_name(words)
    if not words or name in _VIEWERS:
        return True
    rest = [w for w in words[k + 1:] if not w.startswith("-")]
    if name == "prismor" and rest[:1] == ["cloak"]:   # the remedy: vault it, run with it
        return True
    if name == "prismor" and rest[:1] == ["query"]:   # SQL over the local store
        return True
    # `prismor check "<cmd>"` screens the text of a command; --from-log reads a file.
    if name == "prismor" and rest[:1] == ["check"] and not any(w.startswith("--from-log") for w in words):
        return True
    if name == "vercel" and rest[:2] == ["env", "pull"]:   # writes the file, reads nothing
        return True
    if name in ("cp", "mv", "ln") and len(rest) >= 2:
        # Another dotenv (or a directory, keeping the name) stays on disk under the
        # same vault values; the publish gate covers shipping it later.
        dst = rest[-1]
        return is_env_basename(dst) or dst in (".", "..") or dst.endswith("/")
    if name == "git":   # subcommands that only print (or delete), never send
        sub = [w for w in words[k + 1:] if not w.startswith("-")][:1]
        return sub in (["check-ignore"], ["ls-files"], ["status"], ["diff"], ["log"], ["show"], ["rm"], ["blame"],
                       ["commit"], ["clean"])   # the publish gate judges `git add` and `git push`
    # sed prints to stdout unless it edits in place, writes a file (w), runs a
    # command (e) or transliterates (y///, which the scrub can't see through).
    return name == "sed" and not any(_SED_UNSAFE.search(a) for a in words[k + 1:])


def _redirect_ok(dst: str) -> bool:
    # `>> .env` appends to it; `2>/dev/null`, `2>&1` send nothing out.
    return is_env_basename(dst) or dst.isdigit() or dst in ("/dev/null", "/dev/stdout", "/dev/stderr", "-")


# A path literal a script opens or binds: `open('.env')`, `Path(".env")`,
# `load_dotenv(".env")`, `config({ path: '.env' })`, `p = '.env'`. Code that
# only carries the name as text (`s.replace("cat .env", ...)`) is not a read.
# ponytail: names built at runtime (`'.e' + 'nv'`) get past this; that needs the sandbox layer.
_OPENED = re.compile(r"""(?:\(\s*|[\w\]]\s*=\s*|\bpath\s*[:=]\s*)['"]([^'"\s]+)['"]""")


def vaulted_flow(command: str, cwd: str, vaulted: List[str],
                 known: Dict[str, List[str]] | None = None, depth: int = 0) -> bool:
    """True when ``command`` sends one of the ``vaulted`` env files anywhere but
    the tool output.

    The decloak scrub only redacts what the agent's tool output carries. Once a
    vaulted env file is piped into a non-viewer, redirected, uploaded,
    committed, sourced, captured by $(...) or re-encoded, its real values
    leave by a channel the scrub never sees. Only the pipeline that names the
    file is judged: `cat a.ts; ls .env*; find src` is three separate commands."""
    targets = {os.path.realpath(p) for p in vaulted}
    parsed = _parse(command, known) if depth < _MAX_DEPTH else None
    if parsed is None:
        return True
    tokens = parsed.tokens

    def hit(out: List[str]) -> bool:
        return any(os.path.realpath(p) in targets for p in out if not p.startswith(UNKNOWN))

    dirs: Dict[int, str] = {}
    for _, d, seg in _word_dirs(command, cwd, parsed.lexed):
        dirs.setdefault(seg, d)

    def places(seg: int) -> List[str]:
        """Where command number ``seg`` may run: after `cd sub`, there, or here if that failed."""
        return [d for d in dict.fromkeys((cwd, dirs.get(seg, cwd))) if d != UNKNOWN]

    def names(toks: List[str], where, dynamic: bool = True, opened: bool = False) -> bool:
        """A word of ``toks`` is a vaulted file; ``where(n)`` lists the directories of its n-th command."""
        out: List[str] = []
        cmds: List[List[str]] = [[]]
        for t in toks:
            if t in _CMD_SEP:
                cmds.append([])
            else:
                cmds[-1].append(t)
        for n, words in enumerate(cmds):
            bare = opened or "<" in words or _reads_bare(words)
            data = set() if opened else _data_words(words)
            for i, w in enumerate(words):
                for d in where(n) if i not in data else ():
                    _word_hits(w, d, out, dynamic=dynamic, bare=bare)
        return hit(out)

    def captured(text: str, have: Dict[str, List[str]] | None, seg: int) -> bool:
        """`$(text)` reads the file or prints its name: that goes wherever the command sends it."""
        text = local_text(text)
        inner = _parse(text, have)
        return inner is None or names(inner.tokens, lambda _: places(seg), dynamic=False) \
            or any(hit(env_reads(text, d, have, depth + 1)) for d in places(seg))

    at_seg: Dict[int, int] = {}      # the command each `$(...)` stands in
    seg = 0
    for t in parsed.lexed:
        seg += t in _CMD_SEP
        at_seg.update((int(m[1]), seg) for m in _SUB_RE.finditer(t))
    if any(captured(text, have, at_seg.get(n, 0)) for n, (text, have) in enumerate(parsed.subs)):
        return True
    for at, body, have in _bodies(parsed):
        seg = sum(t in _CMD_SEP for t in parsed.lexed[:at])
        if have is not None and any(captured(text, have, seg) for text in _body_subs(body)):
            return True
        if _shell_reads_body(parsed.lexed, at):
            if any(vaulted_flow(body, d, vaulted, have, depth + 1) for d in places(seg)):
                return True
            continue
        lo = max((i for i in range(at) if parsed.lexed[i] in _CMD_SEP), default=-1) + 1
        if not _viewer(parsed.lexed[lo:at]) and names(_opened(body, have), lambda _: places(seg), opened=True):
            return True
    pipes: List[List[str]] = [[]]
    for t in tokens:
        if t in _CMD_SEP and t not in ("|", "|&"):
            pipes.append([])
        else:
            pipes[-1].append(t)
    first = 0                        # number of the pipeline's first command
    for pi, pipe in enumerate(pipes):
        base, first = first, first + 1 + sum(t in _CMD_SEP for t in pipe)
        segs = _segments(pipe)
        # `for f in .env ...; do <body>; done`: the list only binds a name; the
        # loop is a viewer when every command in its body is one.
        if _cmd_name(pipe)[1] == "for" and "in" in pipe:
            body_ok = True
            for q in pipes[pi + 1:]:
                if q[:1] == ["done"]:
                    break
                body_ok = body_ok and all(_viewer(seg["words"]) for seg in _segments(q))
            if body_ok:
                continue
        if not names(pipe, lambda n: places(base + n)):
            continue
        # Bytes flow left to right: segments before the first one that prints
        # the file's content never see it; a metadata command (or echo of the
        # name) prints none, so where its output goes does not matter.
        static = [(i, _cmd_name(seg["words"])[1]) for i, seg in enumerate(segs)
                  if names(seg["words"] + seg["redir_in"], lambda _: places(base + i), dynamic=False)]
        readers = [i for i, name in static if name not in _METADATA]
        if static and not readers:   # safe unless a runner reads the names
            if any(_cmd_name(seg["words"])[1] in _RUNNERS for seg in segs[static[0][0]:]):
                return True
            continue
        for n, t in enumerate(pipe):
            if t in _WRITE_REDIRS and not _redirect_ok(pipe[n + 1] if n + 1 < len(pipe) else ""):
                return True
        # A variable or glob that may be the file counts from where it stands, too.
        start = readers[0] if readers else next(
            (i for i, seg in enumerate(segs) if names(seg["words"] + seg["redir_in"], lambda _: places(base + i))), 0)
        later = segs[start:]
        if not all(_viewer(seg["words"]) for seg in later):
            return True
    return False


_VALUE_RE = re.compile(r"\$\{[^{}]*\}|\$[A-Za-z_]\w*|\$[0-9@*]")


def guess_cause(command: str, stopped: Callable[[str], bool]) -> str:
    """The `$(...)` or `$NAME` that made the guard assume an env file, or ""
    when the command names one itself. Only words the block message: the
    verdict stands either way.

    Found by asking again with parts of the command replaced by plain text:
    what is left is the smallest set without which ``stopped`` is false."""
    from prismor.runtime.shell_context import command_substitution_spans
    if any(is_env_basename(m.group(0)) for m in _WORD.finditer(command)):
        return ""
    subs = command_substitution_spans(command)
    # Variables first, so of `F=$(cat list); run $F` the `$(...)` is what stays.
    spans = [m.span() for m in _VALUE_RE.finditer(command)
             if not any(a <= m.start() < b for a, b in subs)] + subs
    if not spans or len(spans) > 40:
        return ""
    deadline = time.monotonic() + 1.0

    def clears(chosen: List[tuple]) -> bool:
        text = command
        for a, b in sorted(chosen, reverse=True):
            text = text[:a] + "x" + text[b:]
        return not stopped(text)

    if not clears(spans):
        return ""
    for span in list(spans):
        if time.monotonic() > deadline:
            return ""
        rest = [s for s in spans if s != span]
        if rest and clears(rest):
            spans = rest
    parts = dict.fromkeys(" ".join(command[a:b].split()) for a, b in sorted(spans))
    return " and ".join(p if len(p) <= 120 else p[:117] + "..." for p in parts)


def _for_the_record(text: str) -> str:
    """``text`` as the local store may keep it: no secret value in it."""
    try:
        from prismor.runtime.store import _recloak_event
        return _recloak_event({"c": text})["c"][:1500]
    except Exception:
        return ""


def bash_main() -> None:
    """env-guard.sh's Bash path in one process: stdin = command, argv[1] = cwd.
    Prints ``{"files": {path: [names]}, "total": N, "unknown": word,
    "vaulted_flow": path}``; ``vaulted_flow`` names a fully vaulted env file
    the command sends somewhere other than the scrubbed tool output. For a
    command to stop, also ``cause`` (see ``guess_cause``) and ``command``, both
    without secret values, for the message and `prismor explain`."""
    cwd = native_path(sys.argv[1]) if len(sys.argv) > 1 else os.getcwd()
    typed = sys.stdin.read()
    command = local_text(winslash(typed))
    reads = env_reads(command, cwd)
    unknown = next((p[1:] for p in reads if p.startswith(UNKNOWN)), "")
    unknown = _MARKS.sub("", _SUB_RE.sub("$(...)", unknown.replace(_OPAQUE, "$(...)")).translate(_UNMASK))
    vault = vault_values()
    files: Dict[str, List[str]] = {}
    vaulted: List[str] = []
    for p in reads:
        if not p.startswith(UNKNOWN):
            names = unprotected_entries(Path(p), vault)
            if names:
                files[p] = names
    # Every env file the command names, even by a "metadata" command like
    # `git add`: once vaulted, only viewers may touch it.
    named: List[str] = list(reads)
    for w in (_read_tokens(command) or []) + command.split():
        _word_hits(w, cwd, named, dynamic=False)
    for p in dict.fromkeys(named):
        if not p.startswith(UNKNOWN) and p not in files and not unprotected_entries(Path(p), vault):
            try:
                holds = any(is_scrubbable_secret(v) and v in decode_bytes(Path(p).read_bytes(), strict=True) for v in vault)
            except (OSError, UnicodeDecodeError):
                holds = False
            if holds:   # an env file with no secrets in it is no one's concern
                vaulted.append(p)
    flow = vaulted[0] if vaulted and vaulted_flow(command, cwd, vaulted) else ""
    from prismor.runtime.cloaking.publish_gate import check as publish_check
    publish = "" if files or flow else (publish_check(command, cwd, vault) or "")
    report = {"files": files, "total": sum(map(len, files.values())), "unknown": unknown,
              "vaulted_flow": flow, "publish": publish}
    if files or flow or unknown or publish:
        cause = ""
        try:
            if flow:
                cause = guess_cause(command, lambda c: vaulted_flow(c, cwd, [flow]))
            elif files and not unknown:
                cause = guess_cause(command, lambda c: any(p in files for p in env_reads(c, cwd)))
        except Exception:
            pass   # the block must go out, with or without its cause
        report.update(cause=_for_the_record(cause) if cause else "", command=_for_the_record(typed))
    print(json.dumps(report))


def grep_targets(path: str, glob: "str | List[str]" = "", ftype: str = "", limit: int = 20000) -> List[str]:
    """Env files a content-mode Grep over ``path`` could print lines of.
    ``glob`` may be a list (every `grep --include`): a file passes if any matches."""
    import fnmatch
    pats = []
    for glob in ([glob] if isinstance(glob, str) else glob):
        if not glob:
            continue
        g = glob.rsplit("/", 1)[-1]
        m = re.search(r"\{([^}]*)\}", g)
        pats += [g[:m.start()] + alt + g[m.end():] for alt in m.group(1).split(",")] if m else [g]
    if ftype:
        pats.append(f"*.{ftype}")
    keep = lambda n: not pats or any(fnmatch.fnmatchcase(n, p) for p in pats)  # noqa: E731
    if os.path.isfile(path):
        return [path] if is_env_basename(path) and keep(os.path.basename(path)) else []
    out, seen = [], 0
    for root, dirs, fnames in os.walk(path):
        dirs[:] = [x for x in dirs if x not in (".git", "node_modules")]
        for n in fnames:
            seen += 1
            if is_env_basename(n) and keep(n):
                out.append(os.path.join(root, n))
        if seen > limit:   # ponytail: bounded walk; huge trees past it go unchecked
            break
    return out


def _resolve(path: str, cwd: str) -> str:
    path = os.path.expanduser(native_path(path)) if path else ""
    cwd = native_path(cwd) or os.getcwd()
    return path if path and os.path.isabs(path) else os.path.join(cwd, path) if path else cwd


def grep_main() -> None:
    """argv: path glob type cwd -> same report shape as ``main``. An empty or
    relative path means the session cwd, as the Grep tool treats it."""
    a = sys.argv[1:] + ["", "", "", ""]
    main(grep_targets(_resolve(a[0], a[3]), a[1], a[2]))


def read_main() -> None:
    """argv: file_path cwd. The Read tool's file, under every spelling Windows
    resolves to it (`.env.`, `.env::$DATA`, 8.3 names, `C:\\x`, `/c/x`), or a
    symlink to an env file."""
    a = sys.argv[1:] + ["", ""]
    p = _resolve(a[0], a[1])
    real = os.path.realpath(p) if os.path.lexists(p) else p
    if os.path.isfile(real) and (is_env_basename(p) or is_env_basename(real)):
        main([real])
    else:
        print(json.dumps({"files": {}, "total": 0}))


if __name__ == "__main__":
    main()
