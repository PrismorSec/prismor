"""Contextual verification for shell findings.

A regex rule matches the raw command string, so a pattern that appears inside an
inert string literal -- a commit message, a PR body, a grep pattern -- fires the
same as one in executable position. This module answers a narrower question for
a finding that already matched: does the match live in data, or in code?

The check is deliberately asymmetric. It downgrades only on positive evidence of
inertness and defaults to confirming the finding, so every ambiguous or
unparseable form (unclosed quote, unknown command, any interpreter anywhere in
the pipeline) keeps blocking.
"""
from __future__ import annotations

import os
import fnmatch
import functools
import re
import shlex
import tempfile
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Pattern, Set, Tuple

# Commands whose quoted argument is executed, not printed. A match inside one of
# these payloads is code and must never be downgraded.
_INTERPRETERS = frozenset({
    "bash", "sh", "zsh", "ksh", "dash", "csh", "tcsh", "fish",
    "python", "python2", "python3", "node", "deno", "bun", "ruby", "perl", "php",
    "psql", "mysql", "mariadb", "sqlite3", "mongosh", "redis-cli",
    "eval", "exec", "source", "alias", "xargs", "env", "sudo", "doas", "timeout", "nohup",
    "ssh", "docker", "kubectl", "awk", "sed",
    # `echo CMD | at now` runs CMD later, like `| sh` runs it now.
    "at", "batch",
})

# Commands that emit their argument as text. Only a match inside one of these,
# with no interpreter anywhere in the command, may be downgraded.
_INERT_SINKS = frozenset({
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "jq", "pbcopy", "gh",
})

# Commands that run their payload in ANOTHER execution context -- a different
# host, container, or namespace. A local rule about Prismor's own policy or
# credential has no jurisdiction over what these run, because the thing they
# reach is a different install with its own policy (issue #344). Deliberately
# NOT used to downgrade rules about the payload's own effect: `ssh host
# "rm -rf /"` still destroys a real machine and must still block.
_REMOTE_CONTEXTS = frozenset({
    "ssh", "sshpass", "docker", "podman", "nerdctl", "kubectl", "oc",
    "lxc", "incus", "vagrant", "nsenter", "distrobox", "toolbox",
    "multipass", "machinectl", "chroot",
})

# git subcommands that take a human-authored message argument.
_GIT_MESSAGE_SUBCOMMANDS = frozenset({"commit", "tag", "notes", "stash"})

# gh subcommands whose quoted argument is prose (a PR body, an issue comment).
_GH_TEXT_SUBCOMMANDS = frozenset({"pr", "issue", "release", "gist"})

# A payload-bearing flag: -c, -e, and clustered forms such as -lc or -xec.
_PAYLOAD_FLAG = re.compile(r"^-[a-zA-Z]*[ce]$")

# OpenSSH's getopt string (ssh.c), split by arity. Every flag VALUE is consumed
# on this machine -- a file it reads (-i, -F), a command it runs
# (-o ProxyCommand=...) -- so only words after the destination are the remote
# command (issue #607).
_SSH_ARG_FLAGS = frozenset("BbcDEeFIiJLlmOoPpQRSWw")
_SSH_NOARG_FLAGS = frozenset("46AaCfGgKkMNnqsTtVvXxYy")

# Subcommands of the other remote contexts that move LOCAL files in or out
# (`docker cp`, `lxc file push`, `machinectl copy-to`). Their quoted arguments
# are paths on this machine, not a remote payload.
_LOCAL_FILE_SUBCOMMANDS = frozenset({
    "cp", "push", "pull", "upload", "transfer", "mount", "bind",
    "copy-to", "copy-from",
})

# Unquoted openers of a local substitution. A quoted span after one is an
# argument of a LOCAL command nested in the remote one's argv
# (`ssh host $(sh -c "...")`), never the remote payload itself.
_LOCAL_EVAL_OPENERS = ("$(", "`", "<(", ">(")

_SEPARATORS = ";|&"
_QUOTES = "\"" + chr(39)


def _has_double_quote_command_substitution(value: str) -> bool:
    """True when a double-quoted shell span contains executable substitution.

    POSIX-style single quotes are inert data. Double quotes are not: command
    substitutions using ``$(...)`` and legacy backticks execute before the
    surrounding command receives its argument. A destructive match inside
    ``echo "$(rm -rf /)"`` therefore lives in code, not prose.
    """
    i = 0
    while i < len(value):
        ch = value[i]
        if ch == chr(92):
            i += 2
            continue
        if ch == "`":
            return True
        if ch == "$" and i + 1 < len(value) and value[i + 1] == "(":
            return True
        i += 1
    return False


def command_substitution_spans(value: str) -> List[Tuple[int, int]]:
    """Return (start, end) offsets of executable $(...) and `...` substitutions.

    In an unquoted heredoc, \\ escapes $, `, and \\. Unescaped $(...) and `...`
    execute before the heredoc sink receives its input.
    """
    spans: List[Tuple[int, int]] = []
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == chr(92):
            i += 2
            continue
        if ch == "`":
            start = i
            i += 1
            while i < n and value[i] != "`":
                if value[i] == chr(92):
                    i += 2
                else:
                    i += 1
            end = min(i + 1, n)
            spans.append((start, end))
            i = end
            continue
        if ch == "$" and i + 1 < n and value[i + 1] == "(":
            start = i
            depth = 1
            i += 2
            while i < n and depth > 0:
                c = value[i]
                if c == chr(92):
                    i += 2
                    continue
                if c in (chr(39), chr(34)):
                    q = c
                    i += 1
                    while i < n and value[i] != q:
                        if q == chr(34) and value[i] == chr(92):
                            i += 2
                        else:
                            i += 1
                    if i < n:
                        i += 1
                    continue
                if c == "(":
                    depth += 1
                elif c == ")":
                    depth -= 1
                i += 1
            spans.append((start, i))
            continue
        i += 1
    return spans


_ARITH_OPEN_RE = re.compile(r"\((?:\\\n)*(?=\()")
_QUOTED_RE = r"\\.|'[^']*'|\"(?:\\.|[^\"\\])*\"|"


_ARRAY_START_RE = re.compile(
    r"(?:\s|-\w+(?=\s)|\w+=[^\s'\"]*(?=\s)|(?:then|do|else|declare|local|typeset|export|readonly)(?=\s))*"
    r"[\w\[\]$]+\+?=")


def _starts_array(command: str, i: int) -> bool:
    """True when ``x=(`` at ``i`` stands where an assignment can. In
    ``echo x=(`` zsh reads a file pattern. When in doubt, False."""
    at = i
    while True:
        at = max(command.rfind(c, 0, max(at, 0)) for c in "\n;&|(")
        if at < 1 or command[at - 1:at + 1] != "\\\n":
            return command[max(at - 1, 0):max(at, 0)] not in ("\\", "<", ">") and bool(
                _ARRAY_START_RE.fullmatch(command[at + 1:i].replace("\\\n", "")))


def _bracket_text(command: str, i: int) -> Tuple[str, bool]:
    """The text from the bracket at ``i`` to the one that closes it, and
    whether that end is sure. Shells differ on whether a quoted bracket counts,
    so the longer reading wins and a difference is not sure."""
    ends = []
    close = {"(": ")", "{": "}", "[": "]"}[command[i]]
    for skip in ("", _QUOTED_RE):
        depth, end = 0, -1
        for m in re.compile(skip + r"[(){}\[\]]", re.S).finditer(command, i):
            depth += {command[i]: 1, close: -1}.get(m.group(), 0)
            if depth == 0:
                end = m.end()
            if not 0 < depth <= _LAYOUT_LIMIT:
                break
        ends.append(end)
    if -1 in ends:
        return command[i:], False
    return command[i:max(ends)], ends[0] == ends[1]


def _loses_quotes(command: str, i: int, token: str) -> bool:
    """True when quotes stop protecting text at the bracket at ``i``. Shells run
    ``$(..)`` inside them in arithmetic: ``$(( '$(ls)' ))``, ``$[..]``,
    ``${x:'$(ls)'}``. zsh runs the string in ``*(e:'ls':)``, and it can lose
    track of quotes in a ``((`` that holds a split line and has no ``))``."""
    glob = False
    if command[i] == "(":
        if not _ARITH_OPEN_RE.match(command, i):
            before = token[-1:] or command[max(i - 1, 0)]
            glob = before not in " \t\n;&|<>=$({`" or before == "=" and not _starts_array(command, i)
            if not glob:
                return False
    elif not token.endswith("$"):
        return False
    text, sure = _bracket_text(command, i)
    return ("'" in text or '"' in text) and (
        glob or not sure or "\\\n" in text or "$(" in text or "`" in text)


_ARRAY_MARK_RE = re.compile(
    r"\\.|'[^']*'|\"(?:\\.|[^\"\\])*\"|(?<![^\s(])#[^\n]*|\$\(|[`();&|<>]", re.S)


def _broken_array(command: str, i: int) -> bool:
    """True when the ``(`` at ``i`` opens an array, ``x=(``, with something bash
    rejects in it, like ``x=(;``. Bash drops that line and goes on with the
    next one, whatever quote was open."""
    j = i
    while command[j - 2:j] == "\\\n":  # `x=\\` and the bracket on the next line
        j -= 2
    if j < 2 or command[j - 1] != "=" or not re.match(r"[\w\]+]", command[j - 2]):
        return False
    j = i + 1
    while True:
        m = _ARRAY_MARK_RE.search(command, j)
        if m is None:
            return True
        mark = m.group()
        if mark in ("$(", "`"):
            j = max(_substitution_end(command, m.start()), m.end())
        elif mark in "();&|<>":
            return mark != ")"
        else:
            j = m.end()


@functools.lru_cache(maxsize=16)  # asked once per word; callers only read the result
def quoted_spans(command: str, guess: bool = False) -> List[Tuple[int, int, bool, bool]]:
    """Return (start, end, is_payload, is_closed) for each quoted span.

    ``start``/``end`` are the indices of the opening and closing quote. A span is
    a *payload* when it is the argument of an interpreter (so its contents are
    executed); ``is_closed`` is False for an unterminated quote, which callers
    must treat as unparseable rather than inert. Where quotes stop meaning much
    (:func:`_loses_quotes`) the list ends, so the rest counts as live. A caller
    for which a missing span would hide text asks for a ``guess`` to the end.
    """
    return list(_read_quotes(command, guess)[0])


@functools.lru_cache(maxsize=16)
def _read_quotes(command: str, guess: bool = False) -> Tuple[Tuple[Tuple[int, int, bool, bool], ...], bool]:
    """The spans of :func:`quoted_spans`, and whether they end early."""
    spans: List[Tuple[int, int, bool, bool]] = []
    words: List[str] = []
    token = ""
    i = 0
    n = len(command)
    last = max(command.rfind("'"), command.rfind('"'))
    tick = -1  # where the open backtick closes
    while i < n:
        ch = command[i]
        if ch == "`":
            tick = -1 if i == tick else _substitution_end(command, i) - 1
        if ch == "\\":  # `echo \"` opens nothing
            token += command[i:i + 2].replace("\\\n", "")  # a joined line adds nothing
            i += 2
            continue
        if not guess and ch in "({[" and i < last and (
                _loses_quotes(command, i, token) or ch == "(" and _broken_array(command, i)):
            return tuple(spans), True
        if ch == "#" and not token and (i == 0 or command[i - 1] in " \t\n;&|()"):
            i = command.find("\n", i)  # nor does the quote in `# don't`
            if i < 0:
                break
            continue
        if ch in _QUOTES:
            j = i + 1
            # POSIX: a single-quoted string has no escapes; a double-quoted one does.
            if ch == chr(39):
                while j < n and command[j] != ch:
                    j += 1
            else:
                while j < n and command[j] != ch:
                    j += 2 if command[j] == chr(92) else 1
                # The `"` in `"$(echo '"')"` belongs to the inner command.
                if _has_double_quote_command_substitution(command[i + 1:min(j, n)]):
                    from prismor.runtime.shell_vars import _double_quote_end
                    whole = _double_quote_end(command, i)
                    if whole < 0 and not guess:  # it has no end to be found
                        return tuple(spans), True
                    j = whole if whole >= 0 else j
            if not guess and ch == '"' and any(_loses_quotes(command, m.start(), "")
                                               for m in _ARITH_OPEN_RE.finditer(command, i, j)):
                return tuple(spans), True
            if i < tick < j:  # no quote outlives the backticks it opened in
                spans.append((i, tick, True, False))
                i = tick
                continue
            if token:
                words.append(token)
                token = ""
            recent = words[-3:]
            is_payload = any(_PAYLOAD_FLAG.match(w) for w in words[-2:]) and any(
                w.rsplit("/", 1)[-1] in _INTERPRETERS for w in recent
            )
            if ch == '"' and _has_double_quote_command_substitution(command[i + 1:min(j, n)]):
                is_payload = True
            if words and words[-1].rsplit("/", 1)[-1] in ("eval", "exec", "source", "xargs"):
                is_payload = True
            spans.append((i, min(j, n), is_payload, j < n))
            i = j + 1
            continue
        if ch.isspace() or ch in _SEPARATORS:
            if token:
                words.append(token)
            if ch in _SEPARATORS:
                words = []
            token = ""
        else:
            token += ch
        i += 1
    return tuple(spans), False


def _outside_quotes(command: str, spans) -> str:
    """The command with every quoted span blanked, for structural scanning."""
    chars = list(command)
    for start, end, _payload, _closed in spans:
        for k in range(start, min(end + 1, len(chars))):
            chars[k] = " "
    return "".join(chars)


# Commands whose heredoc body is data: written to a file or printed, never run.
_HEREDOC_SINKS = frozenset({"cat", "tee"})


class Heredoc(NamedTuple):
    """One closed heredoc; the offsets index the command it was found in."""

    start: int  # the ``<<``
    op_end: int  # just past the delimiter word
    body_start: int  # first character of the body
    body_end: int  # start of the closing delimiter line
    end: int  # end of the closing delimiter line
    expands: bool  # unquoted delimiter: the shell expands the body
    owner: int = 0  # start of the `$(..)`, `(..)` or backticks it sits in, else 0


def _continues(line: str) -> bool:
    """``line`` ends in an unescaped backslash, so the shell joins the next one."""
    return (len(line) - len(line.rstrip("\\"))) % 2 == 1


def heredocs(command: str) -> List[Heredoc]:
    """Every closed heredoc, left to right, as a shell reads them. This is the
    one heredoc grammar; the provenance scanner reads it too."""
    return list(_heredocs(command)) if "<<" in command else []


# Where the reader below has to look; everything between these is a plain word.
_SHELL_MARK_RE = re.compile(r"[\\'\"`$(){}#<\n]")
# Only a space, a tab or a newline ends a delimiter: in a CRLF file it is `EOF\r`.
_DELIMITER_RE = re.compile(r"(?:[^ \t\n\\'\"`$();&|<>]|\\[^\n]|'[^'\n]*'|\"[^\"\n\\$`]*\")+")


def _closes_early(body: str, kind: str) -> bool:
    """True when a heredoc body inside ``$(..)``, ``<(..)`` or backticks can end it. A
    backtick always does. A ``)`` with no ``(`` before it does in bash 3.2, the
    one macOS ships, which then runs the rest of the body."""
    if kind == "tick":
        return "`" in body
    if kind != "sub" or ")" not in body:
        return False
    for text in (body, _outside_quotes(body, quoted_spans(body, guess=True))):
        depth = 0
        for m in re.finditer(r"[()]", text):
            depth += 1 if m.group() == "(" else -1
            if depth < 0:
                return True
    return False


@functools.lru_cache(maxsize=256)
def _heredocs(command: str) -> Tuple[Heredoc, ...]:
    """A ``<<`` in a comment, in quotes, in ``$((1<<2))`` or in ``${x:-<<}``
    opens nothing, so the lines below it are commands, and a body ends only at
    a line that is exactly the delimiter. Text this cannot follow ends the
    list: a heredoc that is not reported keeps its body live."""
    out: List[Heredoc] = []
    pending: List[Tuple[int, int, str, bool, bool, int, int]] = []
    stack: List[Tuple[str, int]] = [("cmd", 0)]  # (kind, where its text starts)
    i, n = 0, len(command)
    glued = -1  # here a word goes on, whatever the character before it
    while i < n:
        m = _SHELL_MARK_RE.search(command, i)
        if m is None:
            break
        i, ch = m.start(), m.group()
        kind, _ = stack[-1]
        shell = kind in ("cmd", "sub", "group", "tick")
        new_word = i != glued and (i == 0 or command[i - 1] in " \t\n;&|()<>`")
        quotes = kind not in ("dq", "arith")
        if ch == "'" and kind == "param" and any(k == "dq" for k, _ in stack):
            break  # shells disagree on the quote in `"${x:-'}"`
        if ch == "\\":
            if command[i + 1:i + 2] != "\n" or not new_word:
                glued = i + 2
            i += 2
        elif command.startswith("$$", i):
            i += 2
        elif quotes and (ch == "'" or command.startswith("$'", i)):
            ansi = ch == "$"
            j = i + 1 + ansi
            while j < n and command[j] != "'":
                j += 2 if ansi and command[j] == "\\" else 1
            if "`" in command[i:j] and any(k == "tick" for k, _ in stack):
                break  # the backtick ends it first
            i = j + 1
        elif ch == '"':
            if kind == "dq":
                stack.pop()
            else:
                stack.append(("dq", i + 1))
            i += 1
        elif ch == "`":
            if any(k == "tick" for k, _ in stack):
                if kind != "tick" or any(p[6] >= len(stack) for p in pending):
                    break
                stack.pop()
                glued = i + 1
            else:
                stack.append(("tick", i + 1))
            i += 1
        elif ch == "$" and command.startswith("$((", i):
            stack.append(("arith", i + 3))
            i += 3
        elif ch == "$" and command[i + 1:i + 2] in ("(", "{"):
            stack.append(("sub" if command[i + 1] == "(" else "param", i + 2))
            i += 2
        elif ch == "(" and shell and _broken_array(command, i):
            break
        elif ch == "(" and kind != "dq":
            double = shell and command.startswith("((", i)
            stack.append(("arith" if double else "paren" if kind == "arith"
                          else "sub" if command[i - 1:i] in ("<", ">") else "group", i + (2 if double else 1)))
            i += 2 if double else 1
        elif ch == ")" and kind in ("sub", "group", "paren"):
            if any(p[6] >= len(stack) for p in pending):
                break  # closed before the body began
            stack.pop()
            i += 1
            glued = i if kind == "sub" else glued
        elif ch == ")" and kind == "arith":
            if not command.startswith("))", i):
                break  # `$((a) | b)`: a subshell after all
            _, start = stack.pop()
            i += 2
            glued = i if command[start - 3:start] == "$((" else glued
        elif ch == "}" and kind == "param":
            stack.pop()
            i += 1
        elif ch == "#" and shell and new_word:
            j = command.find("\n", i)
            j = n if j < 0 else j
            if kind == "tick":  # the backtick ends the comment too
                close = command.find("`", i)
                j = min(j, close) if close >= 0 else j
            i = j
        elif ch == "<" and shell and command.startswith("<<<", i):
            i += 3
        elif ch == "<" and shell and command.startswith("<<", i):
            j = i + 2
            dash = command[j:j + 1] == "-"
            j += dash
            while command[j:j + 1] in (" ", "\t"):
                j += 1
            word = _DELIMITER_RE.match(command, j)
            if word is None or command[word.end():word.end() + 1] in ("'", '"', "`", "$", "\\"):
                break
            raw = word.group()
            name = re.sub(r"\\(.)|['\"]", r"\1", raw)
            pending.append((i, word.end(), name, dash, not re.search(r"['\"\\]", raw),
                            stack[-1][1] if len(stack) > 1 else 0, len(stack)))
            i = word.end()
        elif ch == "\n" and pending:
            if not shell:
                break  # an open quote runs over the line where the body starts
            i += 1
            for start, op_end, name, dash, expands, owner, _depth in pending:
                close = re.compile(("^\t*" if dash else "^") + re.escape(name) + r"$", re.M).search(command, i)
                if close is None:
                    return tuple(out)
                if any(_closes_early(command[i:close.start()], k) for k, _ in stack):
                    return tuple(out)
                if re.fullmatch(r"[A-Za-z_]\w*", name.rstrip("\r")):
                    out.append(Heredoc(start, op_end, i, close.start(), close.end(), expands, owner))
                i = min(close.end() + 1, n)
            pending = []
        else:
            i += 1
    return tuple(out)


def _blank(text: str, spans) -> str:
    chars = list(text)
    for start, end, *_ in spans:
        for k in range(start, min(end, len(chars))):
            chars[k] = " "
    return "".join(chars)


# Files whose contents are read by people, not run by anything. A redirect into
# one of these keeps an echo/printf argument inert: appending a warning sentence
# to NOTES.md writes prose, not a script. Deliberately excludes .yml, .json and
# .toml - CI workflows and package.json scripts DO get executed.
_TEXT_FILE_EXTS = frozenset({".md", ".markdown", ".txt", ".log", ".rst", ".adoc", ".csv", ".tsv"})
_TEXT_DEVICES = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/tty"})
# `&\s*\d+`: the dequoted spelling of `2>&1` is `2 >& 1`.
_REDIRECT_RE = re.compile(r"\d*(?:&>>?|>>?\|?)\s*(&\s*\d+|&-|[^\s;&|<>]+)")


_PYTEST_WORD_RE = re.compile(r"(?<![\w.-])(?:pytest|py\.test)(?![\w.-])([^\n;&|]*)")


def _pytest_collects(name: str, command: str) -> bool:
    """True when ``command`` runs pytest in a way that can execute the text file
    ``name``: ``test*.txt`` is collected as a doctest by default, and any option
    beyond ``-qvxs`` (``--doctest-glob``, ``-c``, ``-p``) can widen that."""
    runs = _PYTEST_WORD_RE.findall(re.sub(r"['\"\\]", "", command))
    if not runs:
        return False
    if re.fullmatch(r"test.*\.txt", name, re.I):
        return True
    return any(w.startswith("-") and not re.fullmatch(r"-[qvxs]+", w) for args in runs for w in args.split())


def _redirects_to_text(segment: str, command: str) -> bool:
    """True when every output redirect in ``segment`` targets a text sink: a
    file descriptor, /dev/null and friends, or a prose/data file (by extension)
    that the rest of the command never names again - so it is not then run in
    the same call with ``. notes.md`` or ``bash notes.md``."""
    targets = _REDIRECT_RE.findall(segment)
    if not targets:
        return False
    for target in targets:
        if target.startswith("&") or target in _TEXT_DEVICES:
            continue
        name = target.rsplit("/", 1)[-1]
        ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
        if ext not in _TEXT_FILE_EXTS:
            return False
        if command.count(name) != 1 or _pytest_collects(name, command):
            return False
    return True


def _is_separator(bare: str, k: int) -> bool:
    """``bare[k]`` ends a pipeline segment. The ``&`` of a redirect (``2>&1``,
    ``&>file``, ``>&2``) does not: splitting there cut ``echo "..." 2>&1`` into
    a redirect with no target, which read as live."""
    ch = bare[k]
    if ch not in _SEPARATORS:
        return False
    if ch == "&" and ((k > 0 and bare[k - 1] in "<>") or bare[k + 1:k + 2] == ">"):
        return False
    return True


# A wrapper runs the argv after it: `timeout 5 grep "a|b" log` searches text
# exactly like the bare grep (#1048). An allowlist: past a flag or assignment
# not named here (sudo -s, env -S, PATH=) the wrapper may start a shell or
# change what runs, so it stays in place and counts as an interpreter.
# exec_targets._strip_prefixes cannot do this job. It looks for scripts to scan,
# so it drops every flag and assignment, dangerous ones included.
_WRAPPER_ARG = r"[^\s;|&<>()$`\\-][^\s;|&<>()$`\\]*"
_WRAPPERS = re.compile(
    r"(?<![^\s;|&(])(?:(?:"
    r"(?:[\w./-]*/)?(?:"
    r"(?P<priv>sudo|doas)(?:[ \t]+(?:-[nEHkSPb]+|-[nEHkSPb]*[ugpCDrtT][ \t]*" + _WRAPPER_ARG
    + r"|--(?:non-interactive|preserve-env(?:=[\w,]+)?|(?:user|group)[= ]" + _WRAPPER_ARG + r")))*(?:[ \t]+--)?"
    r"|g?timeout(?:[ \t]+(?:-[ks][ \t]*[\w.+]+|--(?:kill-after|signal)=[\w.+]+"
    r"|--foreground|--preserve-status|-v))*[ \t]+[\d.]+[smhd]?"
    r"|nice(?:[ \t]+(?:-n[ \t]*-?\d+|--adjustment=-?\d+|-\d+))?"
    r"|env|nohup)"
    r"|(?:LANG|LC_[A-Z]+)=[\w.@\"-]*"
    r")[ \t]+){1,8}(?=(?P<cmd>[\w./][\w./+-]*)(?:[\s;|&)]|$))"
)


def _unwrap(bare: str, spans) -> str:
    """``bare`` with harmless wrappers blanked and every offset kept. Quoted
    words are marked first: `timeout 5 "sh" "-c" "..." grep` runs sh, not grep."""
    marked = list(bare)
    for start, end, *_ in spans:
        marked[start:end + 1] = '"' * len(marked[start:end + 1])
    text = "".join(marked)
    harmless = []
    for m in _WRAPPERS.finditer(text):
        # Before anything but a text command only sudo/doas are dropped, and not
        # on the reading end of a pipe: `echo "..." | sudo tee /etc/cron.d/x`
        # installs the text as root.
        before = text[:m.start()].rstrip(" \t\n({")
        piped = before.endswith(("|", "|&")) and not before.endswith("||")
        if m["cmd"].rsplit("/", 1)[-1] in _INERT_SINKS or (m["priv"] and not piped):
            harmless.append(m.span())
    return _blank(bare, harmless)


# Options of rg, ag and ack that name a program to start (GNU-style prefixes).
_SINK_EXEC_OPTION = re.compile(r"--(?:pag|pre\b|hostname-bin)")
# A shell function that replaces a text command for the rest of the call.
_SINK_NAMES = "|".join(sorted(_INERT_SINKS | {"git"}))
_SINK_REDEFINED = re.compile(rf"\bfunction\s+(?:{_SINK_NAMES})\b|\b(?:{_SINK_NAMES})\s*\(\s*\)")


def _emits_text(tokens: List[str], raw: str) -> bool:
    """True when the simple command ``tokens`` only prints or searches for its
    quoted argument. ``raw`` is the same text with its quoted words in place."""
    if not tokens or raw.lstrip()[:1] in _QUOTES:  # a quoted command word is unknown
        return False
    argv0 = tokens[0].rsplit("/", 1)[-1]
    if argv0 == "gh":
        return len(tokens) > 1 and tokens[1] in _GH_TEXT_SUBCOMMANDS
    if argv0 == "git":
        if tokens[1:2] == ["grep"]:  # -O names a program to open the files with
            return not re.search(r"\s-(?:-op|\w*O)", re.sub(r"['\"\\]", "", raw))
        return len(tokens) > 1 and tokens[1] in _GIT_MESSAGE_SUBCOMMANDS
    if argv0 in ("prismor", "immunity"):
        # `prismor check "<cmd>"` evaluates the text; it never runs it.
        return len(tokens) > 1 and tokens[1] in ("check", "semantic-check")
    if argv0 in ("rg", "ag", "ack") and _SINK_EXEC_OPTION.search(raw):
        return False
    if argv0 == "printf":  # `printf -v 'a[$(ls)]' x` runs ls
        return not re.match(r"\s*\S*printf\s+-v", re.sub(r"['\"\\]", "", raw))
    return argv0 in _INERT_SINKS


def is_inert_match(command: str, match_start: int, match_end: int) -> bool:
    """True when the match lies wholly inside inert text.

    Two inert forms. A quoted argument, where all of the following must hold:
      * the match is inside a closed, non-payload quoted span;
      * no interpreter appears anywhere in the command (blocks the
        ``echo "..." | bash`` form, where quoted text is still executed);
      * the enclosing pipeline segment has no redirect (``echo "..." > run.sh``
        writes the text to a script rather than displaying it);
      * that segment starts with a known text-emitting command.

    Or a heredoc body whose opener is ``cat`` or ``tee`` -- a script being
    written to a file or printed, not run. If the delimiter is unquoted (so
    the shell expands the body), any match overlapping an executable command
    substitution (``$(...)`` or ```...```) is live code, not inert text.
    ``bash <<EOF`` feeds the body to an interpreter and stays live, and so does
    ``cat > x.py <<EOF ... EOF && python3 x.py``: an interpreter elsewhere in
    the command keeps the body live unless every heredoc writes a plain file
    from a quoted delimiter and the rest is a test run, another named script or
    an echo. A ``for x in "..." "..."`` word list is inert only when the loop is
    the whole command and every body command is a passive sink. A body written
    now and run in a later call is staged-execution's job.
    """
    if match_start < 0 or match_end > len(command):
        return False
    hdocs = heredocs(command)
    hspans = [
        (h.body_start, h.body_end, command[:h.start].rsplit("\n", 1)[-1])
        for h in hdocs
    ]
    # Blank heredoc bodies before quote scanning: an apostrophe inside a
    # script body would otherwise open a span that swallows the rest of the
    # command, hiding a trailing ``; python3 x.py`` from the interpreter check.
    text = _blank(command, hspans)
    spans, lost = _read_quotes(text)
    if lost:
        return False
    bare = _unwrap(_blank(_outside_quotes(command, spans), hspans), spans)

    lead, trimmed = match_start, match_end
    while lead < trimmed and command[lead].isspace():
        lead += 1  # a `(?:^|\s)` anchor takes the newline before the body
    while trimmed > lead and command[trimmed - 1].isspace():
        trimmed -= 1
    for h in hdocs:
        if h.body_start <= lead and trimmed <= h.body_end and _is_text_heredoc(command, h):
            # Still live where the shell expands the body: `$(...)` in an
            # unquoted-delimiter body runs as the heredoc is read.
            body = command[h.body_start:h.body_end]
            return not (h.expands and any(
                match_start < h.body_start + b and trimmed > h.body_start + a
                for a, b in command_substitution_spans(body)
            ))
        if h.body_start <= lead and trimmed <= h.body_end and _is_unexecuted_file_heredoc(command, hdocs):
            return True

    for word in bare.replace(_SEPARATORS[0], " ").replace(_SEPARATORS[1], " ").replace(_SEPARATORS[2], " ").split():
        if word.rsplit("/", 1)[-1] in _INTERPRETERS:
            return False
    if _SINK_REDEFINED.search(bare):
        return False

    for h in hdocs:
        effective_start = match_start
        while effective_start < match_end and command[effective_start].isspace():
            effective_start += 1
        effective_end = match_end
        while effective_end > effective_start and command[effective_end - 1].isspace():
            effective_end -= 1

        if h.body_start <= effective_start and effective_end <= h.body_end:
            opener = command[:h.start].rsplit("\n", 1)[-1]
            segment = opener
            for sep in _SEPARATORS:
                segment = segment.split(sep)[-1]
            tokens = segment.split()
            if not (bool(tokens) and tokens[0].rsplit("/", 1)[-1] in _HEREDOC_SINKS):
                return False
            # No interpreter named is not enough: `./x.sh`, `. x.sh`, `make` and
            # `pytest` all run what was just written.
            if not (_only_passive_commands(command, hdocs) or _is_unexecuted_file_heredoc(command, hdocs)):
                return False
            if h.expands:
                body = command[h.body_start:h.body_end]
                for sub_start, sub_end in command_substitution_spans(body):
                    abs_start = h.body_start + sub_start
                    abs_end = h.body_start + sub_end
                    if match_start < abs_end and match_end > abs_start:
                        return False
            return True

    if not spans:
        return False

    for start, end, is_payload, is_closed in spans:
        if is_payload or not is_closed:
            continue
        # +1 tolerance: a pattern anchored on a trailing delimiter may consume
        # the closing quote itself - and then the whitespace after it, which
        # is no more executable than the quote.
        trimmed_end = match_end
        while trimmed_end > match_start and command[trimmed_end - 1].isspace():
            trimmed_end -= 1
        if not (match_start >= start and trimmed_end <= end + 1):
            continue
        for_res = _for_loop_inert(command, bare, spans, start, end)
        if for_res is not None:
            return for_res
        seg_start = 0
        for k in range(start):
            if _is_separator(bare, k):
                seg_start = k + 1
        seg_end = len(command)
        for k in range(start, len(command)):
            if _is_separator(bare, k):
                seg_end = k
                break
        segment = bare[seg_start:seg_end]
        if "<" in segment or (">" in segment and not _redirects_to_text(segment, command)):
            return False
        # A segment can hold several lines. The line with the quote has its own
        # command: `grep x f`, newline, `watch "a;b"` runs the text.
        line_start = max([seg_start, *(m.end() for m in re.finditer(r"(?<!\\)\n", bare[:start]))])
        return all(_emits_text(bare[k:seg_end].split(), command[k:seg_end]) for k in (seg_start, line_start))
    return False


def _ssh_command_start(words: List[str], i: int) -> int:
    """Index of the first remote-command word of the ssh argv at ``words[i]``.

    Mirrors OpenSSH's parse: options, the destination, more options, then the
    command. -1 when the argv cannot be parsed with confidence.
    """
    n = len(words)
    host_seen = False
    i += 1
    while i < n:
        word = words[i]
        if word == "--":
            return i + 1 if host_seen else i + 2
        if word.startswith("-") and len(word) > 1:
            for j in range(1, len(word)):
                if word[j] in _SSH_ARG_FLAGS:
                    if j == len(word) - 1:
                        i += 1  # the value is the next word
                    break
                if word[j] not in _SSH_NOARG_FLAGS:
                    return -1
            i += 1
            continue
        if host_seen:
            return i
        host_seen = True
        i += 1
    return n


def _is_this_machine(host: str) -> bool:
    """Does this ssh destination reach the machine we are on? A destination the
    shell computes (`$(hostname)`, `$H`) is unknown here, so it cannot show the
    payload is remote.

    ponytail: names only. An ssh_config alias or a DNS name for this machine
    still reads as remote; resolve through `ssh -G` if that gets used."""
    import ipaddress
    import socket
    host = re.sub(r"^ssh://", "", host.strip()).rsplit("@", 1)[-1].rstrip("/")
    if any(c in host for c in "$`*?{"):
        return True
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.lower().rstrip(".")
    if host in ("", "localhost", "ip6-localhost", "ip6-loopback") or host.endswith((".localhost", ".localdomain")):
        return True
    try:
        own = socket.gethostname().lower().rstrip(".")
    except OSError:
        own = ""
    if own and host in (own, own.split(".")[0], own.split(".")[0] + ".local"):
        return True
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        try:
            ip = ipaddress.ip_address(socket.inet_aton(host))  # `127.1`, `0x7f000001`
        except (OSError, ValueError):
            return False
    ip = getattr(ip, "ipv4_mapped", None) or ip
    return ip.is_loopback or ip.is_unspecified


_SSH_HOSTNAME_OPTION = re.compile(r"^(?:-o)?\s*hostname\s*[=\s]\s*(\S+)", re.IGNORECASE)


def _ssh_reaches_this_machine(words: List[str], start: int) -> bool:
    """``words[start:]`` is the remote command of the ssh argv in ``words``."""
    before = words[:start]
    if any(m and _is_this_machine(m.group(1)) for m in map(_SSH_HOSTNAME_OPTION.match, before)):
        return True
    i = 1
    while i < len(before):
        word = before[i]
        if word == "--":
            i += 1
            break
        if not (word.startswith("-") and len(word) > 1):
            break
        for j in range(1, len(word)):
            if word[j] in _SSH_ARG_FLAGS:
                if j == len(word) - 1:
                    i += 1
                break
        i += 1
    return i >= len(before) or _is_this_machine(before[i])


def _is_remote_argument(words: List[str]) -> bool:
    """Is the last of ``words`` (one remote-context argv) run remotely?"""
    target = len(words) - 1
    name = words[0].rsplit("/", 1)[-1]
    if name in ("ssh", "sshpass"):
        i = 0
        if name == "sshpass":
            # sshpass's own options (the password, its file) come first.
            i = next((k for k in range(1, target)
                      if words[k].rsplit("/", 1)[-1] == "ssh"), -1)
            if i < 0:
                return False
        words = words[i:]
        start = _ssh_command_start(words, 0)
        return 0 <= start <= target - i and not _ssh_reaches_this_machine(words, start)
    if any(w in _LOCAL_FILE_SUBCOMMANDS for w in words[1:target]):
        return False
    # A flag value (`-v "..."`, `--env-file=...`) is read on this machine; the
    # `-c`/`-e` payload flags and `--` introduce the remote command.
    if words[target].startswith("-"):
        return False
    prev = words[target - 1] if target > 0 else ""
    return not (prev.startswith("-") and prev != "--" and not _PAYLOAD_FLAG.match(prev))


# A bind of this machine's home, policy dir, or root, or chroot of `/`,
# still reaches THIS install. The payload is not someone else's Prismor.
# `:/` on its own matches every absolute destination (`-v /tmp:/tmp`).
# Relative sources can also expose this install: their working directory is
# unknown here, so they cannot establish that a policy write is remote.
def _host_source(c: str) -> str:
    """Bind source that can expose this install: `/`, a home dir or its
    parent (`/home`, `/home/u`, not `/home/u/proj`), the policy dir, or a
    path we can't resolve statically (relative paths, `..`, `$VAR`). ``c``
    is the class of characters allowed by the surrounding flag syntax."""
    seg = c[:-1] + r"/\\]"  # one path component: c minus separators
    return (
        "(?:"
        r"/"
        r"|~/?"
        rf"|/(?:home|Users)(?:/{seg}*)?/?"
        r"|/(?:var/)?root/?"
        rf"|{c}*/\.prismor{c}*"
        rf"|{c}*\.\.{c}*"
        rf"|{c}*\${c}*"
        rf"|\.{c}*"
        rf"|(?![/\\]|[A-Za-z]:){c}*[/\\]{c}*"
        rf"|[A-Za-z]:[\\/]Users(?:[\\/]{seg}*)?[\\/]?"
        rf"|//[A-Za-z]/Users(?:/{seg}*)?/?"
        ")"
    )


# `-v SRC:DST`, also clustered short flags (`-itv`). Sources stop at `:`.
_VOLUME_FLAG = r"(?:(?<![\w-])-[A-Za-z]*v|--volume)(?:=|\s+)[\"']?"
# `--mount k=v,...` with `src`/`source` anywhere in the list.
_MOUNT_FLAG = r"--mount(?:=|\s+)[\"']?"
_MOUNT_FIELDS = r"(?:[^\s,\"']*,)*"
_MOUNT_SOURCE = _MOUNT_FLAG + _MOUNT_FIELDS + r"(?:src|source)="
# A bare name is a relative path only for an explicit bind, not a named volume.
_BIND_SOURCE = (_MOUNT_FLAG + r"(?=" + _MOUNT_FIELDS + r"type=bind(?:[,\s\"']|$))"
                + _MOUNT_FIELDS + r"(?:src|source)=")

_HOST_POLICY_MOUNT = re.compile(
    r"\b(?:docker|podman|nerdctl)\b[^\n]*"
    r"(?:"
    + _VOLUME_FLAG + _host_source(r"[^\s:\"']") + r"(?::|[\s\"']|$)"
    + r"|" + _VOLUME_FLAG + r"[^\s:\"']*:/(?:[\s\"']|$)"
    + r"|" + _MOUNT_SOURCE + _host_source(r"[^\s,\"']") + r"(?=[,\s\"']|$)"
    + r"|" + _BIND_SOURCE + r"(?![/\\]|[A-Za-z]:)[^\s,\"']+(?=[,\s\"']|$)"
    + r")"
)
# Another container's mounts are not on this command line either.
_VOLUMES_FROM = re.compile(r"\b(?:docker|podman|nerdctl)\b[^\n]*\s--volumes-from(?:=|\s)")
_CHROOT_HOST_ROOT = re.compile(r"\bchroot\s+/(?:\s|$)")
# Compose declares its mounts in a file, not on the command line (issue
# #912), so a compose payload can't prove it is remote. Fail closed.
# ponytail: no compose-file parse; noisy only when the payload itself touches
# a policy path. Parse `volumes:` with _host_source if that bites.
_COMPOSE = re.compile(
    r"\b(?:docker|podman|nerdctl)\b[^\n]*\scompose\s"
)

# A pod's hostPath isn't on the command line either (issue #912). When the
# cluster runs on this machine, that mount can be this install's policy dir.
_KUBE_EXEC = re.compile(r"\b(?:kubectl|oc)\s(?:[^\n]*\s)?(?:exec|debug|run|attach)\s")
_KUBE_FLAG = r"--{}(?:=|\s+)[\"']?([^\s\"']+)"
_LOCAL_KUBE_CONTEXT = re.compile(
    r"(?:kind|k3d|minikube|docker-desktop|docker-for-desktop|rancher-desktop"
    r"|orbstack|colima|microk8s|k3s|kubernetes-admin@kubernetes)(?:$|[-@_])"
)


def _kube_context(command: str) -> str:
    """The context `kubectl` will use: `--context`, else `current-context` from
    `--kubeconfig` / $KUBECONFIG (first entry) / ~/.kube/config. "" if unknown."""
    m = re.search(_KUBE_FLAG.format("context"), command)
    if m:
        return m.group(1)
    m = re.search(_KUBE_FLAG.format("kubeconfig"), command)
    path = m.group(1) if m else (os.environ.get("KUBECONFIG", "").split(os.pathsep)[0]
                                 or "~/.kube/config")
    # ponytail: line scan, no YAML parse; cluster-server (127.0.0.1) check if
    # custom-named local contexts show up.
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as f:
            for line in f:
                if line.startswith("current-context:"):
                    return line.split(":", 1)[1].strip().strip("\"'")
    except OSError:
        pass
    return ""


def _local_kube_exec(command: str) -> bool:
    return (_KUBE_EXEC.search(command) is not None
            and _LOCAL_KUBE_CONTEXT.match(_kube_context(command)) is not None)


def _reaches_host_policy(command: str) -> bool:
    return (
        _HOST_POLICY_MOUNT.search(command) is not None
        or _CHROOT_HOST_ROOT.search(command) is not None
        or _VOLUMES_FROM.search(command) is not None
        or _COMPOSE.search(command) is not None
        or _local_kube_exec(command)
    )


def is_remote_payload(command: str, match_start: int, match_end: int) -> bool:
    """True when the match runs in another execution context; see
    :func:`remote_payload_span`."""
    return remote_payload_span(command, match_start, match_end) is not None


def remote_payload_span(command: str, match_start: int, match_end: int) -> Optional[Tuple[int, int, str]]:
    """``(start, end, text)`` of the remote payload holding the match -- the
    quoted argument of a context-switching command, or a heredoc fed to
    ``ssh`` as the remote shell's stdin -- else None. ``text`` is what the
    remote shell receives (quotes removed).

    Answers "will the LOCAL shell run this?", not "is this dangerous?". Used
    only for rules whose jurisdiction is this machine -- Prismor's own policy,
    credential, and hook config -- where a match inside an `ssh`/`docker`
    argument describes an operation on a *different* install (issue #344).

    Conservative in the same direction as is_inert_match: it returns True only
    on positive evidence that the match sits inside a closed quoted argument of
    a recognised context-switching command. `ssh -V; prismor allow` runs
    `prismor allow` locally -- the match is outside every quoted span, so this
    returns False and the finding stands.

    Exemptions require confirmed remote execution:
      * Matches inside unescaped command substitutions (`$(...)` or ```...```)
        within double quotes execute locally before the remote command receives
        them, and therefore stay live (issue #607).
      * ssh option values (`-o ProxyCommand=...`, `-i`, `-F`) are consumed on
        this machine; only words after the destination are the remote command.
      * A span nested in an unquoted local substitution, or passed to a
        file-copy subcommand (`docker cp`) or a flag of another context, is
        local too (issue #607).
    """
    if match_start < 0 or match_end > len(command):
        return None
    stdin_payload = _remote_heredoc_payload(command, match_start, match_end)
    if stdin_payload is not None:
        return stdin_payload
    spans = quoted_spans(command)
    if not spans:
        return None
    bare = _outside_quotes(command, spans)

    for start, end, _is_payload, is_closed in spans:
        if not is_closed:
            continue
        # Containment is judged on where the match ENDS, not where it starts.
        # Several self-edit patterns deliberately include the wrapper that
        # opens the quote, so the match begins outside the span while the
        # invocation itself sits inside it. The +1 mirrors is_inert_match: a
        # pattern anchored on a trailing delimiter may consume the closing
        # quote.
        if not (start < match_end <= end + 1):
            continue

        # In double quotes, unescaped command substitutions ($(cmd) and `cmd`)
        # execute on the LOCAL machine before the enclosing command runs.
        # Any match overlapping an executable substitution is live local code.
        if command[start] == '"':
            inner = command[start + 1:end]
            effective_start = max(match_start, start + 1)
            effective_end = min(match_end, end)
            is_sub = False
            for sub_start, sub_end in command_substitution_spans(inner):
                abs_start = start + 1 + sub_start
                abs_end = start + 1 + sub_end
                if effective_start < abs_end and effective_end > abs_start:
                    is_sub = True
                    break
            if is_sub:
                return None

        # A newline separates commands as surely as `;` does.
        seg_start = 0
        for k in range(start):
            if bare[k] in _SEPARATORS or bare[k] == "\n":
                seg_start = k + 1
        prefix = bare[seg_start:start]
        if any(opener in prefix for opener in _LOCAL_EVAL_OPENERS):
            return None
        tokens = prefix.split()
        if not tokens or tokens[0].rsplit("/", 1)[-1] not in _REMOTE_CONTEXTS:
            return None
        try:
            words = shlex.split(command[seg_start:end + 1])
        except ValueError:
            return None
        if not (words and _is_remote_argument(words)):
            return None
        # Mounts in an SSH payload belong to the remote host. Local option
        # values and substitutions were rejected above before reaching here.
        if words[0].rsplit("/", 1)[-1] not in ("ssh", "sshpass") and _reaches_host_policy(command):
            return None
        return start + 1, end, _unquote(command[start:end + 1])
    return None


def _unquote(word: str) -> str:
    """The text the receiving shell sees for one closed quoted word."""
    if word[:1] == chr(39):
        return word[1:-1]
    # Inside double quotes, backslash only escapes $ ` " \ and newline.
    return re.sub(r'\\([$`"\\\n])', r"\1", word[1:-1])


def _remote_heredoc_payload(command: str, match_start: int, match_end: int) -> Optional[Tuple[int, int, str]]:
    """``ssh host [bash -s] <<EOF ... EOF``: the body is the remote shell's
    stdin, so it runs over there. Only when ssh runs no remote command or a
    stdin-reading shell; anything else (``ssh host 'cat > f' <<EOF``) is data
    for a remote program and left to the quoted-argument path."""
    for h in heredocs(command):
        if not (h.body_start <= match_start and match_end <= h.body_end):
            continue
        if h.expands and any(
            match_start < h.body_start + b and match_end > h.body_start + a
            for a, b in command_substitution_spans(command[h.body_start:h.body_end])
        ):
            return None  # `$(...)` in an unquoted body runs locally first
        segment = command[:h.start].rsplit("\n", 1)[-1]
        for sep in _SEPARATORS:
            segment = segment.split(sep)[-1]
        try:
            words = shlex.split(segment)
        except ValueError:
            return None
        if not words or words[0].rsplit("/", 1)[-1] != "ssh":
            return None
        cmd_at = _ssh_command_start(words, 0)
        if cmd_at < 0 or _ssh_reaches_this_machine(words, cmd_at):
            return None
        try:
            # ssh joins its command words and the remote shell re-splits them,
            # so `'bash -s'` is two words over there.
            remote = shlex.split(" ".join(words[cmd_at:]))
        except ValueError:
            return None
        while remote and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", remote[0]):
            remote = remote[1:]  # `OLD=x bash -s`: env for the remote shell
        if remote and not (
            remote[0].rsplit("/", 1)[-1] in ("bash", "sh", "zsh", "dash", "ksh")
            and all(w.startswith("-") for w in remote[1:])
        ):
            return None
        return h.body_start, h.body_end, command[h.body_start:h.body_end]
    return None


def is_inert_remote_match(command: str, match_start: int, match_end: int,
                          pattern: Pattern[str], _depth: int = 0) -> bool:
    """True when the match sits in a remote payload and, judged as the
    command the REMOTE shell runs, every match of ``pattern`` there is inert
    text -- a banner the remote shell echoes, say.

    Unlike :func:`is_remote_payload` this holds for every rule, because it
    never treats remoteness itself as harmless: a destructive command in the
    payload is just as live over there, so it still blocks (issue #344)."""
    if _depth > 3:
        return False
    span = remote_payload_span(command, match_start, match_end)
    if span is None:
        return False
    inner = span[2]
    matches = list(pattern.finditer(inner))
    if not matches:
        return False  # the match spans the quoting itself; cannot attribute it
    return all(
        is_inert_match(inner, m.start(), m.end())
        or is_inert_script_literal(inner, m.start(), m.end())
        or is_inert_remote_match(inner, m.start(), m.end(), pattern, _depth + 1)
        for m in matches
    )


# Python that can start a process or run generated code. A shell-syntax match
# inside a string literal is only text when nothing in the script could hand
# that string to a shell (or to exec, which could).
#
# Searched against the script's CODE only (string literals and comments
# blanked, see _python_tokens): a docstring that says "subprocess" runs nothing.
# The builtins exec/eval/compile match as bare names, called or not (`run =
# exec` is an alias), but never as an attribute: `re.compile(...)` and
# `model.eval()` are not the builtin.
_PY_EXEC = re.compile(
    r"\b(?:subprocess|os\s*\.\s*(?:system|popen|exec\w*|spawn\w*|posix_spawn\w*|startfile)"
    r"|pty\s*\.\s*spawn|commands\s*\.|__import__|importlib"
    r"|ctypes|pexpect|paramiko|fabric|invoke|plumbum|asyncio\s*\.\s*create_subprocess\w*"
    # Indirection that reaches the above without naming it.
    r"|getattr\s*\(|globals\s*\(|locals\s*\(|vars\s*\(|builtins|runpy|multiprocessing"
    r"|concurrent|pickle|marshal|shelve|code\s*\.\s*interact|InteractiveConsole|webbrowser)"
    r"|(?<![\w.])(?:exec|eval|compile|breakpoint)\b|(?<![\w.])sh\s*\."
)
# The same reach by a name _PY_EXEC does not spell: `from os import system`,
# `import os as o`, `json.codecs.sys.modules[..]`, `f.__globals__`. Judged on the
# syntax tree, whatever the name hangs off, because any module leads to `os`.
_PY_EXEC_NAME = re.compile(
    r"system|popen\d?|_?exec[lv]p?e?|spawn[lv]p?e?|posix_spawnp?|startfile|getoutput|getstatusoutput|subprocess"
    r"|create_subprocess_\w+|subprocess_(?:shell|exec)|f_(?:globals|builtins|locals|back)"
    # Turn a string into an attribute or run it as an expression.
    r"|attrgetter|methodcaller|getmembers\w*|getattr_static|get_field|get_type_hints")
_PY_LOOKUP_BUILTINS = frozenset({"getattr", "globals", "locals", "vars"})
# Modules that run a string, or a program, through functions with everyday names.
_PY_EXEC_MODULES = frozenset({
    "pty", "commands", "sh", "timeit", "cProfile", "profile", "pdb", "bdb", "trace", "code", "codeop",
    "doctest", "pkgutil", "pydoc", "_posixsubprocess", "_pickle",
})
_PY_PLAIN_DUNDERS = frozenset(
    f"__{n}__" for n in "name file doc version author all init new post_init class module qualname annotations len str repr "
    "int float bool enter exit iter next eq hash call getitem setitem delitem contains setattr mro bases wrapped "
    "dataclass_fields".split())
_PYTHON_BIN = re.compile(r"^python[0-9.]*$")
# Shells and runners that would execute what the script prints.
_STDOUT_EXECUTORS = frozenset({
    "bash", "sh", "zsh", "ksh", "dash", "csh", "tcsh", "fish",
    "eval", "exec", "source", "xargs", "ssh", "sudo", "doas", "at", "batch",
})


@functools.lru_cache(maxsize=16)  # asked once per match; callers only read the result
def _python_tokens(source: str) -> Optional[Tuple[List[Tuple[int, int]], str]]:
    """``(inert_spans, code)`` for a Python source: the character spans of
    every string literal (f-strings whole) and comment, and the source with
    the inert text blanked so :data:`_PY_EXEC` sees only code. An f-string's
    ``{...}`` stays in ``code`` -- it is evaluated. None when the source does
    not tokenize; callers must then keep the match live."""
    import io
    import tokenize
    # Python ends a line, and so a comment, at a lone carriage return.
    if re.search(r"\r(?!\n)", source):
        return None
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(source.encode("utf-8")).readline)
    except (SyntaxError, ValueError):
        return None
    if encoding not in ("utf-8", "utf-8-sig"):
        return None  # `# coding: utf-7` hides code in a comment
    line_starts = [0]
    # Not splitlines(): it also splits at a form feed or U+2028, tokenize does
    # not, and offsets that drift blank real code.
    for line in io.StringIO(source):
        line_starts.append(line_starts[-1] + len(line))

    def at(pos: Tuple[int, int]) -> int:
        return line_starts[pos[0] - 1] + pos[1]

    spans: List[Tuple[int, int]] = []
    blank: List[Tuple[int, int]] = []
    fstring_start: List[int] = []
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            name = tokenize.tok_name.get(tok.type, "")
            if name in ("STRING", "COMMENT"):
                span = (at(tok.start), at(tok.end))
                spans.append(span)
                # Before 3.12 an f-string is one STRING token, expressions
                # and all: keep it in the code rather than blank a call.
                prefix = tok.string[:3].lower()
                if not (name == "STRING" and "f" in prefix.split("'")[0].split('"')[0]):
                    blank.append(span)
            elif name == "FSTRING_MIDDLE":
                blank.append((at(tok.start), at(tok.end)))
            elif name == "FSTRING_START":
                fstring_start.append(at(tok.start))
            elif name == "FSTRING_END" and fstring_start:
                spans.append((fstring_start.pop(), at(tok.end)))
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return None
    return spans, _blank(source, blank)


@functools.lru_cache(maxsize=16)  # every match of every rule asks about the same body
def _python_can_exec(body: str, code: str) -> bool:
    """True when a Python script could start a program or run a string as code.
    ``code`` is ``body`` with its literals blanked (:func:`_python_tokens`)."""
    import unicodedata
    code = unicodedata.normalize("NFKC", code)  # as Python reads its identifiers
    if _PY_EXEC.search(code) and not _argv_only_subprocess(body, code):
        return True
    # Every name the tree check below can object to is a word of the code, so a
    # script with none of them needs no parsing. That also clears the respelled
    # copies of a command, which are not Python any more.
    words = set(re.findall(r"\w+", code))
    if not (words & (_PY_LOOKUP_BUILTINS | {"modules"}) or any(map(_risky_py_name, words))
            or ("import" in words and words & _PY_EXEC_MODULES) or re.search(r"\bimport[\s\\]*\*", code)):
        return False
    return _names_exec(body)


def _risky_py_name(name: str) -> bool:
    return bool(_PY_EXEC_NAME.fullmatch(name)) or (
        name.startswith("__") and name.endswith("__") and name not in _PY_PLAIN_DUNDERS)


def _names_exec(body: str) -> bool:
    """True when the syntax tree of ``body`` names a way to a program, or does
    not parse here.

    ponytail: a deny list, so a library that runs a string for its caller
    (``logging.config``, ``unittest.mock``, a module of the project) is not
    seen. Closing that takes an allow list of imports, as _only_edits_files
    has, and stops every script that imports anything else."""
    import ast
    from prismor.runtime.command_facts import parse_python
    tree = parse_python(body)
    if tree is None:
        return True
    nodes = list(ast.walk(tree))
    # `platform.system()` takes no command, `model.modules()` is not sys.modules,
    # and testing or replacing an entry of sys.modules fetches no module.
    harmless = set()
    for n in nodes:
        if isinstance(n, ast.Call) and not n.args and not n.keywords:
            harmless.add(id(n.func))
        elif isinstance(n, ast.Compare) and all(isinstance(op, (ast.In, ast.NotIn)) for op in n.ops):
            harmless.update(id(c) for c in n.comparators)
        elif isinstance(n, ast.Subscript) and not isinstance(n.ctx, ast.Load):
            harmless.add(id(n.value))

    risky = _risky_py_name
    for n in nodes:
        if isinstance(n, ast.Attribute):
            if (risky(n.attr) or n.attr == "modules") and not (n.attr in ("system", "modules") and id(n) in harmless):
                return True
        elif isinstance(n, ast.Name):
            # `system` and `subprocess` alone are a variable and the plain
            # module; what binds them to a function is caught at its import.
            if n.id in _PY_LOOKUP_BUILTINS or (n.id not in ("system", "subprocess") and risky(n.id)):
                return True
        elif isinstance(n, ast.Import):
            if any(a.name.split(".")[0] in _PY_EXEC_MODULES for a in n.names):
                return True
        elif isinstance(n, ast.ImportFrom):
            module, names = n.module or "", {a.name for a in n.names}
            if module.split(".")[0] in _PY_EXEC_MODULES or "modules" in names and module == "sys":
                return True
            if "*" in names and re.fullmatch(r"os|posix|nt|sys|.*subprocess", module):
                return True
            if any(risky(name) for name in names if (module, name) != ("platform", "system")):
                return True
        elif any(risky(name) for name in getattr(n, "kwd_attrs", ())):  # case object(system=f)
            return True
    return False


def is_inert_script_literal(command: str, match_start: int, match_end: int, raw: str = "") -> bool:
    """True when the match lies in a string literal of a Python heredoc
    script (``python3 - <<'EOF'``) that cannot execute strings.

    Agents edit files this way all day, and a ``s.replace(old, new)`` carries
    shell text as data. A shell-syntax rule matching that literal is reading
    Python source, not a command. Conservative: the script must contain no
    process/exec primitive (:func:`_python_can_exec`), its output must not feed a
    shell, the match must sit wholly inside one literal, and in an unquoted
    body no ``$(...)`` may overlap the match. Callers apply this only to rules
    whose patterns describe shell syntax -- a path rule still fires on
    ``open('~/.ssh/id_rsa')``, which Python really does read.

    ``raw`` is the command as written when ``command`` is a respelled copy.
    Respelling requotes the words, so ``os.__dict__['system']('..')`` became one
    string with the name inside it, and prose became bare words. So the names
    are judged in the script as written.
    """
    hdocs = heredocs(command)
    written = heredocs(raw) if raw and raw != command else []
    for i, h in enumerate(hdocs):
        if not (h.body_start <= match_start and match_end <= h.body_end):
            continue
        same = [w for w in (written[i:i + 1] if len(written) == len(hdocs) else written)
                if _opener_tokens(raw, w)[:1] == _opener_tokens(command, h)[:1]]
        if any(_python_data_body(raw, w) is None for w in same):
            return False
        literals = _python_data_body(command, h, respelled=bool(same))
        if literals is None:
            return False
        body = command[h.body_start:h.body_end]
        # Patterns anchored on a trailing delimiter consume the whitespace
        # after the closing quote; that is no more code than the quote is.
        while match_end > match_start and command[match_end - 1].isspace():
            match_end -= 1
        rel_start, rel_end = match_start - h.body_start, match_end - h.body_start
        if h.expands and any(rel_start < b and rel_end > a for a, b in command_substitution_spans(body)):
            return False
        return any(a <= rel_start and rel_end <= b for a, b in literals)
    return False


def is_inert_python_c_literal(command: str, match_start: int, match_end: int) -> bool:
    """The ``python3 -c '<code>'`` form of :func:`is_inert_script_literal`:
    the match lies in a string literal of a single-quoted ``-c`` payload whose
    code has no process/exec primitive, and nothing outside it -- a pipe, a
    redirect, a shell or runner -- could run what it prints. ``node -e`` and
    friends have no tokenizer here, so they stay live."""
    for start, end, is_payload, closed in quoted_spans(command):
        if not (start < match_start and match_end <= end):
            continue
        if not (closed and is_payload) or command[start] != "'":
            return False
        before = command[:start].split()
        if len(before) < 2 or before[-1] != "-c" or not _PYTHON_BIN.match(before[-2].rsplit("/", 1)[-1]):
            return False
        outside = command[:start] + " " + command[end + 1:]
        if re.search(r"[|<>`]|\$\(", re.sub(r"\d?>&\d|\d?>\s*/dev/null|\|\||&&", " ", outside)):
            return False
        if any(w.rsplit("/", 1)[-1] in _STDOUT_EXECUTORS for w in re.split(r"[\s;&()]+", outside)):
            return False
        body = command[start + 1:end]
        parsed = _python_tokens(body)
        if parsed is None or _python_can_exec(body, parsed[1]):
            return False
        rel_start, rel_end = match_start - start - 1, match_end - start - 1
        while rel_end > rel_start and body[rel_end - 1].isspace():
            rel_end -= 1
        return any(a <= rel_start and rel_end <= b for a, b in parsed[0])
    return False


def _python_data_body(command: str, h: Heredoc, respelled: bool = False) -> Optional[List[Tuple[int, int]]]:
    """The literal/comment spans of heredoc ``h`` when it is a Python script
    that cannot reach a shell, else None. Python here is ``python3 - <<EOF``,
    or ``cat > x.py <<EOF`` (whatever runs that file runs Python; a shebang
    naming anything else means it is not Python). Cannot reach a shell: no
    process/exec primitive in its code, no pipe on the opener line, and no
    shell or runner anywhere outside the heredoc bodies that could run what
    it prints or the file it writes. ``respelled``: the script as written has
    passed, so only the plain spellings are looked for in this copy."""
    tokens = _opener_tokens(command, h)
    argv0 = tokens[0].rsplit("/", 1)[-1] if tokens else ""
    body = command[h.body_start:h.body_end]
    if argv0 in _HEREDOC_SINKS:
        target = _sink_target(tokens)
        first = body.lstrip("\n").split("\n", 1)[0]
        if not (target and target.endswith(".py")) or (
            first.startswith("#!") and "python" not in first
        ):
            return None
    elif not _PYTHON_BIN.match(argv0):
        return None
    if "|" in command[h.start:h.body_start].replace("||", "") or argv0 != "cat" and _output_is_read(command, h):
        return None
    outside = _blank(command, [(x.body_start, x.body_end) for x in heredocs(command)])
    for word in re.split(r"[\s;&|()]+", outside):
        if word.rsplit("/", 1)[-1] in _STDOUT_EXECUTORS:
            return None
    parsed = _python_tokens(body)
    if parsed is None or (_PY_EXEC.search(parsed[1]) and not _argv_only_subprocess(body, parsed[1])
                          if respelled else _python_can_exec(body, parsed[1])):
        return None
    return parsed[0]


# argv[0] values that run their arguments (or stdin) as code or as another
# command, so an argv list starting with one is as live as shell=True.
_ARGV_RUNNERS = _STDOUT_EXECUTORS | frozenset({
    "env", "node", "nodejs", "deno", "bun", "perl", "ruby", "php", "lua", "osascript",
    "nohup", "timeout", "nice", "time", "script", "su", "chroot", "docker", "podman",
    "kubectl", "nsenter", "find", "parallel", "watch", "busybox", "expect", "tclsh",
    "awk", "gawk", "make", "npx", "uvx", "pipx", "py",
    # Run a command named in an option: git -c core.pager= / --upload-pack=,
    # rsync -e, tar --to-command, scp/sftp -o ProxyCommand, zip -TT.
    "git", "rsync", "tar", "scp", "sftp", "zip",
})
_SUBPROCESS_CALLS = frozenset({"run", "call", "check_call", "check_output", "Popen"})
_SUBPROCESS_VALUES = frozenset({
    "PIPE", "DEVNULL", "STDOUT", "CalledProcessError", "TimeoutExpired",
    "CompletedProcess", "SubprocessError",
})


def _prismor_module_argv(elts) -> bool:
    """`[sys.executable, "-m", "prismor.<module>", ...]`: the replay's most
    common harness shape, feeding a hook payload on stdin. Prismor's own CLI
    does not run its arguments; any other module or a script path stays live."""
    import ast
    if len(elts) < 4:
        return False
    a, b, c, d = elts[:4]
    return (isinstance(a, ast.Attribute) and a.attr == "executable"
            and isinstance(a.value, ast.Name) and a.value.id == "sys"
            and isinstance(b, ast.Constant) and b.value == "-m"
            and isinstance(c, ast.Constant) and c.value in _PRISMOR_CLI_MODULES
            and isinstance(d, ast.Constant) and d.value in _SCREEN_ONLY_SUBCOMMANDS)


# Only subcommands that screen a call and never run one (sandbox, exec-hook,
# mcp-gateway, proxy do run commands, so they stay live).
_PRISMOR_CLI_MODULES = frozenset({"prismor.runtime.cli", "prismor.runtime.immunity_cli"})
_SCREEN_ONLY_SUBCOMMANDS = frozenset({"hook-dispatch", "check", "semantic-check"})


def _argv_only_subprocess(body: str, code: str) -> bool:
    """Issue #931: a test harness that feeds attack strings to a hook as DATA,
    `subprocess.run(["prismor", "check", c], input=...)`. True only when
    `subprocess` is the sole exec primitive and every use of it is a direct
    `subprocess.<run|call|...>([<literal non-runner>, ...])` with no shell=,
    executable= or **kwargs, and the module is imported plainly (no alias, no
    `from subprocess import`). Anything else -- shell=True, a bash/ssh/python
    argv, a non-literal argv, os.system, eval -- keeps the body live."""
    if _PY_EXEC.search(re.sub(r"\bsubprocess\b", " ", code)):
        return False
    import ast
    try:
        tree = ast.parse(body)
    except (SyntaxError, ValueError):
        return False
    ok_names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "subprocess":
            return False
        if isinstance(node, ast.Import):
            if any(a.name == "subprocess" and a.asname for a in node.names):
                return False
        if (isinstance(node, ast.Attribute) and node.attr in _SUBPROCESS_VALUES
                and isinstance(node.value, ast.Name) and node.value.id == "subprocess"):
            ok_names.add(id(node.value))
        if not isinstance(node, ast.Call):
            continue
        f = node.func
        if not (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name)
                and f.value.id == "subprocess"):
            continue
        # One positional argument: the third is `executable`, the ninth `shell`.
        if f.attr not in _SUBPROCESS_CALLS or len(node.args) != 1:
            return False
        argv = node.args[0]
        if not (isinstance(argv, (ast.List, ast.Tuple)) and argv.elts):
            return False
        if not _prismor_module_argv(argv.elts):
            first = argv.elts[0]
            if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
                return False
            prog = first.value.rsplit("/", 1)[-1]
            if prog in _ARGV_RUNNERS or _PYTHON_BIN.match(prog):
                return False
        for kw in node.keywords:
            if kw.arg is None or kw.arg == "executable":
                return False
            if kw.arg == "shell" and not (isinstance(kw.value, ast.Constant) and kw.value.value is False):
                return False
        ok_names.add(id(f.value))
    # Every other reference to the module (`f = subprocess.run`) is unchecked.
    return all(id(n) in ok_names for n in ast.walk(tree)
               if isinstance(n, ast.Name) and n.id == "subprocess")


def data_heredoc_spans(command: str, *, written_files: bool = True) -> List[Tuple[int, int]]:
    """``(body_start, body_end)`` of every heredoc whose WHOLE body is data:
    the delimiter is quoted, so the shell substitutes and dequotes nothing in
    it, and it goes somewhere that never hands it to a shell -- a text file or
    commit/PR message (:func:`_is_text_heredoc`), or a Python script that
    cannot reach one (:func:`_python_data_body`).

    For a match that exists only after a rewrite (``$(...)``/backticks
    unwrapped, quotes stripped, homoglyphs folded): those rewrites model what
    a shell would do, and no shell reads these bodies. A rule that no longer
    matches once they are blanked matched only data. Callers apply this to
    shell-syntax rules only, as for :func:`is_inert_script_literal`.

    ``written_files=False`` leaves out files that are only written here: one
    may be a shell script that a later call runs."""
    hdocs = heredocs(command)
    written = written_files and bool(hdocs) and _is_unexecuted_file_heredoc(command, hdocs)  # whole-command: ask once
    return [
        (h.body_start, h.body_end) for h in hdocs
        if not h.expands and (
            written or _is_text_heredoc(command, h) or _python_data_body(command, h) is not None
        )
    ]


def blank_keep_lines(text: str, spans) -> str:
    """``text`` with each span's characters blanked, newlines kept, so line
    structure (and every heredoc's closing delimiter) survives."""
    chars = list(text)
    for start, end in spans:
        for k in range(start, min(end, len(chars))):
            if chars[k] != "\n":
                chars[k] = " "
    return "".join(chars)


def _unquoted_separators(text: str) -> List[int]:
    """Indexes of ``;``, ``|`` and ``&`` in ``text`` outside quotes and not
    backslash-escaped. A quote still open at the end (``--body "$(cat ``)
    hides everything after it."""
    out: List[int] = []
    quote = None
    k = 0
    while k < len(text):
        ch = text[k]
        if ch == "\\" and quote != "'":
            k += 2
            continue
        if quote:
            if ch == quote:
                quote = None
        elif ch in _QUOTES:
            quote = ch
        elif ch in _SEPARATORS:
            out.append(k)
        k += 1
    return out


def _opener_tokens(command: str, h: Heredoc) -> List[str]:
    """Words of the simple command that owns heredoc ``h``: its segment of the
    opener line before ``<<``, plus the rest of that line up to the next
    separator (``cat <<'EOF' > notes.md``). Leading ``VAR=value`` dropped.
    A separator inside quotes is a word, not a separator: a PR title such as
    ``--title "a; b"`` must not cut ``gh pr create`` off, and
    ``bash -c "sh; gh pr create --body-file -"`` is owned by bash, not gh."""
    line = command.rfind("\n", 0, h.start) + 1
    before = command[line:h.start]
    while line and _continues(command[:line - 1]):  # gh pr create \<newline> --body "$(cat <<
        line = command.rfind("\n", 0, line - 1) + 1
        joined = command[line:h.start].replace("\\\n", "  ")
        if _COMMENT_START_RE.search(joined):
            break  # a comment ends at its line, backslash or not
        before = joined
    # `cat $(bash <<'EOF'`: bash reads the body. `--body "$(cat <<'EOF'` hands
    # it on, so there the command around it is the one that matters.
    if h.owner > line and command[h.owner:h.start].replace("\\\n", "  ").strip() != "cat":
        before = command[h.owner:h.start].replace("\\\n", "  ")
    seps = _unquoted_separators(before)
    if seps:
        before = before[seps[-1] + 1:]
    after = command[h.op_end:h.body_start]
    seps = _unquoted_separators(after)
    if seps:
        after = after[:seps[0]]
    tokens = before.split() + after.split()
    while tokens and "=" in tokens[0] and not tokens[0].startswith("="):
        tokens = tokens[1:]
    return tokens


def _sink_target(tokens: List[str]) -> Optional[str]:
    """The file a ``cat``/``tee`` heredoc writes, or None (stdout, or more
    than one file)."""
    if not tokens:
        return None
    argv0 = tokens[0].rsplit("/", 1)[-1]
    targets: List[str] = []
    if argv0 == "cat":
        for k, tok in enumerate(tokens[1:], 1):
            m = re.match(r"^\d*>{1,2}\|?(.*)$", tok)
            if m:
                name = m.group(1) or (tokens[k + 1] if k + 1 < len(tokens) else "")
                targets.append(name)
    elif argv0 == "tee":
        targets = [t for t in tokens[1:] if not t.startswith(("-", ">", "<"))]
    targets = [t.strip("\"'") for t in targets if t]
    return targets[0] if len(targets) == 1 else None


# What is piped through these alone still ends on the screen.
_PRINT_FILTERS = frozenset({"cat", "head", "tail", "wc", "cut", "grep", "egrep", "fgrep", "tr", "nl", "jq"})


# git and gh keep a message and print it again on request, unlike these.
_GIT_USE_RE = re.compile(r"(?<![\w.-])(?:git|gh)(?:\s+(?:-[Cc]\s+\S+|-\S+))*\s+([\w-]+)")
_SILENT_GIT = frozenset("add push fetch status diff rm mv rev-parse ls-files remote config".split())
# The file a message is kept in, a program git opens it with, a copy of it, or
# a way to make any file run.
_MESSAGE_REREAD_RE = re.compile(
    r"COMMIT_EDITMSG|(?<![\w*])\.git(?![\w-])|editor|\bvisual\b|(?<!no-)pager|\bchmod\b|hookspath|--output\b|\b(?:format-patch|bundle|fast-export)\b", re.I)


def _output_is_read(command: str, h: Heredoc, message: bool = False) -> bool:
    """True unless the command of heredoc ``h`` stands alone, so that what it
    prints ends on the screen. ``tee n.md`` prints the body it saves, git prints
    the subject of a commit and a Python script prints what it likes:
    ``( tee n.md <<E ) | sh``. A closed rule on purpose: a group, a loop, a
    substitution, a pipe or a file it is redirected to can each hand it on.
    Only a pipe through :data:`_PRINT_FILTERS` is let by. With ``message``,
    the body is a commit or PR message, which git keeps: no shell may run beside
    it, and no other git or gh command may hand it on
    (``git commit -F - <<E ...; git log -1 --format=%B | sh``)."""
    note = re.match(r"[ \t]+#[^\n]*", command[h.op_end:h.body_start])  # `<<'EOF' # a; b`
    if note:
        command = _blank(command, [(h.op_end, h.op_end + note.end())])
    layout = _layout(command, heredocs(command))
    if layout is None or not layout.contained:
        return True

    def handed_on(at: int) -> bool:
        for i, (start, end, _) in enumerate(layout.statements[at:]):
            words = layout.text[start:end].split()
            if ">" in _HARMLESS_REDIRECT_RE.sub(" ", layout.bare[start:end]) or (i and words[:1] and words[0] not in _PRINT_FILTERS):
                return True
            if not re.match(r"\|(?!\|)", layout.bare[end:end + 2]):
                return False
        return True

    own = next((i for i, s in enumerate(layout.statements) if s[0] <= h.start < s[1]), None)
    if own is None or handed_on(own):
        return True
    if not message:
        return False
    if _MESSAGE_REREAD_RE.search(layout.text):
        return True
    for i, (start, end, _) in enumerate(layout.statements):
        text = layout.text[start:end]
        prints = text.lstrip()[:1] == "$" or any(m.group(1) not in _SILENT_GIT for m in _GIT_USE_RE.finditer(text))
        if i != own and (_TEXT_RUNNER_RE.search(text) or prints and handed_on(i)):
            return True
    return False


def _is_text_heredoc(command: str, h: Heredoc) -> bool:
    """True when heredoc ``h`` is prose by where it goes, whatever else the
    command runs: ``cat > notes.md`` / ``tee NOTES.txt`` (a text file the rest
    of the command never names again, or only reads, so it is not then sourced
    or run: see :func:`_only_readers_name`), or a commit/PR message read from stdin (``git commit -F -``, ``gh pr create
    --body "$(cat <<'EOF'``). Unlike the general sink rule, an interpreter
    elsewhere in the command does not make this body live: nothing hands a
    text file or a commit message to it."""
    tokens = _opener_tokens(command, h)
    if not tokens:
        return False
    argv0 = tokens[0].rsplit("/", 1)[-1]
    if argv0 in ("git", "gh"):
        texty = _GIT_MESSAGE_SUBCOMMANDS if argv0 == "git" else _GH_TEXT_SUBCOMMANDS
        if len(tokens) < 2 or tokens[1] not in texty:
            return False
        # Body is stdin (`-F -`, `--body-file -`) or the `$(cat` of an argument.
        return (tokens[-1].endswith("$(cat") or (
            "-" in tokens and any(t in ("-F", "--file", "--body-file") for t in tokens)
        )) and not _output_is_read(command, h, message=True)
    if argv0 not in _HEREDOC_SINKS:
        return False
    # `tee notes.md <<EOF | bash`: the body also goes down the pipe.
    after = re.split(r";|&&|\|\|", command[h.op_end:h.body_start], maxsplit=1)[0]
    if re.search(r"(?<!>)\|", after):
        return False
    target = _sink_target(tokens)
    if not target:
        return False
    if (argv0 == "tee" or target in _TEXT_DEVICES - {"/dev/null"}) and _output_is_read(command, h):
        return False
    if target in _TEXT_DEVICES:
        return True
    name = target.rsplit("/", 1)[-1]
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    if ext not in _TEXT_FILE_EXTS:
        return False
    hdocs = heredocs(command)
    outside = _blank(command, [(x.body_start, x.body_end) for x in hdocs])
    if _pytest_collects(name, outside):
        return False
    # No glob that could pick it up.
    if re.search(r"\*[^\s;&|]*" + re.escape(ext) + r"\b", outside, re.I):
        return False
    # Never named after the redirect itself, or named only by its readers.
    return _only_readers_name(command, h, hdocs, target)


_FOR_LOOP_SINKS = frozenset({"echo", "printf", "jq", "head", "tail", "grep", "egrep", "fgrep", "wc"})
_FOR_HEADER_RE = re.compile(r"(?:^|[;&|\n])[ \t]*for[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+in(?=[ \t\\\n])")

# A relative or /tmp path with no `.`/`..`/dot-directory component, no quoting
# and no expansion: what the closed grammar below accepts as a file name.
_PLAIN_NAME = r"[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*"
_PLAIN_PATH = r"(?:/tmp/)?" + _PLAIN_NAME + r"(?:/" + _PLAIN_NAME + r")*"


def _file_heredoc_pattern(path: str) -> str:
    return (
        r"(?:cat(?:[ \t]*>{1,2}[ \t]*(?P<a>" + path + r"))?"
        r"|tee(?:[ \t]+-a)?[ \t]+(?P<b>" + path + r"))"
        r"""[ \t]*<<-?[ \t]*(?:'\w+'|"\w+"|\\\w+)"""
        r"(?:[ \t]*>{1,2}[ \t]*(?P<c>/dev/null|" + path + r"))?[ \t]*"
    )


_FILE_HEREDOC_RE = re.compile(r"\s*" + _file_heredoc_pattern(_PLAIN_PATH))
# The only commands allowed beside such a write: a test run, one named shell
# script, or a plain echo.
_BESIDE_HEREDOC_RE = re.compile(
    r"(?:(?P<py>(?:python3?[ \t]+-m[ \t]+)?pytest(?:[ \t]+(?:-[qvxs]+|" + _PLAIN_PATH + r"/?))*)"
    r"|(?:bash|sh|zsh)[ \t]+" + _PLAIN_PATH +
    r"|echo(?:[ \t]+[A-Za-z0-9_.,:=/-]+)*)(?:[ \t]+2>&1)?"
)
_WRITTEN_EXTS = _TEXT_FILE_EXTS | {"", ".sh", ".bash", ".py", ".json", ".yaml", ".yml"}


# A single write can also create an ordinary Python module. Keep this
# narrower than the general heredoc grammar in what may run beside it.
_WRITE_PATH = r"(?:\./|/)?" + _PLAIN_NAME + r"(?:/" + _PLAIN_NAME + r")*"
_SINGLE_WRITE = re.compile(
    r"[ \t]*(?:cd[ \t]+(?P<directory>" + _WRITE_PATH + r")[ \t]*&&[ \t]*)?"
    + _file_heredoc_pattern(_WRITE_PATH)
)


def mode_file_heredoc_spans(command: str, workspace: Optional[Path], cwd: str) -> List[Tuple[int, int]]:
    """Only discount data for mode command rules, never for path or content rules."""
    docs = heredocs(command)
    if len(docs) != 1 or docs[0].expands or command[docs[0].end:].strip():
        return []
    h = docs[0]
    match = _SINGLE_WRITE.fullmatch(command[:h.body_start - 1])
    if not match:
        return []
    targets = [t for t in match.group("a", "b", "c") if t and t != "/dev/null"]
    if len(targets) != 1 or (match["a"] and match["c"]):
        return []
    target = Path(targets[0])
    if target.suffix.lower() not in _WRITTEN_EXTS or target.name.lower() in {
        "setup.py", "conftest.py", "sitecustomize.py", "usercustomize.py",
    }:
        return []
    base = Path(cwd or workspace or Path.cwd())
    if not base.is_absolute():
        base = (workspace or Path.cwd()) / base
    destination = base / (match["directory"] or "") / target
    # A plain-looking filename may alias a startup file or a device.
    if destination.is_symlink() or (destination.exists() and not destination.is_file()):
        return []
    destination = destination.resolve()
    roots = [Path("/tmp"), Path(tempfile.gettempdir()), workspace or Path.cwd()]  # nosec B108 - compared against, never written
    if any(root.resolve() in destination.parents for root in roots):
        return [(h.body_start, h.body_end)]
    return []


def _is_unexecuted_file_heredoc(command: str, hdocs: List[Heredoc]) -> bool:
    """True when every heredoc in ``command`` is a quoted-delimiter ``cat``/``tee``
    writing one plain file, and nothing else in the command can execute it (#596).

    A closed grammar on purpose: chasing every way to reach a written file
    (second heredocs, ``awk`` strings, startup directories, ``.pth``,
    ``cp -r``) is not winnable, so anything unlisted keeps blocking."""
    cuts, targets = [], []
    for h in hdocs:
        line_start = command.rfind("\n", 0, h.start) + 1
        before = re.split(r";|&&", command[line_start:h.start])[-1]
        after = re.split(r";|&&", command[h.op_end:h.body_start].rstrip("\n"), maxsplit=1)[0]
        start, end = h.start - len(before), h.op_end + len(after)
        m = None if h.expands else _FILE_HEREDOC_RE.fullmatch(command[start:end])
        written = [t for t in m.group("a", "b", "c") if t and t != "/dev/null"] if m else []
        if len(written) != 1:
            return False
        targets.append(written[0].rsplit("/", 1)[-1])
        cuts += [(start, end), (h.body_start, h.end)]
    rest = [seg.strip() for seg in re.split(r"&&|;|\n", blank_keep_lines(command, cuts))]
    runs = [_BESIDE_HEREDOC_RE.fullmatch(seg) for seg in rest if seg]
    if not all(runs):
        return False
    for name in targets:
        stem, ext = os.path.splitext(name.lower())
        # A `.py` file is only safe as a test module nothing collects here:
        # conftest.py, setup.py and friends load themselves.
        if ext not in _WRITTEN_EXTS or _pytest_collects(name, "\n".join(rest)) or (
            ext == ".py" and (not stem.startswith("test_") or any(r.group("py") for r in runs))
        ):
            return False
        # Case-insensitive: macOS runs `FIXTURE.SH` as `fixture.sh`.
        named = r"(?<![A-Za-z0-9_-])" + re.escape(stem) + r"(?![A-Za-z0-9_-])"
        if any(re.search(named, seg, re.I) for seg in rest):
            return False
    return bool(targets)


# One word that substitutes nothing but a plain variable.
_PASSIVE_WORD = r"""(?:[^\s;&|<>()`$'"\\]|\$\{?[A-Za-z_]\w*\}?|'[^']*'|"(?:[^"$`\\]|\\.|\$\{?[A-Za-z_]\w*\}?)*")+"""
_PASSIVE_REDIRECT = r"(?:\d*>&\d|&>{1,2}[ \t]*" + _PASSIVE_WORD + r"|\d*>{1,2}[ \t]*" + _PASSIVE_WORD + r")"
# Commands that read, move or list files and never run one. Bare names only:
# `./cat` is whatever was just written. PATH and friends change what a name means.
_PASSIVE_COMMAND_RE = re.compile(
    r"(?:set[ \t]+(?:-e|-u|-eu|-euo[ \t]+pipefail|-o[ \t]+pipefail)"
    r"|(?!(?:PATH|ENV|BASH_ENV|HOME|SHELL|VISUAL|BROWSER|PS\d|\w*PAGER|\w*EDITOR|(?:LD|DYLD|GIT|GH|XDG)_\w*)=)[A-Za-z_]\w*=(?:" + _PASSIVE_WORD + r")?"
    r"|(?:(?:cat|tee|mkdir|cd|ls|wc|head|tail|grep|jq|sort(?![^\n;&|]*--com)|echo|chmod|touch|rm|pbcopy|true"
    r"|git(?:[ \t]+-C[ \t]+" + _PASSIVE_WORD + r")?[ \t]+(?:add|status|diff|log|show|commit|push|fetch|branch|rev-parse)"
    r"(?![^\n;&|]*--(?:exe|rec|upl|ext))"
    r"|gh[ \t]+(?:pr|issue)[ \t]+(?:create|edit|comment|view|list|checks)|(?:prismor|immunity)[ \t]+(?:check|semantic-check|hook-dispatch)"
    r"|printf(?![ \t]+-v))"
    r"(?:[ \t]+(?:" + _PASSIVE_WORD + r"|" + _PASSIVE_REDIRECT + r")|[ \t]*" + _PASSIVE_REDIRECT + r")*)"
    r")"
)


# Shapes that let a plain `cat notes.md` feed a shell, or that change what `cat`
# means: a group or loop piped as a whole, a redefined command, moved stdout.
_READER_UNSAFE_RE = re.compile(
    r"[(){}`]|(?<![\w./-])(?:exec|eval|alias|function|coproc|trap|hash|enable|do|then|else)(?![\w./=-])"
    r"|(?<![\w-])(?:PATH|ENV|BASH_ENV|HOME|SHELL|(?:LD|DYLD|GIT|GH|XDG)_\w*)="
)
_HARMLESS_REDIRECT_RE = re.compile(r"\d*>&\d|(?:\d*|&)>{1,2}[ \t]*/dev/null(?![^\s;&|])")
# What is piped through these alone ends on the screen.
_FILTER_RE = re.compile(r"(?:head|tail|wc|cut|grep|tr|nl)(?:[ \t]+" + _PASSIVE_WORD + r")*")
_PIPE_RE = re.compile(r"\|(?!\|)")


def _is_filter(text: str) -> bool:
    return bool(_FILTER_RE.fullmatch(_HARMLESS_REDIRECT_RE.sub(" ", text).strip()))


# Text the shell replaces before it opens a file: variables and, outside quotes,
# `$'..'`, braces and zsh's `(a|b)`, `<1-9>` and `=(cmd)` (`a=(x y)` is a list).
_EXPANSION_RE = re.compile(
    r"(?P<sub>`|\$\(|[<>]\(|(?<![\w+\]])=\()|\$\{(?:[^{}]|\{[^{}]*\})*\}|\$(?:[@*\d]|[A-Za-z_]\w*)|\$(?=\{)"
    r"|(?P<bare>\$'(?:[^'\\]|\\.)*'|\$(?=[\"'])|\{[^{}\s]*(?:,|\.\.)[^{}\s]*\}|(?<=[\w/.@+?!*-])\([^()\s]+\)|\([^()\s]+\)(?=[\w./])|<\d*-\d*>)")
_HIDDEN = "\0"
# Where a command starts: `. x.sh` and `./x.sh`, not `git add . ./x.sh`.
_AT_COMMAND = r"(?:^|[;&|(\n]|\{\s|\b(?:then|do|else|if|while|until|time|command|builtin)\s|!\s)[ \t]*(?:\w+=\S*[ \t]+)*"
# Programs that run a file, or the commands in it, whoever named it.
_SHELL_RE = re.compile(
    r"(?<![.\w-])(?:(?:ba|z|da|a|k|mk|c|tc|fi|pw)?sh|busybox|eval|exec|xargs|parallel|source|su|osascript|at|batch)(?![\w.-])"
    r"|\$\{?(?:SHELL|BASH|0)\b|" + _AT_COMMAND + r"\.\s")
# A file run by its path, which may be a copy; not a program that is installed.
_RUNS_PATH_RE = re.compile(
    _AT_COMMAND + r"(?!/(?:usr|bin|sbin|opt)/|\S*/\.?bin/(?:python[\d.]*|pytest|node|npx|npm|git|gh|prismor)(?:\s|$))"
    r"[^\s=;&|<>()]*/[^\s;&|<>()]+(?:\s|$|[;&|)])")
_SOURCES_RE = re.compile(r"(?<![.\w-])(?:source|eval)\s|" + _AT_COMMAND + r"\.\s")
# A quoted argument of these can be code that starts a shell.
_TAKES_CODE_RE = re.compile(r"(?<![.\w-])(?:python[\d.]*|pypy[\d.]*|node|deno|bun|ruby|perl|php|lua|g?awk|ssh|env|sudo|doas|docker|trap|alias|watch)(?![\w.-])")
# An expansion that is the command itself, or the script an interpreter is given.
_RUNS_NEXT_RE = re.compile(
    r"(?:^|(?<=[\s/]))(?:(?:sudo|doas|env|time|g?timeout|nice|nohup|setsid|stdbuf|caffeinate|command|builtin|if|then|else|do"
    r"|while|until|!|\{|expect|g?make(?=\s+-f)|python[\d.]*|pypy[\d.]*|node|deno|bun|ruby|perl|php|lua)(?:\s+(?:-\S+|\d\S*|\w+=\S*))*\s+(?:<\s*)?)"
    r"[^\s=]*\0[^\w\s]*(?=\s|$)"
    r"|^\s*(?:\w+\+?=\S*\s+)*[^\s=]*\0[^\w\s]*(?=\s|$)")
_QUOTE_OR_COMMENT_RE = re.compile(r"\\.|'[^']*'|\"(?:\\.|[^\"\\])*\"|(?:^|(?<=[\s;&|()]))#[^\n]*", re.S | re.M)
_SHELL_EXPANDS_RE = re.compile(r"[$`]|\{[^{}\s]*(?:,|\.\.)[^{}\s]*\}")
# A shell handed its file names, or what is in them, by another program.
_FED_SHELL_RE = re.compile(
    r"(?:\bxargs\b|\s-(?:exec|ok)(?:dir)?\b)[^;&\n]*(?<![.\w-])(?:ba|z|da|k)?sh(?![\w.-])")


def _hide_expansions(text: str, spans=(), literal: bool = False) -> str:
    """``text`` with each expansion overwritten by :data:`_HIDDEN`, same length.

    ``spans`` are its quoted parts: a brace or a group there is only text, unless
    an interpreter is given the string. With ``literal``, single quotes keep
    everything as it is."""
    kind = bytearray(len(text) + 1)
    for a, b, payload, _ in spans:
        if not payload:
            kind[a:b + 1] = (b"\2" if literal and text[a] == "'" else b"\1") * (min(b, len(text)) + 1 - a)
    out, at = [], 0
    while True:
        m = _EXPANSION_RE.search(text, at)
        if not m:
            return "".join(out) + text[at:]
        end = _substitution_end(text, m.start()) if m["sub"] else m.end()
        if kind[m.start()] > (0 if m["bare"] else 1):
            end = m.start() + 1  # only text, but what follows may not be
            out.append(text[at:end])
        else:
            out += [text[at:m.start()], _HIDDEN * (end - m.start())]
        at = end


def _mentions(text: str, bare: str, target: str) -> bool:
    """True when ``text`` names the file ``target``, or holds a glob that could
    match it (``sh docs/no*``) or an expansion that could end in it. ``bare`` is ``text`` without its quoted spans:
    there a lone ``*`` counts, while a quoted one is SQL or a pattern.

    An expansion that is the whole last part of a path could be any file, so it
    says nothing here: see :func:`_runs_unseen_name`."""
    target = _hide_expansions(target.lower())
    parent, _, name = target.rpartition("/")
    parent = parent.rsplit("/", 1)[-1]
    if _HIDDEN in parent:
        parent = ""
    # A target that is not a plain name could be any file with its ending.
    unsure, ending = _HIDDEN in name, name.rpartition(_HIDDEN)[2]
    for source in (text, bare, _hide_expansions(text, quoted_spans(text))):
        for word in re.split(r"[\s;&|<>()=]+", re.sub(r"['\"\\]", "", source).lower()):
            folder, _, base = word.rpartition("/")
            if base.endswith(ending) if unsure else name in word:
                return True
            _, hidden, tail = base.rpartition(_HIDDEN)
            if hidden and re.search(r"\w", tail) and fnmatch.fnmatchcase(name, "*" + tail):
                return True
            if not re.search(r"[*?\[]", word):
                continue
            folder = folder.rsplit("/", 1)[-1]
            if parent and folder != parent and re.fullmatch(r"\w[\w.-]*", folder):
                continue  # a different directory
            if (unsure or fnmatch.fnmatchcase(name, base)) and (source is bare or re.search(r"\w", base)):
                return True
    return False


@functools.lru_cache(maxsize=256)
def _runs_unseen_name(text: str) -> bool:
    """True when ``text`` may run a file under a name it does not show: a shell
    beside any expansion, an expansion that is itself the command or the script
    of an interpreter, or a shell fed by a pipe, xargs or ``find -exec``.

    A closed rule on purpose: a copy, a loop or a here-string can each carry the
    hidden name to the shell. A shell named inside a longer quoted string counts
    only beside a program that could run that string: a title may say "sh"."""
    # An apostrophe in a comment opens no quote, so read it without those too.
    bare = _QUOTE_OR_COMMENT_RE.sub(lambda m: "" if m[0][0] == "#" else m[0], text)
    return any(_runs_hidden(t) for t in {text, bare})


def _runs_hidden(text: str) -> bool:
    spans = [s for s in quoted_spans(text) if s[3]]
    words, phrases, long = list(_hide_expansions(text, spans, literal=True)), [], []
    for a, b, *_ in spans:
        if re.search(r"\s", text[a:b + 1]):
            long.append((a, b))
            # One character more: the word may go on after the quote.
            phrases.append((re.sub(r"['\"\\]", " ", text[a:b + 1]), _SHELL_EXPANDS_RE.search(text[a:b + 2])))
        words[a:b + 1] = ("_" if ch.isspace() or ch in ";&|(" else ch for ch in words[a:b + 1])

    def unquoted(chars: List[str]) -> str:
        return re.sub(_HIDDEN + "+", _HIDDEN, re.sub(r"['\"\\]", "", "".join(chars)))

    joined = unquoted(words)
    for a, b in long:
        words[a:b + 1] = " " * len(words[a:b + 1])
    outside = unquoted(words)
    if _FED_SHELL_RE.search(outside):
        return True
    if _TAKES_CODE_RE.search(outside) and any(
            _FED_SHELL_RE.search(p) or expands and _SHELL_RE.search(p) for p, expands in phrases):
        return True
    if _HIDDEN in joined and (_SHELL_RE.search(outside) or _RUNS_PATH_RE.search(outside)):
        return True
    return any(_RUNS_NEXT_RE.search(part) for part in re.split(r"[;&|\n(]+", joined))


def _only_readers_name(command: str, h: Heredoc, hdocs: List[Heredoc], target: str) -> bool:
    """True when every other mention of ``target``, the text file heredoc ``h``
    writes, is an argument of a command that reads, lists or deletes it
    (``wc -l notes.md``, ``gh pr create --body-file notes.md``), and nothing
    around it can run what that command prints. Other commands may run beside
    it, as they may when the file is named once. The bodies of the other
    heredocs are read the same way, unless :func:`_body_roles` knows better."""
    from prismor.runtime.command_facts import fill
    if len(hdocs) > _LAYOUT_LIMIT:
        return False
    cuts = [(x.body_start, x.end) for x in hdocs] + [_opener_span(command, h)]
    rest = join_lines(blank_keep_lines(command, cuts))
    moved = re.match(r"\s*cd[ \t]+[\w~./-]+[ \t]*[;\n]", rest)
    known, at = _leading_literals(rest, moved.end() if moved else 0)
    if known and not _SOURCES_RE.search(rest):  # which could set them again
        later = fill(rest[at:], known) or rest[at:]
        known = {k: v for k, v in known.items() if not _names_variable(later, k)}
        rest, target = fill(rest, known) or rest, fill(target, known) or target
    if not _only_reads(rest, target):
        return False
    if len(hdocs) == 1:
        return True
    roles = _body_roles(command)
    starts = _starts_unknown(command, h, hdocs, roles, known)
    live, notes = [], []
    for x, (role, name, text) in zip(hdocs, roles):
        if x.start == h.start:
            continue
        if x.expands:
            name, text = fill(name, known) or name, fill(text, known) or text
        if role == "code" or role == "script" and starts and (_output_is_read(command, x) or not _apart(text, rest, target)):
            return False
        if role == "print" and starts:  # it may have been saved as what runs here
            live.append((text, True))
        if role == "note":
            notes.append((fill(name, known) or name, text))
            cuts.append(_opener_span(command, x))
        if role == "shell":
            live.append((text, True))
        elif x.expands:
            live += [(text[a + 1 + (text[a] == "$"):b - 1], True) for a, b in command_substitution_spans(text)]
    if not all(_only_reads(text, target) for text, _ in live):
        return False
    pieces = [rest, *(text for text, _ in live)]
    if any(map(_COPIES_UNSEEN_RE.search, map(_hide_expansions, pieces))) and any(map(_RUNS_FILE_RE.search, pieces)):
        return False
    # A note that something live may run is live itself, and may run the next.
    # One only handed to a program (`python3 post.py n.md`) is prose that counts
    # when it names the file; its other words are not commands.
    beside = join_lines(blank_keep_lines(command, cuts))
    live.append((fill(beside, known) or beside, True))
    for text, is_shell in live:
        for note in [n for n in notes if not _only_reads(text, n[0])]:
            notes.remove(note)
            runs = is_shell and _starts_file(text, note[0])
            if not _only_reads(note[1], target) if runs else _mentions(note[1], note[1], target):
                return False
            live.append((note[1], runs))
    return True


def _apart(script: str, rest: str, target: str) -> bool:
    """Python that only edits files it names: not ``target``, nor one ``rest``
    names or that a runner finds without being told."""
    files = _edited_files(script)
    return files is not None and not _mentions(" ".join(files), "", target) and not any(
        _mentions(rest, rest, f) or _FOUND_BY_RUNNER_RE.search(f) for f in files)


# A copy of a file whose name cannot be read.
_COPIES_UNSEEN_RE = re.compile(r"(?<![.\w-])(?:cp|mv|ln|install|rsync|ditto)\s[^;&|\n]*\0")
_FOUND_BY_RUNNER_RE = re.compile(
    r"(?:^|/)(?:test_[^/]*\.py|[^/]*_test\.py|conftest\.py|setup\.\w+|package\.json|pyproject\.toml|[^/]*\.(?:mk|ini|cfg))$", re.I)
# One plain `s/a/b/g`, or a range to print: sed can also run a command or write a file.
_SED_STEP = r"(?:s(?P<{0}>[/|#,])(?:(?!(?P={0}))[^\\\n{1}]|\\[^\n])*(?P={0})(?:(?!(?P={0}))[^\\\n{1}]|\\[^\n])*(?P={0})[gIp\d]*|[\d,$]+p)"
_PLAIN_SED = (r"sed(?!.*\s['\"]*-(?:[\w'\"\\]*[ef]|['\"\\]*-))(?:[ \t]+(?:-[nE]+|-i(?:[ \t]+(?:''|\"\"))?))*[ \t]+(?:'" + _SED_STEP.format("a", "'") + r"'|\"" + _SED_STEP.format("b", '"$`') + r"\")")
# Commands that only read, move or report on files, whatever a script left there.
_QUIET_BESIDE_RE = re.compile(
    r"(?:(?:cd|(?:cp|mv)(?!.*(?:bin\b|/\.|~|\$HOME))|sleep|date|du|shasum|diff|exit|wait|uniq|nl|cut|tr|stat|kill|pkill|lsof|" + _PLAIN_SED +
    r"|git(?:[ \t]+-C[ \t]+" + _PASSIVE_WORD + r")?[ \t]+(?:init|pull|merge|switch|checkout|worktree[ \t]+list|ls-files|remote|tag)"
    r"(?![^\n;&|]*--(?:exe|rec|upl|ext))"
    r"|gh[ \t]+(?:pr[ \t]+(?:merge|diff|ready|close)|run[ \t]+(?:view|list|watch)|api|release[ \t]+(?:view|list)))"
    r"(?:[ \t]+(?:" + _PASSIVE_WORD + r"|" + _PASSIVE_REDIRECT + r"))*|" + _PASSIVE_REDIRECT + r")")


# Files git reads for programs to start.
_GIT_PROGRAMS_RE = re.compile(r"\.git(?![\w-])|\.husky|hooks|\.gitconfig|\.gitattributes", re.I)


def _starts_unknown(command: str, h: Heredoc, hdocs: List[Heredoc], roles, known: Dict[str, str]) -> bool:
    """True when something beside the heredocs may run a file one of them wrote:
    any command that is not known to only read, move or report. Python written
    here that cannot start a program may run, if nothing else can have changed it."""
    from prismor.runtime.command_facts import fill
    cuts = [(x.body_start, x.end) for x in hdocs] + [_opener_span(command, h)]
    cuts += [_opener_span(command, x) for x, (role, name, _) in zip(hdocs, roles) if name or role in ("script", "text", "print")]
    text = join_lines(blank_keep_lines(command, cuts)).replace("$?", "0")
    text = fill(text, known) or text
    edited = [_edited_files(body) for role, name, body in roles if role == "script" and not name]
    for role, name, _ in roles:
        base = name.rsplit("/", 1)[-1]
        if role == "script" and name and all(e is not None and not _mentions(" ".join(e), "", base) for e in edited):
            text = re.sub(_GIVEN_FILE + r"['\"]?(?:[^\s;&|]*/)?" + re.escape(base) + r"['\"]?(?=[\s;&|)]|$)", "true ", text)
            if _mentions(text, text, base):
                return True
    if re.search(r"\bgit\b", text) and any(_GIT_PROGRAMS_RE.search(t) for t in (
            text, *(body for role, _, body in roles if role == "script"))):
        return True
    bare = _outside_quotes(text, quoted_spans(text))
    start = 0
    for m in _STATEMENT_END_RE.finditer(bare):
        part, start = text[start:m.start()].strip(" \t(){}"), m.end()
        if part and not part.startswith("#") and not (
                _PASSIVE_COMMAND_RE.fullmatch(part) or _QUIET_BESIDE_RE.fullmatch(part) or _is_filter(part) or _REPORT_ARGV_RE.fullmatch(part)):
            return True
    return False


def _opener_span(command: str, h: Heredoc) -> Tuple[int, int]:
    """The simple command on the opener line that heredoc ``h`` belongs to."""
    line = command.rfind("\n", 0, h.start) + 1
    before = _unquoted_separators(command[line:h.start])
    after = _unquoted_separators(command[h.op_end:h.body_start])
    return line + before[-1] + 1 if before else line, h.op_end + after[0] if after else h.body_start


# Programs that read a language other than the shell's, and files written in one.
_CODE_BIN_RE = re.compile(r"(?:python|pypy|node|deno|bun|ruby|perl|php|lua|osascript|g?awk)[\d.]*")
_CODE_EXT_RE = re.compile(r"\.(?:pyw?|[cm]?[jt]sx?|rb|pl|pm|php|lua|awk|scpt|applescript)$", re.I)
# A file started by its path, or given to a shell or an interpreter.
_GIVEN_FILE = r"(?<![.\w-])(?:python[\d.]*|pypy[\d.]*|node|deno|bun|ruby|perl|php|lua)(?:\s+-(?![cme]\b)\S+)*\s+"
_RUNS_FILE_RE = re.compile(_SHELL_RE.pattern + "|" + _RUNS_PATH_RE.pattern + "|" + _GIVEN_FILE + r"[^\s;&|<>-]")


def _starts_file(text: str, name: str) -> bool:
    """``text`` has a shell or a file run by path, or gives an interpreter ``name``."""
    bare = _outside_quotes(text, quoted_spans(text))
    return bool(_SHELL_RE.search(bare) or _RUNS_PATH_RE.search(bare) or _runs_unseen_name(text)
                or re.search(_GIVEN_FILE + r"\S*" + re.escape(name.rsplit("/", 1)[-1]), re.sub(r"['\"\\]", "", text)))


@functools.lru_cache(maxsize=16)
def _body_roles(command: str) -> Tuple[Tuple[str, str, str], ...]:
    """``(role, file, body)`` for each heredoc, in order, by where it goes.

    ``text`` is only printed or sent as a message, ``print`` is printed where
    something else may take it, ``note`` lands in a text file,
    ``script`` is Python that cannot start a program, ``code`` is any other
    language, whose names cannot be read from here. All else is ``shell``. A
    closed list on purpose: a script written here counts as run."""
    out = []
    for x in heredocs(command):
        body = command[x.body_start:x.body_end]
        tokens = _opener_tokens(command, x)
        if tokens[:1] in (["{"], ["("]):
            tokens = tokens[1:]
        argv0 = tokens[0].rsplit("/", 1)[-1] if tokens else ""
        target = (_sink_target(tokens) if argv0 in _HEREDOC_SINKS else "") or ""
        role = "shell"
        if _CODE_BIN_RE.fullmatch(argv0) or _CODE_EXT_RE.search(target):
            parsed = _python_tokens(body) if argv0.startswith("python") or target.endswith(".py") else None
            fixed = not (x.expands and re.search(r"[$`]", body)) and not re.match(r"\s*#!(?!.*python)", body)
            role = "script" if parsed and fixed and not _python_can_exec(body, parsed[1]) else "code"
        elif re.search(r"(?<!>)\|", re.split(r";|&&|\|\|", command[x.op_end:x.body_start], maxsplit=1)[0]):
            pass  # another command reads it
        elif argv0 in ("git", "gh"):
            role = "text" if _is_text_heredoc(command, x) else role
        elif argv0 in _HEREDOC_SINKS and (target in _TEXT_DEVICES or tokens[1:] == []):
            role = "text" if target == "/dev/null" or not _output_is_read(command, x) else "print"
        elif "." + target.rsplit(".", 1)[-1].lower() in _TEXT_FILE_EXTS:
            role = "note" if argv0 == "cat" or not _output_is_read(command, x) else role
        out.append((role, target, body))
    return tuple(out)


@functools.lru_cache(maxsize=1024)  # each heredoc asks about the same text
def _only_reads(rest: str, target: str) -> bool:
    """:func:`_only_readers_name` for one piece of shell text."""
    if _runs_unseen_name(rest):
        return False
    bare = _outside_quotes(rest, quoted_spans(rest))
    if not _mentions(rest, bare, target):
        return True
    # `$_` is the last word of the command before it, inside double quotes too.
    if re.search(r"\$\{?_", rest) or _READER_UNSAFE_RE.search(re.sub(r"\$\{[A-Za-z]\w*\}", " ", bare)):
        return False
    start, printed = 0, False
    for m in re.finditer(r"&&|\|\||;|\n|(?<!>)\|&?|(?<![<>&])&(?![>&])|$", bare):
        seg, seg_bare = rest[start:m.start()].strip(), bare[start:m.start()]
        start = m.end()
        if printed and not _is_filter(seg):
            return False
        named = _mentions(seg, seg_bare, target)
        printed = (named or printed) and m.group() in ("|", "|&")
        if not named:
            continue
        if ("=" in seg.split()[0]
                or ">" in _HARMLESS_REDIRECT_RE.sub(" ", seg_bare)
                or not _PASSIVE_COMMAND_RE.fullmatch(seg)):
            return False
    return True


# A `#` that starts a comment, and the ends of a statement (pipes included).
_COMMENT_START_RE = re.compile(r"(?:^|(?<=[\s;&|()]))#", re.M)
_STATEMENT_END_RE = re.compile(r"&&|\|\||;|\n|(?<!>)\|&?|(?<![<>&])&(?![>&])|$")
# A git or gh statement up to the quote of a commit message or a PR/issue body.
# Other quoted arguments (`gh pr create -R 'host/o/r'`) can name a place to
# contact, and gh's `-m` is a merge method, not a message.
_MESSAGE_HEAD_RE = re.compile(
    r"\s*(?:git\s[^\n]*?(?:\s-[A-Za-z]*m|\s--message)|gh\s[^\n]*?\s(?:-[btn]|--(?:body|title|notes)))(?:=|\s+)")
# `"$(cat <<'EOF'`, the body (blanked), `)"`: the usual way to pass a long one.
_MESSAGE_CAT_RE = re.compile(r"\"\$\(cat[ \t]+<<[ \t]*(?:'\w+'|\\\w+)[ \t]*\n\s*\)")
# Quotes inside these nest, which quoted_spans does not follow.
_NESTING_RE = re.compile(r"`|\$[(\[]|\$\{(?!\w+\})")
# `$_` hands the last word of one command to the next.
_LAST_WORD_RE = re.compile(r"\$\{?_|BASH_COMMAND")
_PY_FILE_RUN_RE = re.compile(r"(?:[\w./-]*/bin/)?python[\d.]*[ \t]+(" + _PLAIN_PATH + r")")
_PY_STDIN_RUN_RE = re.compile(r"(?:[\w./-]*/bin/)?python[\d.]*(?:[ \t]+-[IBuEsS]+)*(?:[ \t]+-)?[ \t]*")
# A program that takes a command as text, and the ways a command can read its own
# text again. With one of them beside it, a printed or recorded word can run.
_TEXT_RUNNER_RE = re.compile(
    r"(?<![.\w-])(?:(?:ba|z|da|a|k|mk|c|tc|fi|pw)?sh|busybox|eval|exec|xargs|parallel|ssh|source|su|env|osascript|at|batch)(?![\w.-])"
    r"|\$\{?(?:SHELL|BASH|0)\b")
_OWN_TEXT_RE = re.compile(
    r"/proc\b|\bcmdline\b|\bps\b|\bpgrep\b|\bpsutil\b|\bhistory\b|\bfc\b|BASH_(?:EXECUTION_STRING|COMMAND)|COMMIT_EDITMSG|\.git/")
# A message stays on disk and git prints it on request, so it counts as text only
# beside git and gh subcommands that do not print it, and nothing that could
# reach the file: its path, a glob, a mode change, or code given as an argument.
_QUIET_GIT_RE = re.compile(r"\bgit\s+(?:add|commit|push|pull|fetch|status|diff|switch|checkout)\b|\bgh\s+(?:pr|issue)\s+(?:create|edit|comment)\b")
_MESSAGE_FILE_RE = re.compile(r"(?<![\w*])\.git(?![\w-])|[*?\[]|\bchmod\b|\s-\w*[ce]\s|--eval\b")
# Python that can reach more than its own literals: an import, or a way to one
# that needs no import statement.
_PY_REACHES_OUT_RE = re.compile(r"\bimport\b|__(?!name__\b)|_frame\b|\bf_(?:builtins|globals|locals|back)\b")


# ponytail: past this many heredocs or quoted strings the text is left live
# instead of being checked one by one; index by statement if real commands hit it.
_LAYOUT_LIMIT = 100


class _Layout(NamedTuple):
    """``command`` read as statements; every offset indexes the command."""

    text: str  # heredoc bodies blanked
    bare: str  # ``text`` with quoted spans and comment lines blanked
    spans: List[Tuple[int, int, bool, bool]]
    comments: List[Tuple[int, int]]
    statements: List[Tuple[int, int, bool]]  # start, end, is part of a pipe
    contained: bool  # each statement stands alone: no group, loop, eval or alias


def _plain_heredoc(command: str, h: Heredoc) -> bool:
    """``h`` opens and closes the way bash reads it. heredocs() also takes a
    delimiter cut short (``<<EOF-1``) and an indented closing line, and then
    puts the end of the body in the wrong place."""
    word = re.fullmatch(r"<<(-?)[ \t]*(?:(['\"])(\w+)\2|\\?(\w+))", command[h.start:h.op_end])
    if not word or command[h.op_end:h.op_end + 1] not in (" ", "\t", "\n", ";", "|", "&", ">", "<", ")"):
        return False
    closing = command[h.body_end:h.end].strip("\n")
    return (closing.lstrip("\t") if word[1] else closing) == (word[3] or word[4])


def _layout(command: str, hdocs: List[Heredoc]) -> Optional[_Layout]:
    """None when the quoting is a form quoted_spans does not follow, so that
    what looks like data here could be a command to the shell."""
    from prismor.runtime.cloaking.env_guard import _LINE_COMMENT
    if len(hdocs) > _LAYOUT_LIMIT:
        return None
    text = blank_keep_lines(command, [(h.body_start, h.end) for h in hdocs])
    spans, lost = _read_quotes(text)
    if lost or len(spans) > _LAYOUT_LIMIT:
        return None
    # `\'` and `$'..'` open and close differently from a plain quote.
    if any(not closed or text[max(start - 1, 0):start] in ("\\", "$")
           or (text[start] == '"' and _NESTING_RE.search(text[start:end])
               and not _MESSAGE_CAT_RE.fullmatch(text[start:end]))
           for start, end, _, closed in spans):
        return None
    bare = _outside_quotes(text, spans)
    opened = {h.start for h in hdocs}
    if ("\\\\" in bare or not all(_plain_heredoc(command, h) for h in hdocs)
            or any(m.start() not in opened for m in re.finditer(r"(?<!<)<<(?!<)", bare))):
        return None
    comments = [m.span() for m in _LINE_COMMENT.finditer(bare)
                if text[m.start():m.end()] == m.group() and "\\" not in m.group()]
    bare = _blank(bare, comments)
    # Any other comment may hold a quote or an operator read above as real.
    if _COMMENT_START_RE.search(bare):
        return None
    bare = bare.replace("\\\n", "  ")
    out, start, piped = [], 0, False
    for m in _STATEMENT_END_RE.finditer(bare):
        pipe = m.group() in ("|", "|&")
        out.append((start, m.start(), piped or pipe))
        start, piped = m.end(), pipe
    contained = not (
        _READER_UNSAFE_RE.search(re.sub(r"\$\{[A-Za-z]\w*\}", " ", bare)) or _LAST_WORD_RE.search(text)
        or any(bare[a:b].split()[:1] in (["."], ["source"]) for a, b, _ in out))
    return _Layout(text, bare, spans, comments, out, contained)


# What a script may use and still only read and write files it names itself.
_EDIT_NODES = (
    "Module Expr Assign AugAssign For If With withitem Assert Pass Break Continue Import alias Call keyword Name Load "
    "Store Constant JoinedStr FormattedValue Attribute Subscript Slice Tuple List Dict Set BinOp UnaryOp BoolOp Compare "
    "IfExp ListComp SetComp DictComp GeneratorExp comprehension Starred And Or Not In NotIn Eq NotEq Lt LtE Gt GtE Is "
    "IsNot Add Sub Mult Mod FloorDiv Div USub").split()
_EDIT_BUILTINS = frozenset(
    "open print len str int range enumerate sorted reversed list dict set tuple zip min max sum any all repr".split())
_EDIT_METHODS = frozenset(
    "read readlines write writelines close replace split rsplit splitlines join strip lstrip rstrip startswith endswith "
    "count find rfind index append extend insert items keys values get lower upper partition rpartition "
    "sub search match findall loads dumps load dump".split())
_EDIT_MODULES = frozenset({"re", "json", "subprocess"})
# A program that only reports on files, with options that name no program.
_REPORT_ARGV_RE = re.compile(
    r"(?:git (?:diff|status)(?: (?:--stat|--name-only|--name-status|--numstat|--short|--check|-s|--))*|(?:ls|wc|head|tail|cat)(?: -\w+)*)"
    r"(?: " + _PLAIN_PATH + r")*")
# `ssh host 'fixed command'`, with no option that could name a program.
_FIXED_SSH_RE = re.compile(r"ssh(?: -[46CnqTtx]+| -p \d+)* (?:\w[\w.-]*@)?\w[\w.-]*(?: (?:'[^']*'|[\w./-]+))+")


def _only_edits_files(body: str) -> bool:
    """See :func:`_edited_files`."""
    return _edited_files(body) is not None


def _edited_files(body: str) -> Optional[List[str]]:
    """The files a Python script opens, when it reads and writes plain files it
    names as literals (``open('tests/cases.py')``) and otherwise only handles
    strings, else None. It may run a fixed ``git diff --stat`` or ``ls``
    afterwards, whose words are in the list too. An allow list of syntax, names
    and methods: anything else could reach a program."""
    import ast
    import sys
    # Python reads a `coding:` line and control characters its own way.
    if re.search(r"coding[:=]|[^\S \n\t]|[\x00-\x08\x0e-\x1f]", body):
        return None
    try:
        nodes = list(ast.walk(ast.parse(body)))
    except (SyntaxError, ValueError, RecursionError):
        return None
    if not all(type(n).__name__ in _EDIT_NODES for n in nodes):
        return None
    stored: dict = {}
    for n in nodes:
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store):
            stored[n.id] = stored.get(n.id, 0) + 1
    if any(name in _EDIT_BUILTINS or name in _EDIT_MODULES for name in stored):
        return None
    # What each name can hold, for names only ever given a value by `name = value`.
    values: dict = {}
    for n in nodes:
        if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
            values.setdefault(n.targets[0].id, []).append(n.value)
    values = {name: v for name, v in values.items() if len(v) == stored[name]}
    # Before 3.10 there is no list of modules, so every top name counts as one.
    modules = getattr(sys, "stdlib_module_names", None)

    def plain(path) -> bool:
        # An extension: `config` and `pre-commit` are files git itself reads.
        # Not a module Python would load from this folder (`traceback.py`).
        return (isinstance(path, str) and bool(re.fullmatch(_PLAIN_PATH + r"\.\w+", path))
                and not (path.endswith((".py", ".pyc", ".pyd", ".so")) and (modules is None or re.split(r"[./]", path)[0] in {
                    *modules, "sitecustomize", "usercustomize"})))

    files: List[str] = []
    checked = set()
    for n in nodes:
        if isinstance(n, ast.Import) and any(a.name not in _EDIT_MODULES or a.asname for a in n.names):
            return None
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        if isinstance(f, ast.Name) and f.id == "open":
            arg = n.args[0] if n.args else None
            given = values.get(arg.id, [None]) if isinstance(arg, ast.Name) else [arg]
            paths = [getattr(v, "value", None) if isinstance(v, ast.Constant) else None for v in given]
            if not all(map(plain, paths)) or any(k.arg not in ("mode", "encoding", "newline", "errors") for k in n.keywords):
                return None
            files += paths
            checked.add(id(f))
        elif isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id == "subprocess":
            argv = n.args[0].elts if len(n.args) == 1 and isinstance(n.args[0], ast.List) else []
            if (f.attr not in ("run", "call", "check_call", "check_output")
                    or not all(isinstance(a, ast.Constant) and isinstance(a.value, str) and " " not in a.value for a in argv)
                    or not _REPORT_ARGV_RE.fullmatch(" ".join(a.value for a in argv))
                    or any(k.arg not in ("check", "text", "capture_output") for k in n.keywords)):
                return None
            files += [a.value for a in argv]
            checked.update((id(f), id(f.value)))
    for n in nodes:
        if isinstance(n, ast.Attribute) and id(n) not in checked and n.attr not in _EDIT_METHODS:
            return None
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and id(n) not in checked:
            # open and subprocess only as the calls checked above, never as values.
            if n.id in ("open", "subprocess") or not (n.id in stored or n.id in _EDIT_BUILTINS or n.id in _EDIT_MODULES):
                return None
    return files


def _fixed_ssh(part: str) -> bool:
    """``ssh host 'uptime'``: another machine, a command that runs no file there."""
    if not _FIXED_SSH_RE.fullmatch(part):
        return False
    words = shlex.split(part)
    at = _ssh_command_start(words, 0)
    return (0 < at < len(words) and not _ssh_reaches_this_machine(words, at)
            and not re.search(r"\b(?:python|perl|ruby|node|php)|[$`<>|*?\[]|(?:^|[\s;&])\.{0,2}/", " ".join(words[at:]))
            and not _TEXT_RUNNER_RE.search(" ".join(words[at:])))


# What may stand beside such a script: commands that print, and no redirect.
_REPORT_COMMAND_RE = re.compile(
    r"(?:echo|printf(?![ \t]+-v)|ls|wc|head|tail|cat|grep|true|mkdir|touch)(?:[ \t]+" + _PASSIVE_WORD + r")*"
    r"(?:[ \t]*\d*(?:>&\d|>[ \t]*/dev/null))*")


def edit_script_spans(command: str) -> List[Tuple[int, int]]:
    """The body of a Python script that only edits plain files
    (:func:`_only_edits_files`), given as ``python3 - <<'EOF'`` or
    ``python3 -c '..'``, or of a heredoc fed to ``true``, which reads nothing.
    Only when every other statement prints, reports or is a fixed ``ssh`` to
    another machine, so nothing here can run what the script wrote."""
    if "python" not in command and "<<" not in command:
        return []
    hdocs = heredocs(command)
    layout = _layout(command, hdocs)
    if layout is None or not layout.contained:
        return []
    uncommented = _blank(layout.text, layout.comments)
    out: List[Tuple[int, int]] = []
    for a, b, piped in layout.statements:
        part = uncommented[a:b].strip()
        if not part:
            continue
        if piped:
            return []
        owned = [h for h in hdocs if a <= h.start < b]
        if owned:
            opener = re.sub(r"<<-?[ \t]*\S+", "", part, count=1).strip()
            body = command[owned[0].body_start:owned[0].body_end]
            if len(owned) > 1 or owned[0].expands or not (
                    opener in ("true", ":") or (_PY_STDIN_RUN_RE.fullmatch(opener) and _only_edits_files(body))):
                return []
            out.append((owned[0].body_start, owned[0].body_end))
            continue
        code = re.fullmatch(r"(?:[\w./-]*/bin/)?python[\d.]*[ \t]+-c[ \t]+(?:'([^']*)'|\"([^\"$`\\!]*)\")", part)
        if code:
            # `python3 -c` that starts a program stops, whatever the program is.
            if "subprocess" in part or not _only_edits_files(code.group(code.lastindex)):
                return []
            at = a + uncommented[a:b].index(part)
            out.append((at + code.start(code.lastindex), at + code.end(code.lastindex)))
        elif not (_REPORT_COMMAND_RE.fullmatch(part) or _REPORT_ARGV_RE.fullmatch(part) or _fixed_ssh(part)):
            return []
    # A second script could load what the first one wrote.
    return out if len(out) == 1 else []


def _never_runs(command: str, layout: _Layout, spans: List[Tuple[int, int]],
                messages: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """``spans`` that nothing else in ``command`` can pick up and run.
    ``messages`` are the ones git or gh keeps, and so can print again
    (``git commit -m '..'; git log -1 --format=%s | sh``)."""
    rest = blank_keep_lines(command, spans)
    if _TEXT_RUNNER_RE.search(rest) or _OWN_TEXT_RE.search(rest):
        return []
    if not messages:
        return spans
    outside = re.sub(r"\d?>&\d", " ", layout.bare)
    read_back = (
        _MESSAGE_FILE_RE.search(outside)
        or any(re.search(r"\b(?:git|gh)\b", layout.bare[a:b]) and not _QUIET_GIT_RE.search(layout.bare[a:b])
               for a, b, _ in layout.statements)
        or any(re.search(r"\b(?:git|gh|chmod)\b", rest[a:b + 1]) for a, b, *_ in layout.spans))
    return [s for s in spans if s not in messages] if read_back else spans


def printed_text_spans(command: str) -> List[Tuple[int, int]]:
    """Text of ``command`` that no program receives: whole-line comments, and
    the quoted words of a statement that only prints them, searches for them or
    records them as a message (``echo '..'``, ``git commit -m '..'``).

    is_inert_match gives up when an interpreter runs anywhere in the command.
    Here a statement counts by itself, so nothing may connect it to another
    one: a pipe, a redirect, a group, a loop, ``$_`` or a renamed command keeps
    its text live. Everything not understood stays live."""
    hdocs = heredocs(command)
    layout = _layout(command, hdocs)
    # A `<<` inside quotes or a comment opens no heredoc: its "body" is commands.
    if layout is None or any(s <= h.start <= e for h in hdocs for s, e, *_ in layout.spans):
        return []
    out = list(layout.comments)
    messages: List[Tuple[int, int]] = []
    if not layout.contained:
        return _never_runs(command, layout, out, messages)
    for i, (start, end, _) in enumerate(layout.statements):
        bare = layout.bare[start:end]
        last = i  # what it prints may go through filters to the screen, nowhere else
        while _PIPE_RE.match(layout.bare, layout.statements[last][1]):
            last += 1
        if not all(_is_filter(layout.text[a:b]) for a, b, _ in layout.statements[i + 1:last + 1]):
            continue
        if "<" in bare or ">" in _HARMLESS_REDIRECT_RE.sub(" ", bare) or re.search(r"\bprintf\s+-v", bare):
            continue
        message_only = re.search(r"(?:^|[\s/])(?:git(?!\s+grep\s)|gh)\s", bare)
        for s, e, *_ in layout.spans:
            if (start <= s and e < end and is_inert_match(command[start:end], s - start, e + 1 - start)
                    and (not message_only or _MESSAGE_HEAD_RE.fullmatch(layout.bare[start:s]))):
                out.append((s, e + 1))
                if message_only:
                    messages.append((s, e + 1))
    return _never_runs(command, layout, out, messages)


# Options of a search that take the next word, which is then no pattern.
_SEARCH_VALUE_RE = re.compile(r"-\w*[fABCmdDgtT]|--\S+")
_MESSAGE_OPENER_RE = re.compile(r"\"\$\(cat\s*$")
_CD_TO_RE = re.compile(r"\b(?:cd|pushd)\s+(?:--\s+)?([^\s;&|]+)")
_MESSAGE_WORD_RE = re.compile(r"(?:git|gh)[ \t].*[ \t](?:-\w*m|--(?:message|title|body|notes))(?:[ \t]*|=)", re.S)


def _names_no_file(head: str) -> bool:
    """True when the quoted word after ``head``, the start of a statement, is
    printed, searched for or a message: not a file the command opens."""
    if _MESSAGE_WORD_RE.fullmatch(head):
        return True
    try:
        words = shlex.split(head)
    except ValueError:
        return False
    if words[:1] in (["echo"], ["printf"]):
        return True
    if words[:2] == ["git", "grep"]:
        words = words[1:]
    if not head[-1:].isspace() or words[:1] not in (["grep"], ["egrep"], ["fgrep"], ["rg"], ["ag"], ["ack"]):
        return False
    if re.fullmatch(r"-\w*e|--regexp", words[-1]):
        return True
    # The first plain word is the pattern, unless an option gave one already.
    return (all(re.fullmatch(r"-\w+|--[\w-]+(?:=.*)?", w, re.S) for w in words[1:])
            and not any(re.match(r"-\w*[ef]|--(?:regexp|file)", w) for w in words[1:])
            and not (_SEARCH_VALUE_RE.fullmatch(words[-1]) and "=" not in words[-1]))


def _output_is_used(outside: str) -> bool:
    """True when something in ``outside`` can act on what a command prints or a
    note lists: ``cat $(python3 x.py)``, ``| while read f``, ``wc --files0-from``."""
    text = join_lines(outside)
    if _NESTING_RE.search(text) or "files0-from" in text:
        return True
    bare = _outside_quotes(text, quoted_spans(text))
    if "<" in re.sub(r"<<-?", " ", bare):  # read f < x.py
        return True
    start, piped = 0, False
    for m in _STATEMENT_END_RE.finditer(bare):
        if piped and not _is_filter(text[start:m.start()]):
            return True
        start, piped = m.end(), m.group() in ("|", "|&")
    return False


def _nothing_reads(outside: str, at: int, files: Optional[List[str]]) -> bool:
    """True when the statements beside the script at ``at`` (heredoc bodies are
    blank) only print, change folder or report, and none names one of ``files``."""
    text = join_lines(outside)
    bare = _outside_quotes(text, quoted_spans(text))
    if _output_is_used(outside) or any(name.rsplit("/", 1)[-1] in text for name in files or ()):
        return False
    start = 0
    for m in _STATEMENT_END_RE.finditer(bare):
        part, start, first = text[start:m.start()].strip(), m.end(), start
        if first <= at <= m.start() or not part or part.startswith("#"):
            continue  # the script's own line, or a comment
        if not (re.fullmatch(r"cd[ \t]+[\w~./-]+", part) or _is_filter(part)
                or _REPORT_COMMAND_RE.fullmatch(part) or _REPORT_ARGV_RE.fullmatch(part)):
            return False
    return True


def _is_note(command: str, h: Heredoc, hdocs: List[Heredoc], name: str, outside: str) -> bool:
    """A text file the script in heredoc ``h`` opens and nothing else here runs."""
    ext = "." + name.rsplit(".", 1)[-1].lower()
    return (ext in _TEXT_FILE_EXTS and not _pytest_collects(name.rsplit("/", 1)[-1], outside)
            and not re.search(r"\*[^\s;&|]*" + re.escape(ext) + r"\b", outside, re.I)
            and _only_readers_name(command, h, hdocs, name))


# `S=/tmp/x;` at the very start of a command: it always runs, and first.
_LEADING_LITERAL_RE = re.compile(r"\s*([A-Za-z_]\w*)=(\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|'\"]*)[ \t]*(?:;(?!;)|&&|\n)")
_GAP = r"(?:[ \t]|\\\n)+"
_WORD_NO_VAR = r"""(?:[^\s;&|<>()`$'"\\]|'[^'\n]*'|"(?:[^"$`\\\n]|\\.)*")+"""
# A gh call that sends a body and prints the address of what it made.
_GH_POST = (r"gh" + _GAP + r"(?:pr|issue)" + _GAP + r"(?:create|edit|comment)(?:" + _GAP + _WORD_NO_VAR + r")*"
            r"(?:[ \t]+2>(?:&1|/dev/null))?")
_GH_POST_RE = re.compile(r"(?:^|(?<=[\n;&]))[ \t]*" + _GH_POST)
_GH_CAPTURE_RE = re.compile(
    r"(?:^|(?<=[\n;&]))[ \t]*([A-Za-z_]\w*)=(\"?)\$\([ \t]*(" + _GH_POST + r")[ \t]*\)\2(?=[ \t]*(?:$|\n|;|&&|\|\|))")


def _names_variable(text: str, name: str) -> bool:
    """``text`` holds ``name`` as a word (``read F``, ``F+=x``, ``${F%.md}``),
    apart from an option spelled the same (``-F``)."""
    word = re.compile(rf"(?<!\w)(?<!\s-){name}(?!\w)|-v{name}(?!\w)")
    return any(word.search(t) for t in (text, re.sub(r"['\"\\]", "", text)))


def _leading_literals(text: str, at: int = 0) -> Tuple[Dict[str, str], int]:
    """The plain values ``text`` assigns first from ``at`` on, and where they end."""
    from prismor.runtime.command_facts import fill
    known: Dict[str, str] = {}
    while True:
        m = _LEADING_LITERAL_RE.match(text, at)
        if not m:
            break
        name, value = m.groups()
        if value[:1] != "'":
            value = fill(value, known) or value
        value = value.strip("'\"")
        # The passive pattern leaves out PATH and the like, which change what runs.
        if name in known or not re.fullmatch(r"[\w./-]+", value) or not _PASSIVE_COMMAND_RE.fullmatch(f"{name}={value}"):
            break
        known[name] = value
        at = m.end()
    return known, at


def _plain_reading(command: str, hdocs: List[Heredoc]) -> Optional[str]:
    """``command`` with its bodies blank, the literals it assigns first filled
    in, and ``R=$(gh pr create ..)`` read as the gh call it is. None when any
    variable or substitution is left, or something here runs text it is given:
    then nobody can say from the text where a body ends up."""
    from prismor.runtime.command_facts import fill
    text = blank_keep_lines(command, [(h.body_start, h.body_end) for h in hdocs])
    known, at = _leading_literals(text)
    text = text[at:]
    text = fill(text, known) or text

    captured: List[str] = []

    def unwrap(m: "re.Match[str]") -> str:
        # `--dry-run` prints the body instead of sending it.
        if re.search(r"[$`]", m[3]) or "--dry-run" in re.sub(r"['\"\\\n]", "", m[3]):
            return m[0]
        captured.append(m[1])
        return " " + m[3]

    text = _GH_CAPTURE_RE.sub(unwrap, text)
    rest = re.sub(r"\\[$`]|\$\?", " ", text)
    for name in captured:
        rest = re.sub(rf"\$(?:{name}(?!\w)|\{{{name}\}})", " ", rest)
    if (re.search(r"[$`]", rest) or any(_names_variable(rest, name) for name in (*known, *captured))
            or _TEXT_RUNNER_RE.search(_GH_POST_RE.sub(" ", rest)) or _SOURCES_RE.search(rest)):
        return None
    return text


def _is_text_when_filled(command: str, hdocs: List[Heredoc], i: int) -> bool:
    """:func:`_is_text_heredoc` for heredoc ``i``, read with :func:`_plain_reading`."""
    plain = _plain_reading(command, hdocs)
    found = heredocs(plain) if plain else []
    if len(found) != len(hdocs):
        return False
    # The bodies are blank here, and one of them may run the file: put them back.
    for f, h in zip(reversed(found), reversed(hdocs)):
        plain = plain[:f.body_start] + command[h.body_start:h.body_end] + plain[f.body_end:]
    found = heredocs(plain)
    return len(found) == len(hdocs) and _is_text_heredoc(plain, found[i])


def own_state_text_spans(command: str, patterns, path_like, scripts_run) -> List[Tuple[int, int]]:
    """Text of ``command`` that only talks about Prismor's own state, for the
    rules that guard it. Their patterns match a command (`` `prismor pause` ``)
    and also a bare file name.

    data_heredoc_spans blanks a whole Python body, and with it the files the
    script opens and what it imports. Here a text file or a message counts
    whole. In a Python script only the literal that holds the match counts, if
    it is shell-shaped (``path_like`` tells the two apart). When the script only
    edits notes, none of them guarded (:func:`_edited_files`), all its literals
    count. ``scripts_run`` lists the scripts a command runs: a body that names
    one may have just written it, so it stays live."""
    hits = []
    for m in patterns.finditer(command):
        s, e = m.span()  # an anchor may take the space around its text
        while s < e and command[s].isspace():
            s += 1
        while e > s and command[e - 1].isspace():
            e -= 1
        hits.append((s, e))

    def inside(a: int, b: int) -> Optional[List[str]]:
        """The matches in ``[a, b)``, or None when one reaches outside it."""
        near = [(s, e) for s, e in hits if s < b and e > a]
        if any(s < a or e > b for s, e in near):
            return None
        return [command[s:e].strip(" \t\n'\"") for s, e in near]

    if not hits:
        return []
    out: List[Tuple[int, int]] = []
    hdocs = heredocs(command)
    outside = blank_keep_lines(command, [(h.body_start, h.end) for h in hdocs])
    folders = ["", *(m.group(1).strip("'\"").rstrip("/") + "/" for m in _CD_TO_RE.finditer(outside))]
    quotes, lost = _read_quotes(outside)
    if lost:
        return []
    for i, h in enumerate(hdocs):
        # A shell must read `<<` as a heredoc for its body to be text.
        line_at = command.rfind("\n", 0, h.start) + 1
        line = command[line_at:h.start]
        if (h.expands or not _plain_heredoc(command, h) or _COMMENT_START_RE.search(line)
                or _NESTING_RE.search(_MESSAGE_OPENER_RE.sub("", line)) or "<(" in line
                or any(q[0] <= h.start < q[1] for q in quotes) and not _MESSAGE_OPENER_RE.search(line)):
            continue
        if _is_text_heredoc(command, h) or _is_text_when_filled(command, hdocs, i):
            out.append((h.body_start, h.body_end))
            continue
        literals = _python_data_body(command, h)
        if literals is None:
            continue
        literals = [(h.body_start + a, h.body_start + b) for a, b in literals]
        body = command[h.body_start:h.body_end]
        # A script written here may be named again only where Python runs it.
        target = (_sink_target(_opener_tokens(command, h)) or "").rsplit("/", 1)[-1]
        if target and re.sub(r"\bpython[\d.]*(?:[ \t]+-[A-Za-z]+)*[ \t]+\S*" + re.escape(target), " ", outside).count(target) > 1:
            continue
        # What a script prints must not land in a file. `cat > x.py <<` is no print.
        prints = _HARMLESS_REDIRECT_RE.sub(" ", outside[:line_at] + re.sub(r"^(.*\b(?:cat|tee)[ \t]+)>{1,2}", r"\1", line) + outside[h.start:])
        if ">" in _outside_quotes(prints, quoted_spans(prints)):
            continue
        files = _edited_files(body)
        if files is not None and not _output_is_used(outside):
            # The opener in front, for a rule that looks for a script and a file name.
            if any(patterns.search(f"{opener}{folder}{name}") for name in files for folder in folders
                   for opener in ("", "python3 - <<'E'\n")):
                continue
            if all(_is_note(command, h, hdocs, name, outside) for name in files) or edit_script_spans(command):
                out += literals
                continue
        # Not known to be notes, so nothing here may read back what it wrote.
        if not _nothing_reads(outside, h.start, files):
            continue
        # The script may write something that the rest of the command runs.
        if (any(p.rsplit("/", 1)[-1] in body for p in scripts_run(outside))
                or (re.search(r"\bgit\b", outside) and re.search(r"\.git\b|hookspath|\.husky", body, re.I))):
            continue
        for a, b in literals:
            near = inside(a, b)
            if near and (command[a] == "#" or not any(map(path_like.search, near))):
                out.append((a, b))

    printed = printed_text_spans(command)
    layout = _layout(command, hdocs) if printed else None
    for a, b in printed:
        near = inside(a, b)
        if not near or layout is None:
            continue
        if any(map(path_like.search, near)) and not command[a:b].lstrip().startswith("#"):
            start = max(s for s, *_ in layout.statements if s <= a)
            if not _names_no_file(layout.text[start:a].lstrip()):
                continue
        out.append((a, b))
    return out


def written_text_spans(command: str) -> List[Tuple[int, int]]:
    """Bodies of quoted-delimiter heredocs that nothing in ``command`` runs or
    connects with: a commit message or PR body, a text file, or a Python script
    that imports nothing. Stricter than data_heredoc_spans, which only asks
    whether a shell could get the body: ``requests.get('https://..')`` passes
    there and is a connection."""
    edits = edit_script_spans(command)
    if edits:
        return edits
    hdocs = heredocs(command)
    layout = _layout(command, hdocs) if hdocs else None
    if layout is None or not layout.contained:
        return []
    messages = [(h.body_start, h.body_end) for h in hdocs if _opener_is_message(command, layout, h)]
    return _never_runs(command, layout, _written_bodies(command, hdocs, layout), messages)


def _opener_is_message(command: str, layout: _Layout, h: Heredoc) -> bool:
    return (any(s <= h.start <= e for s, e, *_ in layout.spans)
            or _opener_tokens(command, h)[:1] in (["git"], ["gh"]))


def _written_bodies(command: str, hdocs: List[Heredoc], layout: _Layout) -> List[Tuple[int, int]]:
    from prismor.runtime.egress import _CODE_RUNNER_RE
    # `.` runs a file only as a command, which `contained` rules out.
    runners = any(_CODE_RUNNER_RE.match(w) for w in (
        w.rsplit("/", 1)[-1].lower() for w in re.split(r"[\s;|&(){}'\"]+", layout.text)) if w != ".")
    uncommented = _blank(layout.text, layout.comments)
    statements = [s for s in layout.statements if uncommented[s[0]:s[1]].strip()]

    def owner(h: Heredoc) -> Tuple[int, int, bool]:
        return next((s for s in statements if s[0] <= h.start < s[1]), (0, 0, True))

    out: List[Tuple[int, int]] = []
    scripts: List[Tuple[Heredoc, str]] = []
    for h in hdocs:
        start, end, piped = owner(h)
        if h.expands or piped:
            continue
        quote = next(((s, e) for s, e, *_ in layout.spans if s <= h.start <= e), None)
        if quote:
            head = layout.bare[start:quote[0]]
            if (_MESSAGE_CAT_RE.fullmatch(layout.text[quote[0]:quote[1]])
                    and _MESSAGE_HEAD_RE.fullmatch(head) and _emits_text(head.split(), head)):
                out.append((h.body_start, h.body_end))
            continue
        tokens = _opener_tokens(command, h)
        if _is_text_heredoc(command, h) and (tokens[0] in ("git", "gh") or not runners):
            out.append((h.body_start, h.body_end))
        elif _python_data_body(command, h) is not None:
            scripts.append((h, _sink_target(tokens) or ""))
    if not scripts or len(scripts) + len(out) != len(hdocs) or any(piped for *_, piped in statements):
        return out

    # A Python script: everything beside it must be a write above, a run of that
    # script, or a command that runs no file.
    code = "\n".join(_python_tokens(command[h.body_start:h.body_end])[1] for h, _ in scripts)
    if _PY_REACHES_OUT_RE.search(code):
        return out
    targets = {t for _, t in scripts if t}
    if not all(re.fullmatch(_PLAIN_PATH, t) for t in targets):
        return out
    git = False
    writes = bool(re.search(r"\bopen\b", code))
    for a, b, _ in statements:
        part = uncommented[a:b].strip()
        git = git or bool(re.match(r"(?:git|gh)\b", part))
        if any(a <= h.start < b for h in hdocs):
            if any(a <= h.start < b and not t for h, t in scripts) and not _PY_STDIN_RUN_RE.fullmatch(
                    re.sub(r"<<-?[ \t]*\S+", "", part)):
                return out
            continue
        run = _PY_FILE_RUN_RE.fullmatch(part)
        if run and run.group(1) in targets:
            continue
        if not _PASSIVE_COMMAND_RE.fullmatch(part):
            return out
        writes = writes or part.startswith("tee") or ">" in _HARMLESS_REDIRECT_RE.sub(" ", layout.bare[a:b])
    # git runs hooks and config programs, which the script could have written.
    return out if git and writes else out + [(h.body_start, h.body_end) for h, _ in scripts]


_QUIET_COMMAND = (r"[ \t]*(?:(?:date|pwd|whoami|hostname|uname|id|basename|dirname|cat|head|tail|wc|ls|echo|git[ \t]+(?:rev-parse|log|status|branch|describe))"
                  r"(?:[ \t]+" + _PASSIVE_WORD + r")*)[ \t]*(?:2>[ \t]*/dev/null[ \t]*)?")
_QUIET_SUBSTITUTION_RE = re.compile(r"\$\(\(.*\)\)|(?:\$\(|`)" + _QUIET_COMMAND + r"(?:(?:\||&&|;)" + _QUIET_COMMAND + r")*[)`]")


def _only_passive_commands(command: str, hdocs: List[Heredoc]) -> bool:
    """True when nothing in ``command`` outside its heredoc bodies can run a
    file: it only writes heredocs, or every simple command beside them is a
    reader or lister that cannot reach what was written."""
    cuts = [(h.start, h.op_end) for h in hdocs] + [(h.body_start, h.end) for h in hdocs]
    outside = join_lines(blank_keep_lines(command, cuts))
    bare = _outside_quotes(outside, quoted_spans(outside))
    edges = [0, *(i for m in re.finditer(r"&&|\|\||;|\n|(?<!>)\|", bare) for i in m.span()), len(outside)]
    spans = [(a, b) for a, b in zip(edges[0::2], edges[1::2]) if outside[a:b].strip()]
    parts = [outside[a:b].strip() for a, b in spans]
    if not all(_PASSIVE_COMMAND_RE.fullmatch(p) for p in parts):
        return False
    if not all(_QUIET_SUBSTITUTION_RE.fullmatch(body, a, b) for h in hdocs if h.expands
               for body in [command[h.body_start:h.body_end]] for a, b in command_substitution_spans(body)):
        return False  # the shell runs these while it reads an unquoted body
    if len(parts) <= len(hdocs) and all(p.split()[0] in _HEREDOC_SINKS for p in parts):
        return True  # nothing runs beside the writes
    if any(c in bare[a:b] for a, b in spans for c in "*?["):
        return False
    try:
        argvs = [shlex.split(p) for p in parts]
    except ValueError:
        return False
    git = any(argv[0] == "git" for argv in argvs)
    runs, files = set(), set()
    for part, argv in zip(parts, argvs):
        if "=" in argv[0]:
            if "$(" in part or "`" in part:
                return False
            continue
        runs.add(argv[0].lower())
        redirected = False
        for word in argv[1:]:
            op = re.match(r"\d*(?:&?>{1,2}&?)", word)
            target = word[op.end():] if op else word
            is_file = argv[0] in ("cat", "tee") or redirected or bool(op)
            redirected = bool(op) and not target
            if not target or target.startswith("-"):
                continue
            files.add(target.rsplit("/", 1)[-1].lower())
            if is_file and ("$" in target or "~" in target):
                return False
            # `git commit` and `git status` run hooks and config programs, so
            # beside git every file touched must be a plain, non-dot path.
            if git and argv[0] not in ("git", "gh") and (is_file or argv[0] == "cd") and not (
                target.isdigit() or target == "/dev/null" or re.fullmatch(_PLAIN_PATH + "/?", target)
            ):
                return False
    # A command named like something written here is that file, found on PATH.
    return not runs & files


def _for_loop_inert(command: str, bare: str, spans, span_start: int, span_end: int) -> Optional[bool]:
    """If ``(span_start, span_end)`` sits inside a ``for x in ...`` word list,
    return True iff every command in the loop body is an inert sink (#596)."""
    for m in _FOR_HEADER_RE.finditer(bare):
        if span_start < m.end():
            continue
        k, header_end = m.end(), -1
        while k < len(bare):
            ch = bare[k]
            if ch == ";" or (ch == "\n" and bare[k - 1:k] != "\\"):
                header_end = k
                break
            if ch in "|&<>`()$" or (ch == "\\" and bare[k + 1:k + 2] != "\n"):
                if k >= span_end:
                    return False
                break
            k += 1
        if header_end < 0 or span_end > header_end:
            continue
        # The loop must be the whole command: anything around it (a group piped
        # to a shell, a later `$x`, a trap set earlier) can run the words.
        if m.start() or not command.lstrip().startswith("for"):
            return False
        do_m = re.match(r"[ \t;\n]*\bdo(?=[ \t;\n])", bare[header_end:])
        if do_m is None:
            return False
        body_start = header_end + do_m.end()
        done_m = re.search(r"(?:^|[ \t;\n])done(?=$|[ \t;&|\n>])", bare[body_start:])
        if done_m is None:
            return False
        body_end, done_end = body_start + done_m.start(), body_start + done_m.end()
        body_bare = bare[body_start:body_end]
        tail = bare[done_end:].strip()
        if ("`" in bare[:done_end] or "$(" in bare[:done_end]
                or any(c in body_bare for c in "()<") or re.search(r"(?<!\$)\{", body_bare)
                or re.search(r"\b(?:for|while|until|if|case|function)\b", body_bare)
                or any(p or not c for s, e, p, c in spans if s < body_end and e >= body_start)
                # `${x@P}` and `${a[x]}` execute substitutions held in a value.
                or re.search(r"\$\[|\$\{(?![A-Za-z_]\w*\})", command[body_start:body_end])
                or (tail and not (re.fullmatch(r"(?:\d*>{1,2}[ \t]*(?:&\d|[^\s;&|<>]+)[ \t]*)+", tail)
                                  and _redirects_to_text(tail, command)))):
            return False
        cuts = [body_start, *(p for i in range(body_start, body_end)
                              if _is_separator(bare, i) or bare[i] == "\n" for p in (i, i + 1)), body_end]
        seen = False
        for seg_s, seg_e in zip(cuts[0::2], cuts[1::2]):
            raw_seg = command[seg_s:seg_e].strip()
            if not raw_seg:
                continue
            seen = True
            seg_bare = bare[seg_s:seg_e]
            seg_tokens = seg_bare.split()
            if (raw_seg[0] in _QUOTES or raw_seg[0] == "$" or not seg_tokens
                    or (">" in seg_bare and not _redirects_to_text(seg_bare, command))):
                return False
            argv0 = seg_tokens[0].rsplit("/", 1)[-1]
            if argv0 in ("prismor", "immunity"):
                if not (len(seg_tokens) > 1 and seg_tokens[1] in _SCREEN_ONLY_SUBCOMMANDS):
                    return False
            elif argv0 == "printf":
                if any(t.startswith("-v") for t in seg_tokens[1:]):
                    return False
            elif argv0 not in _FOR_LOOP_SINKS:
                return False
        return seen
    return None


# ── One simple command per line ──────────────────────────────────────────────
# Rule patterns know a command by what surrounds it: a space after the target,
# a separator before the program. Parentheses, `if ...; then`, `nohup` and a
# `;` with no space run the same command in other surroundings.
# statements() respells a command line so each simple command stands alone,
# without the keywords and wrappers in front of it.

_VIEW_WORTH_IT = re.compile(
    r"[;&|(){}<>`!\n]|\b(?:time|nohup|exec|builtin|setsid|command|env|nice|ionice|g?timeout|"
    r"stdbuf|caffeinate|coproc|sudo|doas|eval|ssh)\b|sh\s+-"
)
_WORD = r"(?:\"(?:\\.|[^\"\\])*\"|'[^']*'|\\.|[^\s'\"\\])+"
_LEAD_OPTS = r"(?:\s+(?:-\S+|\d+(?:\.\d+)?[smhd]?(?=\s)|[A-Za-z_]\w*=(?:" + _WORD + r")?))*"
_LEADING = re.compile(
    r"(?:(?:if|then|elif|else|while|until|do|!|coproc)(?=\s)"
    r"|(?:/\S*/)?(?:time|nohup|exec|builtin|setsid|command(?!\s+-[vV])|env|nice|ionice|g?timeout|stdbuf|caffeinate)"
    + _LEAD_OPTS + r"(?=\s)"
    r"|[A-Za-z_]\w*=(?:" + _WORD + r")?(?=\s)"
    r"|\d*(?:&>|>>?|<)\s*" + _WORD + r"(?=\s))\s*"
)
_SUDO = re.compile(r"(?:/\S*/)?(?:sudo|doas)(?:\s+(?:-[ugChpRrtTD]\s+\S+|-\S+|[A-Za-z_]\w*=\S*))*\s+")
_COMMAND_PATH = re.compile(r"^(['\"]?)/(?:[^\s'\"/]+/)*([^\s'\"/]+)\1(?=\s|$)")
_HEREDOC_SHELL = re.compile(r"(?:^|[\s;&|(/])(?:ba|z|da|k)?sh(?=[\s;&|)<]|$)")
_VIEW_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
_VIEW_DEPTH = 4
_LOOP_HEADER = re.compile(r"(?:for|select)\s+\w+(?:\s+in\b|$)")  # a word list, not a command


def _substitution_end(text: str, start: int, _depth: int = 0) -> int:
    """Index just past the `$(...)`, `<(...)`, `=(...)` or backtick opening at ``start``."""
    from prismor.runtime.shell_vars import _double_quote_end
    n = len(text)
    i = start + 1
    if text[start] == "`":
        while i < n and text[i] != "`":
            i += 2 if text[i] == "\\" else 1
        return min(i + 1, n)
    depth, i = 1, start + 2
    while i < n and depth:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c in _QUOTES:
            if c == '"' and _depth < _VIEW_DEPTH:
                close = _double_quote_end(text, i, _depth + 1)
                i = close if close >= 0 else n
            else:
                i += 1
                while i < n and text[i] != c:
                    i += 2 if c == '"' and text[i] == "\\" else 1
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        i += 1
    return min(i, n)


def join_lines(text: str, gap: str = "  ", _depth: int = 0) -> str:
    """``text`` with the lines the shell continues joined by ``gap``.

    A comment ends at its newline even after a backslash, so its line never
    joins the next; the backslash is blanked. The default ``gap`` is as long as
    what it replaces, so offsets hold. Single-quoted text joins by the same
    rules, for the shell that may read it.
    """
    if "\\\n" not in text:
        return text
    if _depth > _VIEW_DEPTH:
        return text.replace("\\\n", gap)
    out: List[str] = []
    last = "\n"  # the character before this one, once joined
    double = False
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        end = i + 1
        if ch == "\\":
            end = i + 2
            piece = gap if text[i + 1:end] == "\n" else text[i:end]
        elif ch == "'" and not double:
            while end < n and text[end] != "'":
                end += 2 if last == "$" and text[end] == "\\" else 1
            piece = "'" + join_lines(text[i + 1:end], gap, _depth + 1)
            if end < n:
                piece += "'"
            end += 1
        elif double and (ch == "`" or text.startswith("$(", i)):
            end = _substitution_end(text, i)
            piece = join_lines(text[i:end], gap, _depth + 1)
        elif ch == "#" and not double and (last.isspace() or last in ";&|()"):
            end = text.find("\n", i)
            end = n if end < 0 else end
            piece = text[i:end]
            if piece.endswith("\\") and end < n:
                piece = piece[:-1] + " "
        else:
            double ^= ch == '"'
            piece = ch
        out.append(piece)
        last = piece[-1:] or last
        i = end
    return "".join(out)


def _substitution_body(text: str) -> str:
    """Inside of one `$(...)`, `<(...)` or backtick substitution."""
    return text[1:-1].replace("\\`", "`") if text[0] == "`" else text[2:-1]


def _nested_command(stage: str, remote: bool) -> str:
    """The script text a stage hands to a shell: `sh -c`, `eval`, or ssh."""
    try:
        words = shlex.split(stage)
    except ValueError:
        return ""
    name = words[0].rsplit("/", 1)[-1] if words else ""
    if name == "eval":
        return " ".join(words[1:])
    if name in _VIEW_SHELLS:
        for k, word in enumerate(words[1:-1], 1):
            if re.match(r"^-[a-zA-Z]*c[a-zA-Z]*$", word):
                return words[k + 1]
            if not word.startswith(("-", "+")) and words[k - 1] not in ("-o", "+o", "-O", "+O"):
                return ""
    if name == "ssh":
        at = _ssh_command_start(words, 0)
        if 0 <= at < len(words) and (remote or _ssh_reaches_this_machine(words, at)):
            return " ".join(words[at:])
    return ""


def _statements(command: str, remote: bool, depth: int, out: List[str]) -> None:
    if depth > _VIEW_DEPTH or not command.strip():
        return
    # A heredoc body is data, unless a shell reads it or it is expanded.
    hdocs = heredocs(command)
    for h in hdocs:
        body = command[h.body_start:h.body_end]
        line_start = command.rfind("\n", 0, h.start) + 1
        if _HEREDOC_SHELL.search(command[line_start:h.body_start]):
            _statements(body, remote, depth + 1, out)
        elif h.expands:
            for s, e in command_substitution_spans(body):
                _statements(_substitution_body(body[s:e]), remote, depth + 1, out)
    text = join_lines(blank_keep_lines(command, [(h.body_start, h.end) for h in hdocs]))

    stages: List[str] = []
    cur: List[str] = []

    def end_stage() -> None:
        stage = "".join(cur).strip()
        cur.clear()
        while stage:
            m = _LEADING.match(stage)
            if not m:
                break
            stage = stage[m.end():]
        if stage:
            stages.append(stage)

    def end_statement() -> None:
        end_stage()
        if not stages:
            return
        if not _LOOP_HEADER.match(stages[0]):
            out.append(" | ".join(_COMMAND_PATH.sub(r"\2", st) for st in stages))
        for st in stages:
            m = _SUDO.match(st)
            if m:
                _statements(st[m.end():], remote, depth + 1, out)
                continue
            nested = _nested_command(st, remote)
            if nested:
                _statements(nested, remote, depth + 1, out)
        stages.clear()

    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        prev = text[i - 1] if i else "\n"
        nxt = text[i + 1] if i + 1 < n else "\n"
        fresh = prev.isspace() or prev in ";&|()"
        if ch == "\\":
            cur.append(text[i:i + 2])
            i += 2
        elif ch == "'":
            j = i + 1
            while j < n and text[j] != "'":
                j += 2 if prev == "$" and text[j] == "\\" else 1
            cur.append(text[i:j + 1])
            i = j + 1
        elif ch == '"':
            j = i + 1
            while j < n and text[j] != '"':
                if text[j] == "`" or text.startswith("$(", j):
                    e = _substitution_end(text, j)
                    _statements(_substitution_body(text[j:e]), remote, depth + 1, out)
                    j = e
                else:
                    j += 2 if text[j] == "\\" else 1
            cur.append(text[i:j + 1])
            i = j + 1
        elif ch == "`" or (ch in "$<>" and nxt == "("):
            e = _substitution_end(text, i)
            _statements(_substitution_body(text[i:e]), remote, depth + 1, out)
            cur.append(text[i:e])
            i = e
        elif ch == "(" and prev == "=":  # an array literal: words, not commands
            e = _substitution_end(text, i - 1)
            cur.append(text[i:e])
            i = e
        elif ch == "#" and fresh:
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "&" and (prev in "<>" or nxt == ">"):
            if nxt == ">":
                cur.append(" ")
            cur.append(ch)
            i += 1
        elif ch in ";\n()&" or (ch in "{}" and fresh and (nxt.isspace() or nxt in ";&|)")):
            end_statement()
            i += 1
        elif ch == "|" and prev == ">":
            cur.append(ch)
            i += 1
        elif ch == "|":
            if nxt == "|":
                end_statement()
                i += 2
            else:
                end_stage()
                i += 2 if nxt == "&" else 1
        else:
            if ch in "<>" and not (prev.isspace() or prev.isdigit() or prev in "&<>"):
                cur.append(" ")
            cur.append(ch)
            i += 1
    end_statement()


def statements(command: str, remote: bool = True) -> List[str]:
    """Each simple command of ``command``, or [] when that says nothing new. Quoted text, comments and heredoc bodies stay data unless
    a shell runs them. With ``remote``, the command an ssh runs elsewhere is
    included; what it runs on THIS machine always is.

    Match-only text, like the dequoted spelling: it can add a match, never hide
    one. ponytail: scripts handed to docker, kubectl or xargs are not opened."""
    if not _VIEW_WORTH_IT.search(command):
        return []
    out: List[str] = []
    _statements(command, remote, 0, out)
    out = list(dict.fromkeys(out))
    return [] if out == [command.strip()] else out


# ── Source and page files written by a heredoc ────────────────────────────────
# What `cat > film.js <<'E'` writes. Not .json, .yaml or a name with no extension:
# those can hold commands that something else runs.
_SOURCE_EXTS = (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".css", ".scss", ".html", ".htm", ".svg", ".vue", ".svelte")
_SOURCE_NAME_RE = re.compile("(?:" + "|".join(map(re.escape, _SOURCE_EXTS)) + r")(?![\w.])", re.I)
# Ways JavaScript starts a program without a shell, and every other way it starts
# one or runs a string.
_SOURCE_SPAWNS_RE = re.compile(r"\bchild_process\b|\bspawn(?:Sync)?\b|\bexecFile(?:Sync)?\b")
_SOURCE_STARTS_RE = re.compile(
    r"child_process|\bexec\w*(?:Sync|File)\b|\bexeca\b|\bspawn\w*|\bfork\s*\(|shelljs|\bzx\b|\bDeno\b|\bBun\b|node-pty"
    r"|\beval\b|\bFunction\s*\(|\[\s*['\"`]constructor|\.\s*constructor\s*\(|\bprocess\s*(?:\.\s*binding|\[)|createRequire"
    r"|\b(?:require|import)\s*\(\s*(?![\s'\"])")
_SHELL_SETS_RE = re.compile(r"(?:^|;)[ \t]*(?:export[ \t]+)?([A-Za-z_]\w*)=", re.M)
_SHELL_USES_RE = re.compile(r"\$([A-Za-z_]\w*)|(?:^|[;&|])[ \t]*\$\{([A-Za-z_]\w*)\}", re.M)
_ANY_USE_RE = re.compile(r"\$\{?([A-Za-z_]\w*)")
_PLAIN_SED = r"s/(?:\\.|[^/\\\n'])*/(?:\\.|[^/\\\n'])*/[gI0-9]*"
# What may run beside such a file: tools that read JavaScript and never shell, or
# run what the project already had. A file run by its own path is not on the list.
_SOURCE_BESIDE_RE = re.compile(
    r"(?:time[ \t]+)?(?:node|npx[ \t]+(?:tsc|jest|vitest|eslint|prettier|prisma)|python[\d.]*(?:[ \t]+-I)?[ \t]+" + _PLAIN_PATH + r")"
    r"(?:[ \t]+(?:<[ \t]*)?" + _PASSIVE_WORD + r"|[ \t]*\d*>&\d)*"
    r"|(?:npm|pnpm|yarn)(?:[ \t]+--prefix[ \t]+[\w-]+)?[ \t]+(?:run[ \t]+[\w:-]+|test|ci|install)"
    r"|sed[ \t]+-i(?:[ \t]+(?:''|\"\"))?[ \t]+(['\"])" + _PLAIN_SED + r"(?:;[ \t]*" + _PLAIN_SED + r")*\1(?:[ \t]+[\w./-]+)+"
    r"|sed[ \t]+-n[ \t]+\d+(?:,\d+)?p[ \t]+[\w./-]+")


@functools.lru_cache(maxsize=8)
def source_file_spans(command: str) -> Tuple[Tuple[int, int], ...]:
    """Bodies of quoted heredocs that ``cat`` saves as a source or page file, when
    nothing in ``command`` can hand them to a shell.

    A shell fills in no variable and resolves no path in such a text, so copies of
    it with those filled in say nothing about it: ``${x}`` is JavaScript there. It
    is still matched as written. This only decides what is copied; it makes no
    match inert. A closed grammar: anything not listed leaves the bodies as code."""
    hdocs = heredocs(command)
    if not any(_SOURCE_NAME_RE.search(command, command.rfind("\n", 0, h.start) + 1, h.body_start) for h in hdocs):
        return ()
    layout = _layout(command, hdocs)
    if layout is None or not layout.contained:
        return ()
    spans: List[Tuple[int, int]] = []
    data: Optional[List[Tuple[int, int]]] = None
    names: Set[str] = set()
    others: List[str] = []  # bodies that stay code and could name a file to run
    for h in hdocs:
        body = command[h.body_start:h.body_end]
        tokens = _opener_tokens(command, h)
        target = _sink_target(tokens) or ""
        if h.expands:
            return ()
        if tokens[:1] == ["cat"] and target.lower().endswith(_SOURCE_EXTS):
            rest = _SOURCE_SPAWNS_RE.sub(" ", body)
            if body.startswith("#!") or _SOURCE_STARTS_RE.search(rest) or _reads_as_shell(body):
                return ()
            if rest == body:
                spans.append((h.body_start, h.body_end))
                names.add(target.rsplit("/", 1)[-1].lower())
            elif re.search(r"\bexec\b|\bshell\b", rest):
                return ()
            else:
                others.append(rest.lower())  # it may start ffmpeg, not a shell or a file above
        elif tokens[:1] == ["cat"] and target.endswith(".json") and not target.endswith("package.json"):
            others.append(body.lower())
        else:
            data = data_heredoc_spans(command, written_files=False) if data is None else data
            if (h.body_start, h.body_end) not in data:
                return ()
    if any(name in body for name in names for body in others) or any(
            _TEXT_RUNNER_RE.search(body) or re.search(r"(?:^|[\s\"'`;&|])\.\s", body) for body in others):
        return ()
    text = _blank(layout.text, layout.comments)
    runs = saves = False
    for start, end, _ in layout.statements:
        part = text[start:end].strip()
        if not part:
            continue
        opener = any(start <= h.start < end for h in hdocs)
        if opener:
            part = re.sub(r"[ \t]*<<-?[ \t]*(?:'\w+'|\"\w+\"|\\\w+)", "", part)
        plain = _HARMLESS_REDIRECT_RE.sub(" ", part).strip()
        if _SOURCE_BESIDE_RE.fullmatch(plain) or opener and _PY_STDIN_RUN_RE.fullmatch(plain):
            runs = True
            if _SOURCE_STARTS_RE.search(part):
                return ()
        elif not (_PASSIVE_COMMAND_RE.fullmatch(plain) or _is_filter(plain)):
            return ()
        elif re.match(r"(?:git|gh|prismor|immunity)\b", plain):
            runs = True  # hooks and configured programs
        # A copy under another name may be a file one of those tools runs.
        if re.match(r"(?:tee|chmod)\b", plain) or not opener and ">" in _HARMLESS_REDIRECT_RE.sub(" ", layout.bare[start:end]):
            saves = saves or not re.search(r">[ \t]*[\w./-]+$", plain) or not plain.lower().endswith(_SOURCE_EXTS)
    return () if runs and saves else tuple(spans)


def _reads_as_shell(body: str) -> bool:
    """Shell under another name: ``C=ls`` and a ``$C``. JavaScript writes
    ``${C}``, and only between backticks."""
    names = set(_SHELL_SETS_RE.findall(body))
    if not names:
        return False
    used = {a or b for a, b in _SHELL_USES_RE.findall(body)}
    if "`" not in body:
        used |= set(_ANY_USE_RE.findall(body))
    return bool(names & used)
