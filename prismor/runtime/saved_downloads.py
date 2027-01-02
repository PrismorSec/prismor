"""Which ``curl -o`` in a command saves something that the command never runs.

remote-execution and fetch-then-execute look for a saved file's name in a later
run. The name in their patterns may shrink until something fits: ``/dev/null``
to ``/``, which starts every full path, and ``page.html`` to ``p``, which is in
``import``. So a health check followed by any script read as a download that
runs. The patterns stay wide, because a shrunk name also finds real cases
(``x.tar.gz``, then ``x/install.sh``). This module names the few saves that are
safe, and the engine looks at the command again without them.

An allow list throughout: a word it does not know means no save is excused."""
from __future__ import annotations

import functools
import re
from typing import List, Optional, Set, Tuple

_DATA_NAME = (r"(?:\$\w+/|\$\{\w+\}/|/)?(?:\w[\w.-]*/)*\w[\w.-]*"
              r"\.(?:html?|json|txt|md|xml|csv|png|jpe?g|gif|webp|pdf|mp3|mp4)")
_VAR = r"\$\{?([A-Za-z_]\w*)\}?"
# One curl argument: plain text, quoted text, and simple variables.
_WORD_RE = re.compile(
    r"(?:[^\s'\"\\`$;&|<>(){}*\[\]]|'[^']*'|\"(?:[^\"$`\\]|\\[^\n]|" + _VAR.replace("(", "(?:", 1) + r")*\"|"
    + _VAR.replace("(", "(?:", 1) + r")+")
_NUMBERS_RE = re.compile(r"%\{(?:http_code|response_code|http_version|exitcode|(?:time|size|speed|num)_\w+)\}|\\[nrt]")
_QUOTED_RE = re.compile(r"\"(?:[^\"\\]|\\.)*\"|'[^']*'")
_QUIET_REDIRECT_RE = re.compile(r"(?<!\S)(?:2>&1|[12]?>[ \t]*/dev/null)(?!\S)")
_WRITES_HERE_RE = re.compile(r"cat[ \t]*>[ \t]*(?:\$\{?\w+\}?/)?[\w./-]+\.(?:py|txt|md)[ \t]*<<")
_CLOAK_RUN_RE = re.compile(r"(?:prismor|immunity)[ \t]+cloak[ \t]+run[ \t]+--[ \t]+(?=curl\s)")
# curl options that write no file and read no more options. `-w` is checked too.
_FLAGS = "sSfLkiIgG46N"  # no v: it prints what the server sent
_VALUES = "mXHdAwFbueo"
_LONG_FLAGS = frozenset(
    "silent show-error fail fail-with-body location insecure compressed include head get "
    "http1.1 http2 retry-connrefused retry-all-errors no-progress-meter".split())
_LONG_VALUES = {
    **{name: "" for name in (
        "max-time connect-timeout retry retry-delay retry-max-time request header data data-raw data-binary "
        "data-urlencode json user-agent form user referer cookie").split()},
    "write-out": "w", "output": "o"}
# Commands that show, wait or move about, and start or write nothing.
_SHOWS_RE = re.compile(
    r"(?:echo|printf(?![ \t]+-v)|ls|wc|head|tail|cat|grep|egrep|fgrep|cut|tr|nl|cmp|diff|stat|file|du|date|sleep"
    r"|true|jq|mkdir|cd|test|\[|git[ \t]+(?:log|status)(?!.*--output))(?=\s|$).*"
    r"|(?:sort|uniq|break|continue|done|fi|do|then|else)|(?:sort|uniq)(?:[ \t]+-[a-np-zA-Z0-9]+)+"
    r"|sed(?:[ \t]+-E)?[ \t]+'s/[^/'\n]*/[^/'\n]*/[gI0-9]*'"
    r"|(?:for|while|until)[ \t].*|[A-Za-z_]\w*=\S*", re.S)
# These change what a plain command name means, or run text they are given.
_CHANGES_COMMANDS_RE = re.compile(
    r"(?<![\w./-])(?:alias|function|trap|enable|hash|coproc|set|shopt|wget|iwr|irm|Invoke-\w+)(?![\w./-])"
    r"|(?<!\w)(?:\w*PATH|ENV|BASH_ENV|HOME|SHELL|IFS|\w*PAGER|\w*EDITOR|(?:PYTHON|LD|DYLD|GIT|CURL|XDG|LC)_?\w*)=|curlrc", re.I)
_SETS_OTHERWISE_RE = re.compile(r"\b(?:read|mapfile|readarray|getopts|declare|typeset|local|printf\s+-v)\b|\$\{\w+[^\w}]")
_PY_RE = re.compile(r"(?:[\w./-]*/)?python[\d.]*((?:[ \t]+-[IBuEsS]+)*)[ \t]+(.*)", re.S)
_PY_IMPORTS = frozenset("json re sys html csv collections math datetime itertools statistics textwrap string time PIL".split())
_NAMES_PYTHON_RE = re.compile(r"python[\d.]*(?=\s)")


def _bare(text: str) -> str:
    """``text`` without its quoted parts."""
    from prismor.runtime.shell_context import _outside_quotes, quoted_spans
    return _outside_quotes(text, quoted_spans(text))


def _plain_vars(text: str) -> Set[str]:
    """Variables that ``text`` only ever sets to one plain word, so ``$X`` can
    add no option and no second argument."""
    if _SETS_OTHERWISE_RE.search(text):
        return set()
    plain = r"(?!-)[\w.:/~-]+"
    good: Set[str] = set()
    bad: Set[str] = set()
    for m in re.finditer(r"(?<![\w$-])([A-Za-z_]\w*)\+?=(\S*)", text):
        ok = "+=" not in m.group(0) and re.fullmatch(rf"(?:{plain}|\"{plain}\"|'{plain}')(?:[;&|].*)?", m.group(2))
        (good if ok else bad).add(m.group(1))
    for m in re.finditer(r"\bfor[ \t]+(\w+)([^;\n]*)", text):
        words = m.group(2).split()
        ok = words[:1] == ["in"] and all(re.fullmatch(plain, w) for w in words[1:])
        (good if ok else bad).add(m.group(1))
    return good - bad


def _curl_saves_to(stage: str, plain: Set[str]) -> Optional[str]:
    """Where this one curl puts the page: a path, or "" for the screen. None
    when it might write anywhere else, or cannot be read."""
    text = _QUIET_REDIRECT_RE.sub(" ", stage).strip()
    words, at = [], 0
    while at < len(text):
        m = _WORD_RE.match(text, at)
        if m is None or not (m.end() == len(text) or text[m.end()].isspace()):
            return None
        words.append(m.group())
        at = m.end() + len(text[m.end():]) - len(text[m.end():].lstrip())
    if words[:1] != ["curl"]:
        return None

    def known(word: str) -> bool:
        live = _QUOTED_RE.sub(lambda m: "" if m[0][0] == "'" else m[0], word)
        return set(re.findall(_VAR, re.sub(r"\\.", "", live))) <= plain

    saved, urls, i = "", 0, 1
    while i < len(words):
        word = words[i]
        i += 1
        if not word.startswith("-"):
            # Quoted or not, it must be seen not to be an option.
            if not known(word) or re.search(r"[{\[\\]", re.sub(_VAR, "", word)) or word[:2] in ("'-", '"-'):
                return None
            urls += 1
            continue
        name, value = "", None
        if word.startswith("--"):
            if word[2:] in _LONG_FLAGS:
                continue
            if word[2:] not in _LONG_VALUES:
                return None
            name = _LONG_VALUES[word[2:]]
        else:
            k = 1
            while k < len(word) and word[k] in _FLAGS:
                k += 1
            if k == len(word) > 1:
                continue
            if word[k:k + 1] not in tuple(_VALUES):
                return None
            name, value = word[k], word[k + 1:] or None
        if value is None:
            if i >= len(words):
                return None
            value = words[i]
            i += 1
        # An unquoted variable could split into more options.
        if not known(value if name in ("w", "o") else _QUOTED_RE.sub("", value)):
            return None
        # Only numbers: `%output{file}` writes a file, `@file` could hold it, and
        # a header or a type is whatever the server sends.
        if name == "w" and re.search(r"%|\\|^@", _NUMBERS_RE.sub("", value.strip("'\""))):
            return None
        if name == "o":
            if saved:
                return None
            saved = value
    return saved if urls == 1 else None


def _python_shows(stage: str, name: str, plain: Set[str]) -> Optional[str]:
    """"code" for ``python3 -c`` with code that only computes and prints,
    "file" for one plain script that is not ``name``, else None."""
    from prismor.runtime.shell_context import _python_can_exec, _python_tokens
    m = _PY_RE.fullmatch(_QUIET_REDIRECT_RE.sub(" ", stage).strip())
    if not m:
        return None
    rest = m.group(2)
    c = re.fullmatch(r"-c[ \t]+(?:'([^']*)'|\"((?:[^\"\\`$]|\\[\"\\$`nrtsdwSDWb.]|" + _VAR + r")*)\")[ \t]*", rest)
    if c:
        code = c.group(1)
        if code is None:
            code = c.group(2)
            if not set(re.findall(_VAR, code)) <= plain:
                return None
            code = re.sub(r"\\([\"\\$`])", r"\1", re.sub(_VAR, "x", code))
        parsed = _python_tokens(code.strip() + "\n")
        if parsed is None or _python_can_exec(code.strip(), parsed[1]):
            return None
        bare = parsed[1]
        used = re.findall(r"\bimport[ \t]+([^\n;]+)", re.sub(r"\bfrom[ \t]+([\w.]+)[ \t]+import[ \t]+[^\n;]+", r"import \1", bare))
        if any(n.strip().split(".")[0] not in _PY_IMPORTS for u in used for n in u.split(",")):
            return None
        # It may read the page, not write a new file from it.
        return None if re.search(r"\b(?:write\w*|dump|save|file)\b|\bopen\b(?![ \t]*\([^*,)\n]*\))", bare) else "code"
    if re.search(r"[<>`(){}*?\[]", _bare(rest)):
        return None
    script = re.match(r"(?:\$\{?\w+\}?/)?[\w./-]+\.py(?=\s|$)", rest)
    return "file" if script and not rest.startswith("-") and name not in script.group() else None


def _never_run(command: str, stages: List[str], names: Set[str], plain: Set[str]) -> bool:
    """True when nothing in ``command`` can run the saved pages ``names``: it
    starts no shell, writes no other file, and only looks at things."""
    from prismor.runtime.shell_context import (
        _TEXT_RUNNER_RE, _python_can_exec, _python_tokens, blank_keep_lines, heredocs)
    if not all(re.fullmatch(_DATA_NAME, n) for n in names):
        return False
    hdocs = heredocs(command)
    text = blank_keep_lines(command, [(h.body_start, h.end) for h in hdocs])
    if _TEXT_RUNNER_RE.search(text) or re.search(r"(?:^|[\s;&|({])\.\s", text):
        return False
    scripts = pythons = 0
    for stage in stages:
        if stage.startswith("curl "):
            continue
        if "python" in stage.split(None, 1)[0]:
            kinds = {_python_shows(stage, n.rsplit("/", 1)[-1], plain) for n in names}
            if None in kinds:
                return False
            pythons += 1
            scripts += "file" in kinds
            continue
        written = re.fullmatch(_WRITES_HERE_RE.pattern + r"[ \t]*'\w+'[ \t]*", stage)
        if written:
            continue
        shown = _QUIET_REDIRECT_RE.sub(" ", stage)
        if not _SHOWS_RE.fullmatch(shown.strip()) or ">" in _bare(shown):
            return False
    # A second script could be what the first one, or its code, made of the page.
    if scripts and pythons > 1 or len(_NAMES_PYTHON_RE.findall(text)) != pythons:
        return False
    for h in hdocs:  # a script written here runs in sight, so it must not run what it reads
        body = command[h.body_start:h.body_end]
        parsed = _python_tokens(body)
        opener = text[text.rfind("\n", 0, h.start) + 1:h.start]
        if h.expands or (re.search(r"\.py[ \t]*$", opener) and (
                parsed is None or _python_can_exec(body, parsed[1])
                or not set(re.findall(r"\b(?:import|from)[ \t]+(\w+)", parsed[1])) <= _PY_IMPORTS
                or re.search(r"import[^\n;]*,", parsed[1]) and not all(
                    n.strip().split(" ")[0] in _PY_IMPORTS
                    for u in re.findall(r"(?m)^[ \t]*import[ \t]+([^\n;]+)", parsed[1]) for n in u.split(",")))):
            return False
    return True


@functools.lru_cache(maxsize=16)  # two rules ask about the same command
def harmless_save_spans(command: str) -> Tuple[Tuple[int, int], ...]:
    """The ``-o FILE`` of each curl in ``command``, when every one of them goes
    to /dev/null or to a data file that nothing here can run. All or none."""
    from prismor.runtime.shell_context import (
        _read_quotes, _statements, blank_keep_lines, heredocs)
    # PIL is allowed in a script that only looks; ImageMath runs text as Python.
    if "curl" not in command or "ImageMath" in command or "\\\n" in command or "\r" in command:
        return ()
    text = blank_keep_lines(command, [(h.body_start, h.end) for h in heredocs(command)])
    # `curl() {`: a function by that name. In quotes, `()` is a call in Python.
    if (_read_quotes(text)[1] or _CHANGES_COMMANDS_RE.search(text)
            or re.search(r"\(\s*\)", _bare(text))):
        return ()
    plain = _plain_vars(text)
    found: List[str] = []
    _statements(command, True, 0, found)
    stages: List[str] = []
    for statement in found:
        start = 0
        for m in re.finditer(r"\|&?|$", _bare(statement)):
            stages.append(_CLOAK_RUN_RE.sub("", statement[start:m.start()].strip()))
            start = m.end()
    curls = [s for s in stages if s.startswith("curl ")]
    # One that sits where the reader does not look must not go unchecked.
    if not curls or len(curls) != len(re.findall(r"(?<![\w.-])curl(?![\w.-])", text)):
        return ()
    saved = {_curl_saves_to(s, plain) for s in curls}
    if None in saved:
        return ()
    names = {s.strip("'\"") for s in saved if s}
    files = names - {"/dev/null"}
    if not names or files and not _never_run(command, stages, files, plain):
        return ()
    # A page on the screen can be caught by a redirect further out, so there may
    # be none, and every other command must have been looked at (_never_run).
    if "" in saved and (not files or ">" in _QUIET_REDIRECT_RE.sub(" ", _WRITES_HERE_RE.sub(" ", _bare(text)))):
        return ()
    spans = []
    for m in re.finditer(r"(?<=[ \t])(?:-[A-Za-z0-9]*o[ \t]*|--output[ \t]+)(['\"]?)([^\s'\"\\;&|()<>]+)\1(?=[\s;&|)]|$)", text):
        if m.group(2) in names:
            spans.append(m.span())
    return tuple(spans)
