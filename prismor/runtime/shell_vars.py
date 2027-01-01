"""Which values a variable can hold where a command uses it.

``D=/; rm -rf $D; D=/tmp/x`` deletes ``/``: a use sees the assignments that ran
before it, not the last one in the text. Here an assignment replaces the earlier
values only when it certainly ran in the same shell. One in a subshell, a branch,
a string or a comment only adds a value, so a command can gain a reading from it
and never lose one."""
from __future__ import annotations

import bisect
import re
from typing import Dict, Iterable, List, NamedTuple, Set, Tuple

# Combinations of values tried for one statement, and the text they may add in
# all. Past either the caller must report the command as not fully read.
MAX_READINGS = 256
MAX_ADDED = 32 * 1024
_MAX_DEPTH = 6

_TOKEN = re.compile(r"""
    (?P<escape>\\.) | (?P<single>\$?'(?:(?<=\$')(?:\\.|[^'\\])*|[^']*)') | (?P<double>")
  | (?P<nested>[$<>]\(|`) | (?P<plain>\$\{[^{}'"`\\]*\} | <<< | &>>? | [<>]& | >\|)
  | (?P<heredoc><<-?[ \t]*['"\\]?(?P<delimiter>\w+)['"]?)
  | (?P<sep>;;|&&|\|\||\|&|[;\n|&()]) | (?P<space>[ \t\r]+)
  | (?P<word>[^\s\\'"$`<>;&|()]+) | (?P<other>.)
""", re.X | re.S)
_ASSIGNS = re.compile(r"[A-Za-z_]\w*=")
_LOOPS = frozenset({"for", "while", "until", "select"})
_CLOSES = {"fi": "if", "done": "loop", "}": "{"}
_CONTINUES = frozenset({"then", "else", "elif", "do", "!", "time"})
# What follows one of these cannot be ordered by reading top to bottom.
_UNORDERED = frozenset({"case", "function", "trap", "eval", "alias", "coproc",
                        "readonly", "declare", "typeset", "local"})


class _Layout:
    """Offsets of the assignments that certainly ran, and what changes where:
    the statement a position is in, and whether later assignments reach it."""

    def __init__(self) -> None:
        self.certain: Set[int] = set()
        self.statement: List[Tuple[int, int]] = [(0, 0)]
        self.late: List[Tuple[int, bool]] = [(0, False)]
        self.lines: List[int] = [0]  # where an outermost statement starts
        self.count = 0

    def new_statement(self, pos: int) -> int:
        self.count += 1
        self.statement.append((pos, self.count))
        return self.count

    @staticmethod
    def at(marks: List[Tuple[int, int]], pos: int) -> int:
        return marks[bisect.bisect_right(marks, (pos, float("inf"))) - 1][1]


def _double_quote_end(text: str, i: int, _depth: int = 0) -> int:
    """Index of the ``"`` closing the one at ``i``, or -1."""
    from prismor.runtime.shell_context import _substitution_end
    i += 1
    while i < len(text):
        if text[i] == '"':
            return i
        if text[i] == "`" or text.startswith("$(", i):
            i = max(_substitution_end(text, i, _depth), i + 1)
        else:
            i += 2 if text[i] == "\\" else 1
    return -1


def _walk(text: str, base: int, depth: int, out: _Layout) -> None:
    from prismor.runtime.shell_context import _substitution_end
    inner = depth > 0
    unordered = inner
    open_: List[str] = []         # the blocks we are inside
    words: List[str] = []
    starts: List[int] = []
    word = -1                     # start of the word being read
    keyword_ok, before = True, ";"
    delimiters: List[str] = []
    group = out.new_statement(base)

    def mark(pos: int) -> None:
        out.late.append((base + pos, unordered or "loop" in open_))

    def end_word(end: int) -> None:
        nonlocal word, keyword_ok, unordered
        if word < 0:
            return
        start, word = word, -1
        w = text[start:end]
        words.append(w)
        starts.append(start)
        if not keyword_ok or _ASSIGNS.match(w):
            return
        name = re.sub(r"[\\'\"]", "", w)
        if w in _LOOPS or w in ("if", "{"):
            open_.append("loop" if w in _LOOPS else w)
            mark(start)
            keyword_ok = w not in ("for", "select")
        elif w in _CLOSES:
            if open_ and open_[-1] == _CLOSES[w]:
                open_.pop()
            else:
                unordered = True
            mark(end)
            keyword_ok = False
        elif name in _UNORDERED:
            unordered, keyword_ok = True, False
            mark(end)
        elif w not in _CONTINUES:
            keyword_ok = False

    def end_statement(sep: str, end: int) -> None:
        nonlocal before, keyword_ok, group
        end_word(end)
        if not words and sep == "\n":   # `a &&` goes on over the line end
            return
        first = 1 if words[:1] == ["export"] else 0
        if (words[first:] and not unordered and not open_ and before in (";", "\n")
                and sep in ("", ";", "\n", "&&", "||")
                and all(_ASSIGNS.match(w) for w in words[first:])):
            out.certain.update(base + s for s in starts[first:])
        words.clear()
        starts.clear()
        before, keyword_ok = sep, True
        if sep not in ("|", "|&"):
            group = out.new_statement(base + end)
            if not inner and not delimiters:  # a heredoc's body stays with its command
                out.lines.append(end)

    def enter(start: int, end: int, always: bool) -> None:
        """Text that is a script of its own, or may be handed to a shell."""
        body = text[start:end]
        if not always and not re.search(r"[;\n&|]|\\\$", body):
            return
        out.late.append((base + start, True))
        if depth < _MAX_DEPTH:
            _walk(body, base + start, depth + 1, out)
        out.statement.append((base + end, group))
        mark(end)

    i, n = 0, len(text)
    while i < n:
        m = _TOKEN.match(text, i)
        kind, end = m.lastgroup, m.end()
        if kind == "word" and word < 0 and text[i] == "#":
            i = text.find("\n", i)
            if i < 0:
                break
            continue
        if kind == "space":
            end_word(i)
        elif kind == "sep":
            sep = m.group()
            if sep == "(":
                if words or word >= 0:   # f() or x=(...)
                    unordered = True
                end_statement(sep, i)
                open_.append(sep)
                mark(end)
            elif sep == ")":
                end_statement(sep, i)
                if open_ and open_[-1] == "(":
                    open_.pop()
                else:
                    unordered = True
                mark(end)
            else:
                end_statement(sep, i)
                if sep == ";;":
                    unordered = True
            if sep == "\n":
                for d in delimiters:
                    close = re.compile(r"^[ \t]*" + d + r"[ \t\r]*$", re.M).search(text, end)
                    if close is None:
                        unordered = True
                        mark(end)
                        break
                    enter(end, close.start(), True)
                    end = close.end()
                if delimiters and not inner:
                    out.lines.append(end)
                delimiters.clear()
        else:
            if word < 0:
                word = i
            if kind == "heredoc":
                delimiters.append(m.group("delimiter"))
            elif kind == "single":
                out.late.append((base + i, True))
                enter(i + len(m.group()) - len(m.group().lstrip("$")) + 1, end - 1, False)
                mark(end)
            elif kind == "double":
                close = _double_quote_end(text, i)
                if close < 0:
                    unordered, end = True, n
                    mark(i)
                else:
                    enter(i + 1, close, False)
                    end = close + 1
            elif kind == "nested":
                end = max(_substitution_end(text, i), end)
                enter(i + len(m.group()), max(end - 1, i + len(m.group())), True)
        if kind == "other" and m.group() == "'":
            unordered = True            # never closed
            mark(i)
        i = end
    end_statement("", n)


class Reading(NamedTuple):
    """Values by offset of the use, and the parts of the command to read them in:
    whole statements, or when that is too much text, only the lines around a use."""
    values: Dict[int, str]
    statements: List[Tuple[int, int]]
    lines: List[Tuple[int, int]]


def readings(command: str, assigned: Iterable[Tuple[int, int, str, str]],
             used: Iterable[Tuple[int, str]],
             before: Dict[str, List[str]]) -> Tuple[List[Reading], bool]:
    """Each reading of ``command``, and whether some were left out. ``assigned`` is (start, end, name, value), ``used`` is (offset, name);
    ``before`` has the values names may hold at the start.

    Statements are independent, so reading k gives each statement its k-th
    combination. The first is about the whole command, a later one only about
    the statements that have that many."""
    out = _Layout()
    _walk(command, 0, 0, out)
    every: Dict[str, Dict[str, None]] = {k: dict.fromkeys(v) for k, v in before.items()}
    events: List[Tuple[int, int, str, str]] = [(pos, -1, name, "") for pos, name in used]
    for start, end, name, value in assigned:
        every.setdefault(name, {})[value] = None
        events.append((end, start, name, value))
    now: Dict[str, Dict[str, None]] = {k: dict.fromkeys(v) for k, v in before.items()}
    choices: Dict[int, Dict[str, Dict[str, None]]] = {}
    places: Dict[int, List[Tuple[int, str]]] = {}
    for pos, start, name, value in sorted(events):
        if start >= 0:
            values = {} if start in out.certain else now.get(name, {})
            now[name] = {value: None, **values}
        elif name in every:
            late = out.at(out.late, pos) or not now.get(name)
            group = out.at(out.statement, pos)
            choices.setdefault(group, {}).setdefault(name, {}).update(every[name] if late else now[name])
            places.setdefault(group, []).append((pos, name))
    sizes: Dict[int, int] = {}
    for group, names in choices.items():
        sizes[group] = 1
        for values in names.values():
            sizes[group] *= len(values)
    need = max(sizes.values(), default=1)
    ends = out.lines[1:] + [len(command)]
    result: List[Reading] = []
    for k in range(min(need, MAX_READINGS)):
        plan: Dict[int, str] = {}
        parts: Set[Tuple[int, int]] = set()
        near: Set[Tuple[int, int]] = set()
        for group, names in choices.items():
            if k >= sizes[group]:
                continue
            rest, picked = k, {}
            for name, values in names.items():
                rest, index = divmod(rest, len(values))
                picked[name] = list(values)[index]
            for pos, name in places[group]:
                plan[pos] = picked[name]
                line = bisect.bisect_right(out.lines, pos) - 1
                parts.add((out.lines[line], ends[line]))
            stop = command.find("\n", places[group][-1][0])
            near.add((command.rfind("\n", 0, places[group][0][0]) + 1, stop if stop >= 0 else len(command)))
        result.append(Reading(plan, sorted(parts), sorted(near)) if k else
                      Reading(plan, [(0, len(command))], [(0, len(command))]))
    return result, need > MAX_READINGS
