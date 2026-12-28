"""Comments and docstrings of a Python script: text its interpreter never runs.

The script scanner judges a script line by line as shell text, where a backtick
starts a command. In a docstring it is Markdown. Every doubt here answers "not
prose", which leaves the line to be judged as before.
"""

from __future__ import annotations

import ast
import io
import os
import re
import tokenize
from pathlib import Path
from typing import List, Optional

_PYTHON_RE = re.compile(r"python[0-9.]*(\.exe)?$", re.IGNORECASE)
# Not -x (skips the first line, which may open the docstring), -c or -m.
_PLAIN_FLAG_RE = re.compile(r"-[uBIsSEO]+$")

# Where a script's docstring or name is only shown to a person.
_TEXT_KEYWORDS = frozenset({"description", "epilog", "usage", "help", "prog"})
_PATH_CALLS = frozenset({"Path", "PurePath", "resolve", "absolute", "abspath", "realpath", "dirname", "str"})
# Other ways for a script to read its own docstring or source back.
_SELF_READERS = frozenset({
    "getdoc", "getsource", "getsourcelines", "getsourcefile", "getcomments",
    "get_source", "doctest", "orig_argv",
})


def runs_as_python(command: str, script: str, root: Optional[Path]) -> bool:
    """True when ``command`` names ``script`` once, as a plain Python run."""
    from prismor.runtime.exec_targets import unwrap_command_segments
    if command.count(re.split(r"[/\\]", script)[-1]) != 1:
        return False  # `python x.py; sh x.py`
    for tokens in unwrap_command_segments(command):
        rest = list(tokens[1:])
        while rest and _PLAIN_FLAG_RE.match(rest[0]):
            rest.pop(0)
        if not rest or rest[0] != script:
            continue
        exe = tokens[0]
        if "/" in exe or "\\" in exe:  # a link named python3 may be a shell
            exe = os.path.realpath(os.path.join(str(root or "."), exe))
            if not os.path.isfile(exe):
                return False
        return bool(_PYTHON_RE.match(re.split(r"[/\\]", exe)[-1]))
    return False


def blank_prose(body: str, name: str) -> Optional[str]:
    """``body`` with comments and docstrings blanked, or None when unsure.

    Newlines and backslashes stay, so line numbers and continuations do too.

    ponytail: finds direct ways a script runs its own prose, not computed ones
    (``getattr(m, "__do" + "c__")``). A script that computes a command can spell
    one out of pieces with no docstring at all, which no line scan sees.
    """
    if "\ufffd" in body or re.search(r"\r(?!\n)", body):
        return None
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(body.encode("utf-8")).readline)
        if encoding not in ("utf-8", "utf-8-sig", "ascii"):
            return None  # `# coding: utf-7` moves the quotes
        if _uses_own_text(ast.parse(body), name):
            return None
        tokens = list(tokenize.generate_tokens(io.StringIO(body).readline))
    except (SyntaxError, ValueError, tokenize.TokenError, RecursionError, MemoryError):
        return None

    starts = [0]
    for line in io.StringIO(body):
        starts.append(starts[-1] + len(line))
    code: List[tokenize.TokenInfo] = [t for t in tokens if t.type not in (tokenize.NL, tokenize.COMMENT)]
    line_ends = (tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT)
    prose = [t for t in tokens if t.type == tokenize.COMMENT]
    # A string that is a whole statement: a docstring, or a value thrown away.
    prose += [t for i, t in enumerate(code[:-1])
              if t.type == tokenize.STRING and code[i + 1].type == tokenize.NEWLINE
              and (i == 0 or code[i - 1].type in line_ends)
              and "f" not in re.split(r"['\"]", t.string, maxsplit=1)[0].lower()]
    out = body
    for t in prose:
        a, b = starts[t.start[0] - 1] + t.start[1], starts[t.end[0] - 1] + t.end[1]
        out = out[:a] + re.sub(r"[^\r\n\\]", " ", out[a:b]) + out[b:]
    return out


def _uses_own_text(tree: ast.AST, name: str) -> bool:
    """True when the code uses its own docstring, source or file name other than
    to show it to a person or to find the folder it is in."""
    parent = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}

    def shown(node: ast.AST) -> bool:
        up = parent.get(node)
        return (isinstance(up, ast.keyword) and up.arg in _TEXT_KEYWORDS) or (
            isinstance(up, ast.Call) and isinstance(up.func, ast.Name) and up.func.id == "print")

    def folder_only(node: ast.AST) -> bool:
        up = parent.get(node)
        while isinstance(up, (ast.Call, ast.Attribute)):
            label = _label(up.func if isinstance(up, ast.Call) else up)
            if label in ("parent", "parents") or (isinstance(up, ast.Call) and label == "dirname"):
                return True
            if label not in _PATH_CALLS:
                return False
            up = parent.get(up)
        return False

    for node in ast.walk(tree):
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
            parent.pop(node.value, None)  # a docstring: prose, judged by its users
            continue
        label = _label(node)
        if label in _SELF_READERS:
            return True
        if label == "__doc__" and not shown(node):
            return True
        if label == "__file__" and not folder_only(node):
            return True
        if (isinstance(node, ast.Constant) and isinstance(node.value, str) and node in parent
                and ("__doc__" in node.value or name in node.value) and not shown(node)):
            return True
        if isinstance(node, ast.Subscript) and _label(node.value) == "argv" and not shown(node):
            first = node.slice
            if isinstance(first, ast.Slice):
                first = first.lower or ast.Constant(value=0)
            if not (isinstance(first, ast.Constant) and isinstance(first.value, int) and first.value > 0):
                return True
    return False


def _label(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.alias):
        return node.name
    return ""


def blank_strings(body: str, command: str, script: str, others: List[str]) -> Optional[str]:
    """``body`` with its strings and comments blanked, or None when one of them
    could still run: the script can start a program or run a string, or
    ``command`` hands what ``script`` prints or writes to a shell. ``others``
    are the other scripts the command runs. Same standard as a script given
    inline (shell_context._python_data_body)."""
    from prismor.runtime.shell_context import (
        _HARMLESS_REDIRECT_RE, _STDOUT_EXECUTORS, _python_can_exec, _python_tokens, blank_keep_lines)
    words = re.split(r"[\s;&|(){}'\"]+", command)
    if "`" in command or "$(" in command or "<(" in command or any(
            re.split(r"[/\\]", w)[-1] in _STDOUT_EXECUTORS | {"."} for w in words):
        return None
    written = body + " ".join(re.findall(r">[^;&|]*", _HARMLESS_REDIRECT_RE.sub(" ", command)))
    if any(re.split(r"[/\\]", o)[-1] in written for o in others if o != script):
        return None  # it may be what writes the next script
    parsed = _python_tokens(body)
    if parsed is None or _python_can_exec(body, parsed[1]):
        return None
    return blank_keep_lines(body, parsed[0])
