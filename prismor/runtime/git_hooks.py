"""Which hook scripts a ``git`` command will run.

``git push`` runs ``pre-push``, so a command that names no script still runs
one. Everything here reads files only: calling git to ask would cost a process
per command, and a repository's own config can make git run programs.
"""
from __future__ import annotations

import os
import re
from itertools import islice
from typing import Dict, List, NamedTuple, Optional, Tuple

_COMMIT = ("pre-commit", "prepare-commit-msg", "commit-msg", "post-commit")
_REWRITE = ("post-rewrite", "post-checkout")
_HOOKS: Dict[str, Tuple[str, ...]] = {
    "commit": (*_COMMIT, "post-rewrite"),
    "push": ("pre-push",),
    "merge": ("pre-merge-commit", *_COMMIT[1:3], "post-merge"),
    "pull": ("pre-merge-commit", *_COMMIT[1:3], "post-merge", "pre-rebase", *_REWRITE),
    "rebase": ("pre-rebase", *_REWRITE, *_COMMIT),
    "cherry-pick": _COMMIT[1:],
    "revert": _COMMIT[1:],
    "am": ("applypatch-msg", "pre-applypatch", "post-applypatch"),
    "checkout": ("post-checkout",),
    "switch": ("post-checkout",),
    "worktree": ("post-checkout",),
}
# What --no-verify turns off.
_VERIFY = frozenset({"pre-commit", "commit-msg", "pre-merge-commit", "pre-push", "pre-rebase",
                     "applypatch-msg", "pre-applypatch"})
_VALUE_FLAGS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
                          "--config-env", "--super-prefix", "--attr-source"})
_SHELL_WORDS = frozenset({"!", "if", "then", "elif", "else", "while", "until", "do", "time"})

# `git -c core.hooksPath=x push`, `git config core.hooksPath x && git push`.
_TYPED_PATH = re.compile(r"""core\.hookspath(?:\s*=\s*|\s+)("[^"\n]*"|'[^'\n]*'|[^\s;&|()<>"']+)""", re.I)
# A hooksPath line, or the path of an included config file.
_CONFIG_PATH = re.compile(r"^[ \t]*(?:\[[^\]\n]*\][ \t]*)?(hookspath|path)[ \t]*=[ \t]*(.+?)[ \t]*$", re.I | re.M)
_MAX_CONFIG_BYTES = 64 * 1024
_MAX_CONFIGS = 8
_MAX_FOLDERS = 8


class Hook(NamedTuple):
    label: str     # name to show
    path: str      # real path
    top: str       # working tree the hook runs in


def _read(path: str) -> str:
    try:
        if not os.path.isfile(path):
            return ""
        with open(path, "rb") as fh:
            return fh.read(_MAX_CONFIG_BYTES).decode("utf-8", "replace")
    except (OSError, ValueError):
        return ""


def _git_commands(segments: List[List[str]]) -> Tuple[Dict[str, None], List[str]]:
    """Hook names the commands run, in order, and the folders given to -C."""
    names: Dict[str, None] = {}
    folders: List[str] = []
    for tokens in segments:
        at = 0
        while at < len(tokens) and tokens[at] in _SHELL_WORDS:
            at += 1
        if at >= len(tokens) or re.sub(r"\.exe$", "", re.split(r"[/\\]", tokens[at])[-1]) != "git":
            continue
        args = tokens[at + 1:]
        here = ""
        while args and args[0].startswith("-"):
            if args[0] == "-C" and len(args) > 1:
                here = os.path.join(here, os.path.expanduser(args[1]))  # each -C is relative to the last
            args = args[2 if args[0] in _VALUE_FLAGS else 1:]
        hooks = _HOOKS.get(args[0]) if args else None
        if not hooks:
            continue
        if here:
            folders.append(here)
        unverified = "--no-verify" in args or (args[0] == "commit" and "-n" in args)
        names.update(dict.fromkeys(h for h in hooks if not (unverified and h in _VERIFY)))
        # Git runs this one on every branch or tag change.
        names["reference-transaction"] = None
    return names, folders


def _repository(folder: str) -> Optional[Tuple[str, str, str]]:
    """(working tree, its git folder, the shared git folder) that holds ``folder``."""
    while True:
        dot = os.path.join(folder, ".git")
        if os.path.isdir(dot):
            return folder, dot, dot
        if os.path.isfile(dot):  # a linked worktree or a submodule
            m = re.match(r"gitdir:[ \t]*(.+)", _read(dot))
            if not m:
                return None
            own = os.path.normpath(os.path.join(folder, m.group(1).strip()))
            shared = _read(os.path.join(own, "commondir")).strip()
            return folder, own, os.path.normpath(os.path.join(own, shared)) if shared else own
        parent = os.path.dirname(folder)
        if parent == folder:
            return None
        folder = parent


def _configured_paths(own: str, shared: str) -> List[str]:
    """Every core.hooksPath the repository's or user's config sets."""
    home = os.path.expanduser("~")
    queue = [os.path.join(shared, "config"), os.path.join(own, "config.worktree"),
             os.path.join(home, ".gitconfig"), os.path.join(home, ".config", "git", "config")]
    found: Dict[str, None] = {}
    done = set()
    while queue and len(done) < _MAX_CONFIGS:
        path = queue.pop(0)
        if path in done:
            continue
        done.add(path)
        for m in _CONFIG_PATH.finditer(_read(path)):
            value = os.path.expanduser(m.group(2).strip("\"'"))
            if m.group(1).lower() == "path":
                queue.append(os.path.normpath(os.path.join(os.path.dirname(path), value)))
            else:
                found[value] = None
    return list(found)


def _inside(path: str, folder: str) -> bool:
    try:
        return os.path.commonpath([path, os.path.realpath(folder)]) == os.path.realpath(folder)
    except (OSError, ValueError):
        return False


def hooks_run_by(segments: List[List[str]], command: str, dirs: List[str], root: str) -> List[Hook]:
    """The hook files ``command`` runs, for a command that may be in ``dirs``.

    Only for repositories that hold a folder inside ``root``, and only files
    inside the repository or its git folder: the config is text an agent can
    write, and must not point this at the rest of the disk.
    """
    names, extra = _git_commands(segments)
    if not names:
        return []
    typed = [os.path.expanduser(m.group(1).strip("\"'")) for m in islice(_TYPED_PATH.finditer(command), 4)]
    joined = [os.path.normpath(os.path.join(d, e)) for e in extra for d in dirs[:_MAX_FOLDERS]]
    repos: Dict[Tuple[str, str, str], None] = {}
    for folder in list(dict.fromkeys([*joined, *dirs]))[:4 * _MAX_FOLDERS]:
        real = os.path.realpath(folder)
        if os.path.isdir(real) and _inside(real, root):
            repo = _repository(real)
            if repo:
                repos[repo] = None

    out: Dict[str, Hook] = {}
    for top, own, shared in islice(repos, _MAX_FOLDERS):
        paths = typed + _configured_paths(own, shared)
        folders = [os.path.join(top, p) for p in paths]
        # Husky 9 points git at `.husky/_`, whose files run the ones beside it.
        folders += [os.path.dirname(f.rstrip("/\\")) for f in folders
                    if os.path.basename(f.rstrip("/\\")) == "_"]
        # A command that touches the setting may be taking it away.
        if not paths or "hookspath" in command.lower():
            folders.append(os.path.join(shared, "hooks"))
        for folder in dict.fromkeys(folders):
            for name in names:
                real = os.path.realpath(os.path.join(folder, name))
                if real not in out and os.path.isfile(real) and (_inside(real, top) or _inside(real, shared)):
                    label = os.path.relpath(real, os.path.realpath(top)) if _inside(real, top) else f".git/hooks/{name}"
                    out[real] = Hook(label.replace(os.sep, "/"), real, top)
    return list(out.values())
