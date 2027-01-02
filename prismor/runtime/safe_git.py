"""git, for Prismor's own reads of a repository the agent can write.

A repository's config can name programs that git runs during ordinary reads:
fsmonitor, clean/process filters, textconv, signature checking, hooks, and a
promisor remote's transport. Prismor reads repositories from inside its hooks,
outside any sandbox and before the agent's command is allowed, so every such
read goes through :func:`run`. The user's global config is left alone except
where a key below turns a feature off for these reads.
"""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path
from typing import Any, List, Sequence, Set

_OFF = ("core.fsmonitor=false", f"core.hooksPath={os.devnull}",
        "log.showSignature=false",
        "diff.submodule=short")  # "diff" starts a child git without our --no-textconv
_PATCH_COMMANDS = {"log", "show", "diff"}       # would run textconv / external diff
_CONTENT_COMMANDS = {"add", "diff", "status"}  # would run filters
# Bounds on what the repository can make us do. Past them the answer is "could
# not check", which callers must not read as "nothing to find".
_MAX_REPOS = 100
_MAX_FILTERS = 64
_MAX_FILTER_NAME = 200  # with _MAX_FILTERS, keeps the ``-c`` list under the argv limit


class UnsafeRepoConfig(Exception):
    """This module cannot switch off every program the repository names."""


def head_is_published(cwd: Path) -> bool:
    """A local remote-tracking branch must contain HEAD, possibly as an ancestor."""
    try:
        result = run(["for-each-ref", "--contains=HEAD", "--count=1", "--format=%(objectname)",
                      "refs/remotes/"], cwd, timeout=1)
        return result.returncode == 0 and bool(result.stdout.strip())
    except (OSError, subprocess.TimeoutExpired, UnsafeRepoConfig):
        return False


def _exec(overrides: Sequence[str], args: Sequence[str], cwd: Any, **kw: Any) -> subprocess.CompletedProcess:
    argv = ["git"]
    for item in overrides:
        argv += ["-c", item]
    # No transport at all: a missing object in a partial clone must not fetch.
    env = {**os.environ, "GIT_ALLOW_PROTOCOL": ""}
    return subprocess.run(argv + list(args), cwd=cwd, env=env, capture_output=True, **kw)


def _read(args: Sequence[str], cwd: Path, deadline: float) -> str:
    left = deadline - time.monotonic()
    if left > 0:
        try:
            return os.fsdecode(_exec(_OFF, args, cwd, timeout=left).stdout)
        except subprocess.TimeoutExpired:
            pass
    raise UnsafeRepoConfig("checking the repository config took too long")


def _filters_off(cwd: Any, deadline: float) -> List[str]:
    """``-c`` values that disable every filter driver defined by the repository
    itself, or by a submodule in its index (git hands ``-c`` down to the child
    it starts inside a submodule)."""
    top = _read(["rev-parse", "--show-toplevel"], Path(cwd), deadline).rstrip("\n")
    if not top:
        return []
    names: Set[str] = set()
    todo, seen = [Path(top)], set()
    while todo:
        repo = todo.pop()
        if repo in seen:
            continue
        seen.add(repo)
        if len(seen) > _MAX_REPOS:
            raise UnsafeRepoConfig("too many submodules to check")
        for scope in ("--local", "--worktree"):
            keys = _read(["config", scope, "--includes", "-z", "--name-only", "--get-regexp", r"^filter\."],
                         repo, deadline)
            names |= {k[len("filter."):].rsplit(".", 1)[0] for k in keys.split("\0") if k.count(".") >= 2}
        for entry in _read(["ls-files", "-s", "-z"], repo, deadline).split("\0"):
            if entry.startswith("160000 "):
                sub = repo / entry.split("\t", 1)[1]
                if (sub / ".git").exists():  # not checked out: git would not enter it either
                    todo.append(sub)
    if len(names) > _MAX_FILTERS:
        raise UnsafeRepoConfig(f"the repository defines more than {_MAX_FILTERS} filters")
    out: List[str] = []
    for name in sorted(names):
        # ``-c`` splits at the first ``=``, so such a name cannot be overridden.
        if len(name) > _MAX_FILTER_NAME or "=" in name or "\n" in name:
            raise UnsafeRepoConfig(f"filter name {name[:60]!r} cannot be overridden")
        # An empty ``process`` already makes current git skip ``clean``; both are
        # emptied so this does not rest on that precedence.
        out += [f"filter.{name}.clean=", f"filter.{name}.process=", f"filter.{name}.required=false"]
    return out


def run(args: Sequence[str], cwd: Any, *, timeout: float, **kw: Any) -> subprocess.CompletedProcess:
    """``subprocess.run(["git", *args])`` with repository-named programs off.

    ``args[0]`` must be the subcommand. Output is captured.
    """
    command, rest = args[0], list(args[1:])
    overrides = list(_OFF)
    if command in _CONTENT_COMMANDS:
        overrides += _filters_off(cwd, time.monotonic() + timeout)
    if command in _PATCH_COMMANDS:
        rest = ["--no-textconv", "--no-ext-diff", *rest]
    return _exec(overrides, [command, *rest], cwd, timeout=timeout, **kw)
