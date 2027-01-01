"""Extra config folders for people who run Claude Code or Codex on several accounts.

Both agents read their global hooks from one folder, and a second account is a
second folder: ``CLAUDE_CONFIG_DIR=~/.claude-work claude``, or an account added
in a wrapper such as T3 Code. A hook installed only in the default folder never
runs for the others, and nothing says so.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Iterator, List, Optional

_ENV = {"claude": "CLAUDE_CONFIG_DIR", "codex": "CODEX_HOME"}
_T3_DRIVER = {"claude": "claudeAgent", "codex": "codex"}
# A file the agent itself writes in a folder it runs from. Claude Code keeps
# .claude.json next to the default folder but inside any other one, so a plain
# copy of ~/.claude does not match.
_MARKERS = {"claude": (".claude.json",), "codex": ("auth.json",)}


def default_home(agent: str) -> Path:
    """The folder a global install already writes to."""
    if agent == "codex" and os.environ.get("CODEX_HOME"):
        return Path(os.environ["CODEX_HOME"])
    return Path.home() / f".{agent}"


def t3_state(home: Optional[Path] = None) -> Path:
    """T3 Code's data folder. ``home`` names another user's profile, where this
    process's T3CODE_HOME does not apply."""
    base = home / ".t3" if home else Path(os.environ.get("T3CODE_HOME") or Path.home() / ".t3")
    return base / "userdata"


def _t3_homes(agent: str) -> Iterator[Any]:
    """Account folders configured in T3 Code (https://github.com/pingdotgg/t3code)."""
    state = t3_state()
    if agent == "codex":
        yield from sorted(state.glob("providers/codex/*/shadow"))
    try:
        instances = json.loads((state / "settings.json").read_text(encoding="utf-8"))["providerInstances"]
        rows = list(instances.values())
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return
    for row in rows:
        if not isinstance(row, dict) or row.get("driver") != _T3_DRIVER[agent]:
            continue
        config = row.get("config")
        if isinstance(config, dict):
            yield config.get("homePath")
            yield config.get("shadowHomePath")
        env = row.get("environment")
        for var in env if isinstance(env, list) else []:
            if isinstance(var, dict) and var.get("name") == _ENV[agent]:
                yield var.get("value")


def _sibling_homes(agent: str) -> Iterator[Path]:
    """``~/.claude-work``, ``~/.codex_personal``: folders the agent has run from."""
    for path in sorted(Path.home().glob(f".{agent}[-_]*")):
        if any((path / m).is_file() for m in _MARKERS[agent]):
            yield path


def account_homes(agent: str) -> List[Path]:
    """Existing config folders for ``agent`` ("claude" | "codex") besides the default."""
    if agent not in _ENV:
        return []
    seen = {default_home(agent).resolve()}
    out: List[Path] = []
    # ~/.codex is an extra one when CODEX_HOME points the default elsewhere.
    for raw in (Path.home() / f".{agent}", os.environ.get(_ENV[agent]), *_t3_homes(agent), *_sibling_homes(agent)):
        if not raw or not isinstance(raw, (str, Path)):
            continue
        try:
            path = Path(raw).expanduser()
            # A relative folder depends on where the agent starts, so it names no one place.
            if not path.is_absolute() or not path.is_dir() or path.resolve() in seen:
                continue
            seen.add(path.resolve())
        except (OSError, RuntimeError, ValueError):
            continue  # one bad entry must not hide the other accounts
        out.append(path)
    return out
