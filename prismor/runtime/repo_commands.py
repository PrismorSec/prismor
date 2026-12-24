"""Commands a repository runs by itself: when an editor opens the folder, a dev
container starts, or T3 Code makes a worktree.

Nobody types them, so no tool call shows them and no hook can stop them. The
extension ledger lists each file that has some, and flags it when their text
changes. Only automatic commands count: a task somebody picks from a menu is
an ordinary script.
"""
from __future__ import annotations

import re
import shlex
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

_MAX_BYTES = 512 * 1024
_MAX_TASKS = 1000
_MAX_SCRIPTS = 200
_SCRIPT_SUFFIXES = {".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".cmd", ".bat", ""}
# initializeCommand runs on the machine itself; the others run in the container.
_DEVCONTAINER = ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand",
                 "postStartCommand", "postAttachCommand")
_WORKSPACE_VAR = re.compile(r"\$\{(?:workspaceFolder|workspaceRoot|localWorkspaceFolder|containerWorkspaceFolder)\}/?")


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _word(value: Any) -> str:
    """VS Code writes a word as a string or as {"value", "quoting"}."""
    return str(value.get("value") or "") if isinstance(value, dict) else str(value or "")


def _t3(data: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    layout = _dict(data.get("worktreeLayout"))
    for key in ("create", "remove"):
        if layout.get(key):
            yield f"worktreeLayout.{key}", str(layout[key])
    for script in map(_dict, _list(data.get("scripts"))):
        when = [k for k in ("runOnWorktreeCreate", "runOnSettle") if script.get(k) is True]
        if when and script.get("command"):
            yield "+".join(when), str(script["command"])


def _vscode(data: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    tasks = [t for t in _list(data.get("tasks")) if isinstance(t, dict)]
    if len(tasks) > _MAX_TASKS:
        raise ValueError("too many tasks")

    def label(t: Dict[str, Any]) -> str:
        return str(t.get("label") or t.get("taskName") or "")

    queue = [t for t in tasks if _dict(t.get("runOptions")).get("runOn") == "folderOpen"]
    queued, links = {id(t) for t in queue}, 0
    for task in queue:  # grows while it runs: a task also runs the ones it depends on
        deps = task.get("dependsOn")
        deps = deps if isinstance(deps, list) else [deps]
        links += len(deps)
        if links > _MAX_TASKS * 2:
            raise ValueError("too many dependencies")
        for dep in deps:
            for t in tasks:
                if id(t) not in queued and (label(t) == dep if isinstance(dep, str) else isinstance(dep, dict)
                                            and bool(dep) and all(t.get(k) == v for k, v in dep.items())):
                    queued.add(id(t))
                    queue.append(t)
        for system in ("", "windows", "osx", "linux"):
            spec = _dict(task.get(system)) if system else task
            command = _word(spec.get("command"))
            if not command and not system and task.get("script"):
                command = f"{task.get('type') or 'npm'} run {task['script']}"
            args = spec.get("args") or (task.get("args") if system and command else None)
            words = [command or (_word(task.get("command")) if args else "")]
            words += [shlex.quote(_word(a)) for a in _list(args)]
            if any(words):
                yield "folderOpen" + (f" ({system})" if system else ""), " ".join(words).strip()


def _devcontainer(data: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    for key in _DEVCONTAINER:
        value = data.get(key)
        for one in value.values() if isinstance(value, dict) else [value]:
            text = shlex.join(map(str, one)) if isinstance(one, list) else str(one or "")
            if text:
                yield key, text


def files(workspace: Path) -> List[Tuple[Path, str, Any]]:
    """(path, fixed name, parser) for every place this module reads."""
    box = workspace / ".devcontainer"
    try:
        nested = sorted(box.glob("*/devcontainer.json"))[:20]
    except OSError:
        nested = []
    return [(workspace / "t3.json", "t3.json (worktree commands)", _t3),
            (workspace / ".vscode" / "tasks.json", ".vscode/tasks.json (runs on folder open)", _vscode)] + [
            (p, "devcontainer.json (container commands)", _devcontainer)
            for p in [box / "devcontainer.json", workspace / ".devcontainer.json", *nested]]


def _scripts(workspace: Path, commands: str) -> Iterator[bytes]:
    """Contents of the workspace scripts the commands name, so that approving
    ``bash setup.sh`` does not approve every later version of setup.sh.

    ponytail: only scripts named in the text, and the first 200 of them. What
    those scripts call in turn is not followed.
    """
    root, seen = workspace.resolve(), set()
    for word in dict.fromkeys(re.split(r"[\s;&|()<>\"'`]+", _WORKSPACE_VAR.sub("", commands))):
        if len(seen) >= _MAX_SCRIPTS:
            return
        if "/" not in word and "." not in word:
            continue  # `make`, `npm`: a program, not a file here
        try:
            path = (root / word).resolve()
            if path in seen or path.suffix not in _SCRIPT_SUFFIXES or root not in path.parents \
                    or not path.is_file():
                continue
            seen.add(path)
            yield str(path.stat().st_size).encode() + b":" + _read(path)
        except (OSError, ValueError):
            continue


def _read(path: Path) -> bytes:
    with path.open("rb") as fh:
        return fh.read(_MAX_BYTES + 1)


def discover(workspace: Path) -> List[Dict[str, Any]]:
    """One entry per file: {path, name, commands: [(when, text)], content}.

    ``name`` never carries text from the repository, because it is shown to the
    model inside a Prismor notice. ``commands`` is None when the file cannot be
    parsed: an editor may be more forgiving, so it is listed instead of skipped.
    """
    from prismor.runtime.scanner import decode_bytes, loads_jsonc
    out: List[Dict[str, Any]] = []
    for path, name, parse in files(workspace):
        try:
            if not path.is_file():
                continue
            raw = _read(path)
        except OSError:
            continue
        commands: Optional[List[Tuple[str, str]]]
        try:
            data = loads_jsonc(decode_bytes(raw))
            if len(raw) > _MAX_BYTES or not isinstance(data, dict):
                raise ValueError("too large, or not an object")
            commands = list(parse(data))
        except (ValueError, IndexError, RecursionError):
            commands = None
        if commands is None:
            out.append({"path": path, "name": name + ", could not be read", "commands": None, "content": raw})
        elif commands:
            content = "\n".join(f"{when}\0{text}" for when, text in commands).encode("utf-8", "replace")
            content += b"\0".join([b"", *_scripts(workspace, "\n".join(text for _, text in commands))])
            out.append({"path": path, "name": name, "commands": commands, "content": content})
    return out
