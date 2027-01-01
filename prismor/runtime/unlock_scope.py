"""Which folder's settings a blocked self-edit would change.

``prismor unlock`` opens a window for one folder. Reading that as "the folder
the agent is in" let an agent working there also change another project's policy
and the user-wide one. The window is held against what the call changes instead:

* a protected file belongs to the folder that holds its config directory, so
  ``~/shop/.prismor/policy.yaml`` is ``~/shop`` and ``~/.claude/settings.json``
  is ``~`` (unlocked with ``cd ~ && prismor unlock``);
* a ``prismor allow`` belongs to the folder it runs in, or its ``--workspace``;
* everything else a self-protection rule stops (``prismor pause``, ``pip
  uninstall prismor``, an agent started with its hooks off) reaches past one
  project, so it takes a window opened from the home folder.

Anything this cannot read for certain (a variable, a relative path inside
``python -c``, a script's own commands) is UNPLACED, which no window covers.
"""
from __future__ import annotations

import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

# Never a real folder, so no grant can name it.
UNPLACED = Path("/dev/null/unplaced")

# Files the self-protection rules guard, as they appear inside a path.
_GUARDED = re.compile(
    r"\.claude/settings|\.prismor(?:-warden)?(?:/|$)|\.codex/(?:hooks\.json|config\.toml)|\.cursor/hooks\.json"
    r"|\.gemini/|\.github/hooks/|\.(?:copilot|grok)/hooks/|windsurf/hooks\.json|\.qwen/settings\.json"
    r"|\.muse/hooks\.json|\.config/muse/settings\.json|\.kiro/agents/|\.openhands/hooks\.json"
    r"|\.agents/(?:hooks\.json|plugins/)|opencode/plugins/|\.openclaw/extensions/|hermes/plugins/"
    r"|hook-dispatch\.py|etc/prismor|(?:site|dist)-packages|(?:site|user)customize\.py"
    r"|(?:pipx/venvs|uv/tools)/prismor", re.IGNORECASE)
_HOME_VAR = re.compile(r"^(?:\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)(?=/|$)", re.IGNORECASE)
_DYNAMIC = re.compile(r"[$`*?\[\]{}%\\]")
_PRISMOR_WORD = re.compile(r"(?:^|/)(?:prismor|immunity)(?:@\S+)?$|^prismor\.\S+$|prismor/runtime/\S+\.py$", re.IGNORECASE)
_CD = frozenset({"cd", "pushd", "chdir", "-C", "-D", "--chdir"})
_CD_IN_CODE = re.compile(r"(?:^|[\s;&|(])(?:cd|pushd|popd|chdir)\b")
# Beyond shell_context._INTERPRETERS: these run an argument as a command too.
_RUNNERS = frozenset({
    "script", "expect", "unbuffer", "watch", "su", "trap", "flock", "parallel", "tmux", "screen", "osascript",
    "pwsh", "powershell", "powershell.exe", "cmd", "cmd.exe", "find", "npx", "uvx", "nix-shell",
})
# `prismor` subcommands that write only to the workspace they run for, or only read.
_ONE_FOLDER = frozenset({
    "allow", "agents", "egress", "mode", "sandbox", "memory", "workspace", "install-hooks", "uninstall-hooks", "setup",
    "lock", "resume", "status", "check", "query"})
_POLICY_ONE_FOLDER = frozenset({"edit", "set", "write", "init", "show"})
_ELSEWHERE = re.compile(r"--(?:scope|workspace)\b|\bPRISMOR_(?:WORKSPACE|SCOPE|HOME)\b")


def _owner(path: Path) -> Path:
    """The workspace a guarded file configures."""
    from prismor.runtime.store import infer_default_workspace
    parts = path.parts
    hidden = [i for i, part in enumerate(parts[:-1]) if i and part.startswith(".")]
    holder = Path(*parts[:hidden[-1]]) if hidden else path.parent
    return infer_default_workspace(holder)


def _owners(word: str, cwds: List[Optional[Path]]) -> Iterator[Path]:
    """Folders the guarded path ``word`` belongs to, following symlinks or not."""
    word = _HOME_VAR.sub("~", word)
    if _DYNAMIC.search(word) or re.match(r"~[^/]", word):
        yield UNPLACED
        return
    word = os.path.expanduser(word)
    for base in ([Path("/")] if os.path.isabs(word) else cwds):
        if base is None:
            yield UNPLACED
            continue
        plain = Path(os.path.normpath(base / word))
        yield _owner(plain)
        yield _owner(plain.resolve())


def _tokens(command: str) -> Optional[List[str]]:
    lex = shlex.shlex(command, posix=True, punctuation_chars="();<>|&\n")
    lex.whitespace_split, lex.commenters, lex.whitespace = True, "", " \t\r"
    try:
        return list(lex)
    except ValueError:
        return None


def _runs_code(words: List[str]) -> bool:
    """Something here may run one of its arguments (or its input) as a program."""
    from prismor.runtime.shell_context import _INTERPRETERS
    return any(base in _RUNNERS or base.rstrip("0123456789.") in _INTERPRETERS
               for base in (os.path.basename(w).lower() for w in words))


def _without_bodies(command: str) -> Tuple[str, List[str]]:
    """(the command without heredoc bodies, bodies an interpreter would run)."""
    from prismor.runtime.shell_context import heredocs
    kept, bodies, pos = [], [], 0
    for h in heredocs(command):
        kept.append(command[pos:h.body_start])
        bodies.append(command[h.body_start:h.body_end])
        pos = h.body_end
    text = "".join(kept) + command[pos:]
    return text, bodies if _runs_code(re.split(r"[\s;&|()]+", text)) else []


def _one_folder(after: List[str]) -> bool:
    """The words after ``prismor`` name a subcommand that changes one workspace."""
    words = list(after)
    while words and words[0].startswith("--workspace"):
        words = words[1 if "=" in words[0] else 2:]
    return bool(words) and (words[0] in _ONE_FOLDER or (words[0] == "policy" and words[1:2] != []
                                                        and words[1] in _POLICY_ONE_FOLDER))


def _is_gh_repo(tokens: List[str], i: int) -> bool:
    """``tokens[i]`` is the ``owner/prismor`` of ``gh pr create -R owner/prismor``:
    a GitHub address, not a program."""
    flag, eq, value = tokens[i].partition("=")
    if eq and flag != "--repo" or not eq and (not i or tokens[i - 1] not in ("-R", "--repo")):
        return False
    start = i
    while start and tokens[start - 1].strip("();<>|&\n"):
        start -= 1
    return tokens[start] == "gh" and bool(re.fullmatch(r"(?:[\w-][\w.-]*/){1,2}[\w.-]+", value if eq else flag))


def _code_folders(code: str) -> Iterator[Path]:
    """What a program or a nested shell command changes. Only a path written in
    full counts: a relative one may be joined to anything."""
    split = [w for w in re.split(r"[\s;&|<>(),=\"'`]+", code) if w]
    for i, word in enumerate(split):
        if _PRISMOR_WORD.search(word) and (
                not _one_folder(split[i + 1:i + 5]) or _ELSEWHERE.search(code) or _CD_IN_CODE.search(code)):
            yield UNPLACED
    literals = [m.group(2) for m in re.finditer(r"([\"'])(.*?)\1", code)]
    rest = re.sub(r"([\"']).*?\1", " ", code)
    for word in [*literals, *re.split(r"[\s;&|<>(),=]+", rest)]:
        if _GUARDED.search(word):
            full = word.startswith(("/", "~", "$HOME", "${HOME}")) and not re.search(r"[\s;&|<>]", word)
            yield from _owners(word, []) if full else (UNPLACED,)


def _shell_folders(command: str, cwd: Path, session_ws: Path) -> Set[Path]:
    from prismor.runtime.store import infer_default_workspace, prismor_home
    text, bodies = _without_bodies(command.replace("\\\n", " "))
    if sys.platform == "win32":
        text = text.replace("\\", "/")
    tokens = _tokens(text)
    if tokens is None:
        return {UNPLACED}

    # Every folder the command moves to counts for every relative path in it, so
    # there is no need to know which `cd` was in force where.
    cwds: List[Optional[Path]] = [cwd]
    runs_code = _runs_code(tokens)
    home = Path.home().resolve()

    def folder(word: str) -> Optional[Path]:
        word = os.path.expanduser(_HOME_VAR.sub("~", word))
        if not word or word.startswith(("-", "~")) or _DYNAMIC.search(word):
            return None
        return Path(os.path.normpath(cwd / word))

    def is_file(word: str) -> bool:
        """A quoted word that is a path with spaces, not a program."""
        return "/" in word and not re.search(r"[;&|<>\"'\n]", word) and os.path.isdir(
            os.path.dirname(cwd / os.path.expanduser(word)))

    for i, tok in enumerate(tokens):
        after = tokens[i + 1] if i + 1 < len(tokens) else ""
        starts = not i or not tokens[i - 1].strip("();<>|&\n")
        if tok == "popd" or (starts and (tok in ("source", ".") or tok[:1] in "$`")):
            cwds.append(None)  # may move anywhere
        elif tok in _CD:
            cwds.append(home if tok == "cd" and not after.strip("();<>|&\n") else folder(after))
        elif tok.startswith("--chdir="):
            cwds.append(folder(tok.split("=", 1)[1]))
        elif runs_code and _CD_IN_CODE.search(tok):
            cwds.append(None)
    if any(_CD_IN_CODE.search(body) for body in bodies):
        cwds.append(None)

    found: Set[Path] = set()
    here = False  # a prismor command that changes the folder it runs in
    for i, tok in enumerate(tokens):
        after = tokens[i + 1] if i + 1 < len(tokens) else ""
        flag, eq, value = tok.partition("=")
        if re.search(r"[\s<>\"'()]", tok) and tok.strip("<>()&|;\n") and not is_file(tok):
            if not runs_code and i and tokens[i - 1] in ("--pattern", "--reason"):
                continue  # the text of an exception, never run
            found.update(_code_folders(tok))
            here = here or (runs_code and any(_PRISMOR_WORD.search(w) for w in re.split(r"[\s;&|()\"'`]+", tok)))
            continue
        if flag in ("--workspace", "PRISMOR_WORKSPACE"):
            target = folder(value if eq else after)
            found.add(infer_default_workspace(target) if target else UNPLACED)
        elif flag in ("--scope", "PRISMOR_SCOPE") and (value if eq else after) != "project":
            found.add(home)
        elif flag == "PRISMOR_HOME" and eq:
            if folder(value) == prismor_home():
                continue  # already in use; our own messages print it this way
            found.add(UNPLACED)
        elif _PRISMOR_WORD.search(tok) and not _is_gh_repo(tokens, i):
            if _one_folder(tokens[i + 1:i + 5]):
                here = True
            else:
                found.add(home)
        word = value if eq and re.match(r"-{0,2}[\w-]+$", flag) else tok
        if _GUARDED.search(word):
            found.update(_owners(word, cwds))
    for body in bodies:
        found.update(_code_folders(body))
        here = here or any(_PRISMOR_WORD.search(w) for w in re.split(r"[\s;&|()\"'`]+", body))

    if here:
        # `prismor` takes PRISMOR_WORKSPACE over its folder, and the agent's
        # shell has the environment this hook has.
        pinned = os.environ.get("PRISMOR_WORKSPACE")
        found.update([session_ws] if pinned else
                     [UNPLACED if base is None else infer_default_workspace(base) for base in cwds])
    return found or {home}


def folders_changed(event: Dict[str, Any], finding: Dict[str, Any], cwd: Path, session_ws: Path) -> Set[Path]:
    """Every workspace whose settings this call would change. Never empty."""
    if finding.get("viaScript"):
        return {UNPLACED}  # the script's own `cd`s and variables are not followed
    if event.get("type") == "shell":
        return _shell_folders(str(event.get("command") or ""), cwd, session_ws)
    meta = event.get("metadata")
    named = [event.get("path"), *((meta.get("patch_paths") or []) if isinstance(meta, dict) else [])]
    found: Set[Path] = set()
    for path in named:
        path = str(path or "").replace("\\", "/")
        if _GUARDED.search(path):
            found.update(_owners(path, [cwd]))
    return found or {session_ws}


def window_folder(event: Dict[str, Any], finding: Dict[str, Any], cwd: Any, session_ws: Path) -> Path:
    """The folder a window must cover for this call: one it does not cover if
    there is such a folder, so asking ``unlock.is_open`` about it is the answer."""
    from prismor.runtime import unlock
    try:
        base = Path(cwd) if isinstance(cwd, str) and cwd else session_ws
        found = sorted(folders_changed(event, finding, base, session_ws))
    except (OSError, RuntimeError, ValueError, TypeError):
        return UNPLACED
    if UNPLACED in found:
        return UNPLACED  # whatever else it changes, no window can cover this call
    return next((f for f in found if not unlock.is_open(f)), found[0])
