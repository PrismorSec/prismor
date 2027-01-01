"""Run a proposed command that names cloaked secrets, for an agent with no hook.

The proxy masks a secret on its way to the model, so the model answers with a
command holding ``@@SECRET:name@@``. With hooks, Prismor fills that in as the
command starts. Behind the proxy alone nothing did, and the shell got the
placeholder. So an allowed shell call that names a secret in this machine's
vault is handed over as::

    prismor cloak run -- bash -c '<the command, placeholders intact>' prismor-proxy

``cloak run`` fills the values where nothing is recorded, screens the resolved
command and masks its output. The last word is bash's ``$0``: it marks the
wrapper as ours, so :func:`unwrap_history` can put the model's own command back
when the agent sends the conversation again. Otherwise the model would see, and
start copying, a command it never wrote.
"""
from __future__ import annotations

import json
import os
import shlex
import shutil
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

MARK = "prismor-proxy"
_RUN = " cloak run -- bash -c "
_MODULE = " -m prismor.runtime.immunity_cli"
#: Keys that hold a whole shell line. ``script``/``code``/``input`` are left
#: out: on other tools they hold Python, a URL or a patch.
_KEYS = ("command", "cmd", "CommandLine", "commandLine", "command_line")
_SHELLS = ("bash", "sh", "zsh", "dash")
_SHELL_FLAGS = ("-c", "-lc", "-cl", "-ic")


def _program() -> str:
    # The agent's shell normally shares the proxy's PATH.
    return "prismor" if shutil.which("prismor") else shlex.quote(sys.executable) + _MODULE


def wrap_command(command: str) -> Optional[str]:
    """``command`` run through ``cloak run``, or None when it needs no wrapping."""
    from prismor.runtime.cloaking.runtime import _is_cloak_run_command, placeholder_names
    from prismor.runtime.cloaking.secrets_store import is_registered
    from prismor.runtime.egress import _only_prismor_dry_runs
    # A name this vault does not hold is text (docs, a test), or another
    # machine's secret: a hosted proxy's vault is empty.
    if os.name == "nt" or not any(is_registered(n) for n in placeholder_names(command)):
        return None
    if _is_cloak_run_command(command) or _only_prismor_dry_runs(command):
        return None
    return f"{_program()}{_RUN}{shlex.quote(command)} {MARK}"


def unwrap_command(command: str) -> Optional[str]:
    """The command inside exactly :func:`wrap_command`'s rewrite, else None."""
    if not command.endswith(" " + MARK) or _RUN not in command:
        return None
    try:
        inner = shlex.split(command)[-2]
    except (ValueError, IndexError):
        return None
    tail = f"{_RUN}{shlex.quote(inner)} {MARK}"
    if not command.endswith(tail):
        return None
    head = command[:-len(tail)]
    return inner if head == "prismor" or head.endswith(_MODULE) else None


def _in_script(script: str, change: Callable[[str], Optional[str]]) -> Optional[str]:
    """``script`` (Codex code mode) with ``change`` applied to each ``cmd: "..."``.
    A command the script builds from pieces is not seen, as in ``code_mode_calls``."""
    from prismor.runtime.mirror import _JS_COMMAND_KEY, _JS_STRING, _js_value
    out: List[str] = []
    at = 0
    for key in _JS_COMMAND_KEY.finditer(script):
        literal = _JS_STRING.match(script, key.end())
        if key.group(1) != "cmd" or not literal or key.end() < at:
            continue
        if literal.group(0)[0] == "`" and "${" in literal.group(0):
            continue                        # filled in when the script runs
        new = change(_js_value(literal))
        if new is not None:
            out += [script[at:literal.start()], json.dumps(new, ensure_ascii=False)]
            at = literal.end()
    return "".join(out) + script[at:] if out else None


def wrap_args(tool_name: str, args: Any) -> Optional[Dict[str, Any]]:
    """The tool call's arguments with its command wrapped, or None to leave it."""
    from prismor.runtime import mirror
    if not isinstance(args, dict):
        return None
    if tool_name == "exec" and isinstance(args.get("input"), str):
        script = _in_script(args["input"], wrap_command)
        return {**args, "input": script} if script is not None else None
    # Exact names only. What merely sounds like a shell (an MCP tool, `ssh_exec`)
    # may run on another machine. Monitor is left out: cloak run prints a
    # command's output when it ends, and Monitor watches one that does not.
    if mirror._TOOL_ALIASES.get(str(tool_name or "").strip().lower()) != "Bash":
        return None
    for key in _KEYS:
        value = args.get(key)
        new: Any = None
        if isinstance(value, str):
            new = wrap_command(value)
        elif (isinstance(value, list) and len(value) == 3 and all(isinstance(v, str) for v in value)
                and os.path.basename(value[0]) in _SHELLS and value[1] in _SHELL_FLAGS):
            line = wrap_command(value[2])
            new = [value[0], value[1], line] if line else None
        if new:
            return {**args, key: new}
    return None


def dumps(args: Any) -> str:
    """Compact, as models write tool arguments, so unwrapping gives back the
    text the provider cached."""
    return json.dumps(args, ensure_ascii=False, separators=(",", ":"))


def wrap_call(call: Any, tool_name: str, args: Any) -> bool:
    """Wrap one call object of a reply in place, whatever its dialect (the
    objects ``proxy._response_calls`` lists). True when it changed."""
    if not isinstance(call, dict):
        return False
    if call.get("type") == "shell_call":            # one shell line per entry
        action = call.get("action") or {}
        lines = action.get("commands")
        if not isinstance(lines, list):
            return False
        wrapped = [(wrap_command(c) if isinstance(c, str) else None) or c for c in lines]
        action["commands"], changed = wrapped, wrapped != lines
        return changed
    new = wrap_args(tool_name, args)
    if new is None:
        return False
    if call.pop("partialArgs", None):               # Gemini fragments, put together
        call["args"] = {}
    for holder in (call.get("custom"), call.get("function"), call):
        if not isinstance(holder, dict):
            continue
        if isinstance(holder.get("arguments"), str):
            holder["arguments"] = dumps(new)
            return True
        if isinstance(holder.get("input"), str):    # custom tools: free text
            holder["input"] = new["input"]
            return True
        for key in ("arguments", "input", "args", "parameters", "action"):
            if isinstance(holder.get(key), dict):
                holder[key] = new
                return True
    return False


def unwrap_history(node: Any) -> bool:
    """Put the model's own commands back in a request, in place."""
    changed = False
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    for key, value in list(items):
        if isinstance(value, str):
            new = _unwrap_text(value) if MARK in value else None
            if new is not None:
                node[key] = new
                changed = True
        else:
            changed = unwrap_history(value) or changed
    return changed


def _unwrap_text(text: str) -> Optional[str]:
    plain = unwrap_command(text)
    if plain is not None:
        return plain
    if text.startswith("{"):                        # arguments sent as a JSON string
        try:
            args = json.loads(text)
        except ValueError:
            return None
        return dumps(args) if unwrap_history(args) else None
    return _in_script(text, unwrap_command)


def agent_fills_placeholders(headers: Any, cwd: str) -> bool:
    """Whether the calling agent has a Prismor hook that resolves them itself:
    Claude Code's cloak hooks, in any of its settings files."""
    if not (headers.get("x-claude-code-session-id") or "").strip():
        return False
    from prismor.runtime.cloaking import installer
    main = Path.home() / ".claude" / "settings.json"
    paths = [main]
    try:
        paths += installer._account_settings(main)
    except Exception:
        pass
    if cwd:
        paths += [Path(cwd) / ".claude" / n for n in ("settings.json", "settings.local.json")]
    for path in paths:
        try:
            if installer.status(workspace=Path(cwd or "/"), config_path=path)["installed"]:
                return True
        except Exception:
            continue
    return False
