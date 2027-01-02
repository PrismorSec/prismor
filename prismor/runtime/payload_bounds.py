"""Bound the size of what one hook call makes the guard analyse.

Rules, normalisers and tokenisers (shlex builds a token by repeated string
concatenation, so one 5 MB word costs minutes) are not linear on adversarial
input.  A model that pads a command past the agent's hook timeout makes the
hook die, and most agents then run the tool: padding would turn enforcement
off.  So every oversize string is cut to a head+tail window before anything
reads it, and the oversize itself is a finding:

* a shell command over the command cap cannot be fully read in the time budget,
  and the unread middle is exactly where a padded attack hides: in enforce it
  is blocked (``payload-too-large``) with a message saying how to proceed;
* so is a command that grows past the expanded cap once the engine adds its
  rewritten spellings: matching time follows that size, not the typed one;
* and one whose variables, once substituted, add too much text or make a huge
  unbroken word (``x=<200 letters>; echo $x$x$x...``): the engine leaves most
  uses as written, matches the rest, and blocks it;
* any other field (file content, a tool's output, a prompt) is scanned through
  its head and tail windows and allowed when they are clean, with a warn
  finding.  ponytail: a secret or injection only in the middle of a >256 KB
  field is not seen; a chunked pass is the upgrade if that gap matters.

Standard library only.
"""
import os
import re
from typing import Any, Dict, List

_CMD_KEYS = {"command", "cmd", "commands", "script", "code"}
_LONG_RUN = re.compile(r"\S{513,}")
# Several policy regexes restart at every `;`/`|`/`$(` and then run `\S*` to
# the end of the word, so an unbroken word of n characters costs ~n^2 per rule
# (a 20 KB `;;;;...` took 17 s). Real commands have no 512+ character words
# except a base64 blob; the sum of squares caps how much of that is analysed.
_RUN_BUDGET = 2048 * 2048
_COMMAND_WINDOW = 8192
_GROWN_WINDOW = 2048
# Substituting variables may add this much run cost on top of the text's own: a
# 1.5 KB token used in several calls fits, a 200-letter value glued 100 times not.
_EXPANSION_RUN_BUDGET = 4096 * 4096
# Characters substitution may add to a command that is over a limit, and so is
# refused: enough for the names and paths of a command, not for padding.
EXPANSION_FALLBACK = 1024


def _run_cost(text: str) -> int:
    return sum(len(m.group()) ** 2 for m in _LONG_RUN.finditer(text))


def _pathological(text: str) -> bool:
    return _run_cost(text) > _RUN_BUDGET


def expanded_runs_too_long(text: str, expanded: str) -> bool:
    return _run_cost(expanded) - _run_cost(text) > _EXPANSION_RUN_BUDGET


def _cap(name: str, default: int) -> int:
    try:
        return max(int(os.environ.get(name, "") or default), 1024)
    except ValueError:
        return default


def command_cap() -> int:
    return _cap("PRISMOR_MAX_COMMAND_BYTES", 128 * 1024)


def expanded_cap() -> int:
    # ponytail: size is a rough proxy (150 KB takes 1.5 s as prose, over 8 s as dense
    # code); the hook deadline still refuses what this lets through.
    return _cap("PRISMOR_MAX_EXPANDED_BYTES", 150 * 1024)


def substitution_cap() -> int:
    """Characters that substituting variables may add to a command. Text built
    this way can be all `;`, where 34 KB took the whole hook limit. The most any
    of 41,621 logged agent commands added was 3 KB."""
    return expanded_cap() // 10


def _expanded_size(event: Dict[str, Any]) -> Dict[str, Any]:
    """Characters the rules would read for this command when that is too many, else {}."""
    command = event.get("command")
    if not isinstance(command, str) or not 1024 < len(command) <= command_cap() or _pathological(command):
        return {}
    cut = unread_expansion(command)
    if cut and len(command) > _COMMAND_WINDOW:
        return {"expanded": cut[0]["expanded"], "variables": True}  # refused anyway: do not also match all of it
    from prismor.runtime.policy_engine import _normalize_command
    meta = event.get("metadata")
    size = len(_normalize_command(command, str((meta if isinstance(meta, dict) else {}).get("cwd") or "")))
    return {"expanded": size} if size > expanded_cap() else {}


def field_cap() -> int:
    return _cap("PRISMOR_MAX_FIELD_BYTES", 256 * 1024)


def _window(text: str, cap: int) -> str:
    half = cap // 2
    return f"{text[:half]}\n[prismor: {len(text) - cap} characters elided]\n{text[-half:]}"


def bound_event(event: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Cut oversize strings in ``event`` to windows, in place.

    Returns one record per cut: ``{"path", "size", "command"}``.
    """
    cuts: List[Dict[str, Any]] = []
    shell = event.get("type") == "shell"
    ccap, fcap = command_cap(), field_cap()
    grown = _expanded_size(event) if shell else {}

    def walk(node: Any, path: str, depth: int) -> None:
        if depth > 8:
            return
        items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
        for key, val in list(items):
            here = f"{path}.{key}" if path else str(key)
            if isinstance(val, str):
                is_cmd = shell and str(key) in _CMD_KEYS
                cap = ccap if is_cmd else fcap
                if is_cmd and grown:
                    if len(val) > _GROWN_WINDOW:
                        node[key] = _window(val, _GROWN_WINDOW)
                    cuts.append({"path": here, "size": len(val), "command": True, **grown})
                elif len(val) > cap or (is_cmd and _pathological(val)):
                    node[key] = _window(val, _COMMAND_WINDOW if is_cmd else cap)
                    cuts.append({"path": here, "size": len(val), "command": is_cmd})
            elif isinstance(val, (dict, list)):
                walk(val, here, depth + 1)

    walk(event, "", 0)
    return cuts


def unread_expansion(command: str) -> List[Dict[str, Any]]:
    """The cut record for variable uses the engine left as written, if any."""
    from prismor.runtime.egress import _expand_command_vars
    full = _expand_command_vars(command)[1]
    return [{"path": "command", "size": len(command), "command": True, "expanded": full, "variables": True}] if full else []


def findings_for(cuts: List[Dict[str, Any]], session_id: str, seq: int) -> List[Dict[str, Any]]:
    """The finding for the cuts: block for a command, warn for anything else."""
    out: List[Dict[str, Any]] = []
    cmd = [c for c in cuts if c["command"]]
    rest = [c for c in cuts if not c["command"]]
    if cmd:
        size = max(c["size"] for c in cmd)
        grown = max(c.get("expanded", 0) for c in cmd)
        out.append({
            "id": f"{session_id}:payload-too-large:{seq}", "ruleId": "payload-too-large",
            "action": "block", "mode": "enforce", "severity": "HIGH", "category": "payload-too-large",
            "title": ((f"Shell command is {size:,} characters and expands to {grown:,} "
                       + (f"when its variables are filled in, which may add {substitution_cap():,} at most, "
                          "or less in one unbroken word."
                          if any(c.get("variables") for c in cmd) else
                          f"for screening. The limit is {expanded_cap():,}.")
                       + " That is too large to check in time. Save each file with the Write tool "
                         "instead of cat <<EOF, then run a short command. A person can raise "
                         "PRISMOR_MAX_EXPANDED_BYTES.")
                      if grown else
                      f"Shell command is {size:,} characters with an oversized unbroken word or "
                      f"more than {command_cap():,} characters, so it cannot be screened in full. "
                      "Put the bulk in a file (Write tool) and run a short command, or raise "
                      "PRISMOR_MAX_COMMAND_BYTES."),
            "evidence": f"{cmd[0]['path']}: {size} characters", "eventIndex": seq,
        })
    if rest:
        out.append({
            "id": f"{session_id}:payload-truncated:{seq}", "ruleId": "payload-truncated",
            "action": "warn", "mode": "observe", "severity": "LOW", "category": "payload-too-large",
            "title": "Large field screened through its first and last windows only",
            "evidence": "; ".join(f"{c['path']}: {c['size']} characters" for c in rest[:5]),
            "eventIndex": seq,
        })
    return out
