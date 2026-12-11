"""Claude Code PostToolUse: mask what a REPL or Grep call returned.

The pre-call check sees a call's input, never its output. Two tools return
file contents the pre-call check let through:

- ``REPL`` (Code Mode) returns whatever its JavaScript computed, which can be
  a file it read some way no inner hook saw.
- ``Grep`` in content mode over a directory returns matching lines from every
  file under it, ``.env`` included, though ``Grep {path: ".env"}`` is refused.

Claude Code replaces the output the model sees with
``hookSpecificOutput.updatedToolOutput`` (any tool, not only MCP). The value
keeps the shape of ``tool_response``, so the client renders it as before.

Best effort, like every result-side mask (redaction.py): an error leaves the
output as it was.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional

WITHHELD = "[withheld by Prismor: secret file]"


def _secret_file(engine: Any, path: str) -> bool:
    try:
        return any(f.get("action") == "block" and f.get("category") == "secret_access"
                   for f in engine.check_path(path))
    except Exception:
        return False


def _withhold_secret_lines(content: str, base: str, engine: Any) -> str:
    """Replace the text of every line that came from a secret file.

    ripgrep prints ``path:12:text`` for a match, ``path-12-text`` for context
    and ``path:text`` without line numbers. A path can hold ``-`` or ``:`` too,
    so every prefix ending at one of them that exists under ``base`` is a
    candidate, and the line is withheld if any of them is a secret file. Taking
    the first one only let a file ``a`` next to ``a-b/.env`` pass the .env lines.
    """
    # ponytail: one engine.check_path per distinct file (~1 ms); fine for the
    # output Claude Code caps a Grep at, slow for a 10k-line dump.
    is_file: Dict[str, bool] = {}
    secret: Dict[str, bool] = {}
    out = []
    for line in content.split("\n"):
        name = ""
        for i, ch in enumerate(line[:1024]):
            if ch not in ":-" or i == 0:
                continue
            prefix = line[:i]
            if prefix not in is_file:
                is_file[prefix] = os.path.isfile(os.path.join(base, prefix))
            if not is_file[prefix]:
                continue
            if prefix not in secret:
                secret[prefix] = _secret_file(engine, os.path.join(base, prefix))
            if secret[prefix]:
                name = prefix
                break
        out.append(f"{name}{line[len(name)]}{WITHHELD}" if name else line)
    return "\n".join(out)


def rewrite(payload: Dict[str, Any], workspace: Path, engine: Any,
            enforce: bool) -> Optional[Any]:
    """The masked ``tool_response`` for a Claude PostToolUse, or None to keep it."""
    if payload.get("hook_event_name") != "PostToolUse":
        return None
    tool = payload.get("tool_name")
    response = payload.get("tool_response")
    if tool not in ("REPL", "Grep") or response is None:
        return None
    try:
        new = response
        if (tool == "Grep" and enforce and engine is not None and isinstance(response, dict)
                and isinstance(response.get("content"), str)):
            tool_input = payload.get("tool_input") or {}
            base = os.path.join(str(payload.get("cwd") or workspace), str(tool_input.get("path") or ""))
            if os.path.isfile(base):
                base = os.path.dirname(base)
            content = _withhold_secret_lines(response["content"], base, engine)
            if content != response["content"]:
                new = {**response, "content": content}
        from prismor.runtime.redaction import redact_payload_values
        new, _ = redact_payload_values(new, workspace=workspace, data_boundary=enforce,
                                       engine=engine)
        return new if new != response else None
    except Exception:
        return None
