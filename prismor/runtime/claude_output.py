"""Claude Code PostToolUse: mask credentials and secret-file lines in tool output.

Every tool but the file tools (``_FILE_TOOLS``) gets vendor-shaped credentials
masked, registered or not. The two below also get secret-file lines withheld.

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

import json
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


#: Tools whose output is a file the agent is about to edit, or its own edit
#: echoed back. Masking those would put the marker into the next Edit/Write
#: and onto disk, so they get a notice instead (``read_notice``).
_FILE_TOOLS = frozenset({"Read", "Edit", "Write", "MultiEdit", "NotebookEdit", "NotebookRead"})


def _mask_strings(x: Any, depth: int = 0) -> Any:
    from prismor.runtime.cloaking.patterns import mask_credentials
    from prismor.runtime.inline_images import is_image
    if isinstance(x, str):
        return x if is_image(x) else mask_credentials(x)[0]
    if depth > 8:
        return x
    if isinstance(x, dict):
        return {k: _mask_strings(v, depth + 1) for k, v in x.items()}
    if isinstance(x, list):
        return [_mask_strings(v, depth + 1) for v in x]
    return x


def read_notice(payload: Dict[str, Any]) -> Optional[str]:
    """Context line for a Read whose content holds a vendor-shaped credential."""
    if payload.get("tool_name") not in ("Read", "NotebookRead"):
        return None
    try:
        from prismor.runtime.cloaking.patterns import mask_credentials
        from prismor.runtime.data_boundary import classify
        text = json.dumps(payload.get("tool_response") or "")
        kinds = sorted({m.vendor or "secret" for m in classify(text, context="body")
                        if m.kind == "secret" and not m.synthetic})
        if not kinds and mask_credentials(text)[1]:
            kinds = ["api key"]
    except Exception:
        return None
    if not kinds:
        return None
    return ("SECURITY NOTICE (Prismor): the file just read contains what looks like a "
            f"live credential ({', '.join(kinds)}). Do not repeat, print, log or send the "
            "value anywhere; refer to it by its variable name. Suggest the user register "
            "it with `prismor cloak add` so future reads show a placeholder.")


_MARKER = "[REDACTED:secret]"


def _before_after(payload: Dict[str, Any]) -> tuple:
    """``(file name, text now, text once this Write/Edit has run)``."""
    ti = payload.get("tool_input") or {}
    target = Path(ti.get("file_path") or ti.get("notebook_path"))
    if not target.is_absolute():
        target = Path(payload.get("cwd") or ".") / target
    old = target.read_text(encoding="utf-8", errors="replace")
    if payload.get("tool_name") == "Write":
        return target.name, old, str(ti.get("content") or "")
    if payload.get("tool_name") == "NotebookEdit":
        cell = next(c for c in json.loads(old)["cells"] if c.get("id") == ti.get("cell_id"))
        return target.name, "".join(cell["source"]), str(ti.get("new_source") or "")
    after = old
    for e in ti.get("edits") or [ti]:
        after = after.replace(e["old_string"], e["new_string"], -1 if e.get("replace_all") else 1)
    return target.name, old, after


def pii_mask_write(payload: Dict[str, Any], settings: Any, local_enforce: bool) -> Optional[str]:
    """Why this Write/Edit must be refused: it saves a PII mask over the real value.

    The agent only ever saw the mask, so rewriting the file from what it read
    would destroy the data. Refused when a value is gone from the file and more
    copies of its mask are there than before, whatever the mask style.
    ponytail: file tools only, like ``marker_write``; a shell heredoc that
    rewrites the whole file is not covered.
    """
    if (payload.get("tool_name") not in ("Write", "Edit", "MultiEdit", "NotebookEdit")
            or not settings.masks_model_input(local_enforce)):
        return None
    try:
        from prismor.runtime.pii import detect, mask_token
        name, old, after = _before_after(payload)
        # "[REDACTED:" is the data-boundary mask, which a proxy in enforce applies first.
        lost = [h for h in detect(old, settings).hits if h.value not in after
                and any(after.count(t) > old.count(t)
                        for t in (mask_token(h, settings), "[REDACTED:"))]
    except Exception:
        return None
    if not lost:
        return None
    return (f"Prismor: {name} holds personal data ({', '.join(sorted({h.entity for h in lost}))}) "
            "that you only saw masked, and this call would write the mask over the real value. Use Edit "
            "on the other lines and leave the masked value out of old_string and new_string.")


def marker_write(payload: Dict[str, Any]) -> Optional[str]:
    """Why this Write/Edit must be refused: it would save our mask over a key.

    A file read with `cat` comes back masked, and writing that text back would
    replace the real value on disk. Refused only when the call adds the marker
    AND a line holding a credential would be gone afterwards, so a test that
    asserts on the marker next to its fixture key still writes.
    ponytail: file tools only; a shell heredoc that rewrites the file is not
    covered.
    """
    tool = payload.get("tool_name")
    if tool not in ("Write", "Edit", "MultiEdit", "NotebookEdit"):
        return None
    ti = payload.get("tool_input") or {}
    path = ti.get("file_path") or ti.get("notebook_path")
    if not path or _MARKER not in json.dumps(ti):
        return None
    try:
        from prismor.runtime.cloaking.patterns import mask_credentials
        from prismor.runtime.redaction import _URL_PASSWORD, _mask_url_password
        name, old, after = _before_after(payload)
        if after.count(_MARKER) <= old.count(_MARKER):
            return None
        masked = _URL_PASSWORD.sub(_mask_url_password, mask_credentials(old)[0])
        secret_lines = set(old.splitlines()) - set(masked.splitlines())
        if not secret_lines - set(after.splitlines()):
            return None
    except Exception:
        return None
    return (f"Prismor: {name} holds a credential that you only saw masked, and this "
            f"call would write {_MARKER} over it. Edit the other lines with Edit, leaving "
            "the line with the credential out of old_string and new_string.")


def rewrite(payload: Dict[str, Any], workspace: Path, engine: Any,
            enforce: bool, paused: bool = False) -> Optional[Any]:
    """The masked ``tool_response`` for a Claude PostToolUse, or None to keep it."""
    if payload.get("hook_event_name") != "PostToolUse":
        return None
    tool = payload.get("tool_name")
    response = payload.get("tool_response")
    if response is None:
        return None
    pii = None if paused else getattr(engine, "pii", None)
    if pii is not None and not pii.masks_model_input(enforce):
        pii = None
    try:
        new = response
        if pii is not None:
            from prismor.runtime.pii import mask_tree
            new = mask_tree(new, pii)
        # Personal data in a file is masked, and ``pii_mask_write`` guards the
        # way back. Credentials there keep their notice instead.
        if tool in _FILE_TOOLS:
            return new if new != response else None
        if (tool == "Grep" and enforce and engine is not None and isinstance(response, dict)
                and isinstance(response.get("content"), str)):
            tool_input = payload.get("tool_input") or {}
            base = os.path.join(str(payload.get("cwd") or workspace), str(tool_input.get("path") or ""))
            if os.path.isfile(base):
                base = os.path.dirname(base)
            content = _withhold_secret_lines(response["content"], base, engine)
            if content != response["content"]:
                new = {**new, "content": content if pii is None else mask_tree(content, pii)}
        from prismor.runtime.redaction import redact_payload_values
        new, _ = redact_payload_values(new, workspace=workspace, data_boundary=enforce,
                                       engine=engine)
        new = _mask_strings(new)
        return new if new != response else None
    except Exception:
        return None
