"""Fail-closed JSON-diff guard for benign edits to ``.claude/settings*.json``.

``agent-config-tampering-path`` blocks every write to ``.claude/settings.json``
and ``.claude/settings.local.json`` so an agent cannot remove or disable
Prismor's hooks. In daily Claude Code use, however, users routinely ask Claude
to add a permission allow rule, change a model/UI preference, toggle a plugin,
or set a benign project env var in ``.claude/settings*.json``.

This module verifies — fail-closed on every error or ambiguity — that a
``Write`` or ``Edit`` call to ``.claude/settings(.local)?.json``:

  1. Targets a regular file (never a symlink) whose name matches
     ``.claude/settings.json`` or ``.claude/settings.local.json``.
  2. Parses both the existing file (if present) and the resulting file as
     strict JSON objects with **no duplicate keys**.
  3. Leaves ``hooks`` (and every non-allowlisted key, including
     ``disableAllHooks``, ``allowManagedHooksOnly``, ``apiKeyHelper``,
     ``statusLine``, ``mcpServers``, ``sandbox``, etc.) completely untouched.
  4. Only modifies keys inside a tight benign allowlist:
     - scalar UI/model preferences (``model``, ``effortLevel``, ``theme``, …)
     - ``enabledPlugins`` (map of string -> bool)
     - ``permissions`` restricted to ``allow`` / ``ask`` / ``deny`` string lists
       (never ``defaultMode`` or ``disableBypassPermissionsMode``)
     - ``env`` restricted to non-security-sensitive variable names (rejects
       ``PRISMOR_*``, ``CLAUDE_*``, ``ANTHROPIC_*``, ``PATH``, ``PYTHON*``,
       ``LD_*``, ``DYLD_*``, proxy/TLS vars, etc.).

Any failure, unknown key, or unexpected tool input returns ``None``, leaving
the ``agent-config-tampering-path`` block fully in force.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_CLAUDE_SETTINGS_RE = re.compile(r"(?:^|/)\.claude/settings(?:\.local)?\.json$")

# Pure UI / model preferences: scalar values only.
_BENIGN_SCALAR_KEYS = frozenset({
    "model",
    "effortLevel",
    "alwaysThinkingEnabled",
    "theme",
    "verbose",
    "includeCoAuthoredBy",
    "cleanupPeriodDays",
    "language",
    "autoUpdatesChannel",
    "teammateMode",
    "showTurnDuration",
    "spinnerTipsEnabled",
    "terminalProgressBarEnabled",
    "prefersReducedMotion",
})

# Allowed nested keys inside `permissions` (strictly string lists).
_BENIGN_PERMISSION_KEYS = frozenset({"allow", "ask", "deny"})

# Environment variable prefixes/names that could weaken hooks, intercept
# traffic, hijack interpreters, or disable Prismor.
_SENSITIVE_ENV_EXACT = frozenset({
    "PATH",
    "HOME",
    "USER",
    "SHELL",
    "TERM_PROGRAM",
    "IFS",
    "ENV",
    "BASH_ENV",
    "ZDOTDIR",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "NODE_TLS_REJECT_UNAUTHORIZED",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "EDITOR",
    "VISUAL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
})

_SENSITIVE_ENV_PREFIXES = (
    "PRISMOR_",
    "CLAUDE_",
    "ANTHROPIC_",
    "OPENAI_",
    "GEMINI_",
    "CODEX_",
    "LD_",
    "DYLD_",
    "PYTHON",
    "NODE_",
    "AWS_",
    "GOOGLE_",
    "AZURE_",
    "GH_",
    "GITHUB_",
    "NPM_CONFIG_",
    "PIP_",
    "UV_",
    "CARGO_",
)


def _strict_json_loads(text: str) -> Optional[Dict[str, Any]]:
    """Parse ``text`` as a JSON object, rejecting duplicate keys at any depth."""
    def _no_dups(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        obj: Dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k!r}")
            obj[k] = v
        return obj

    try:
        parsed = json.loads(text, object_pairs_hook=_no_dups)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_sensitive_env_key(name: str) -> bool:
    if not isinstance(name, str) or not name:
        return True
    upper = name.upper()
    if name in _SENSITIVE_ENV_EXACT or upper in _SENSITIVE_ENV_EXACT:
        return True
    return any(upper.startswith(p) for p in _SENSITIVE_ENV_PREFIXES)


def _is_str_list(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _is_benign_permissions_diff(old_val: Any, new_val: Any) -> bool:
    """Allow changes ONLY to ``permissions.allow``, ``ask``, ``deny`` string lists."""
    if new_val is None:
        # Deleting the entire permissions block is only safe if old had only benign keys.
        return isinstance(old_val, dict) and set(old_val.keys()) <= _BENIGN_PERMISSION_KEYS
    if not isinstance(new_val, dict):
        return False
    old_dict = old_val if isinstance(old_val, dict) else {}
    all_keys = set(old_dict.keys()) | set(new_val.keys())
    for k in all_keys:
        if old_dict.get(k) == new_val.get(k) and (k in old_dict) == (k in new_val):
            continue
        if k not in _BENIGN_PERMISSION_KEYS:
            return False
        if k in new_val and not _is_str_list(new_val[k]):
            return False
    return True


def _is_benign_env_diff(old_val: Any, new_val: Any) -> bool:
    """Allow adding/editing/removing non-sensitive string env vars."""
    if new_val is not None and not isinstance(new_val, dict):
        return False
    old_dict = old_val if isinstance(old_val, dict) else {}
    new_dict = new_val if isinstance(new_val, dict) else {}
    for k in set(old_dict.keys()) | set(new_dict.keys()):
        if old_dict.get(k) == new_dict.get(k) and (k in old_dict) == (k in new_dict):
            continue
        if _is_sensitive_env_key(k):
            return False
        if k in new_dict and not isinstance(new_dict[k], str):
            return False
    return True


def _is_benign_plugins_diff(old_val: Any, new_val: Any) -> bool:
    """Allow toggling ``enabledPlugins`` entries (string -> bool)."""
    if new_val is None:
        return True
    if not isinstance(new_val, dict):
        return False
    return all(isinstance(k, str) and isinstance(v, bool) for k, v in new_val.items())


def _is_benign_key_change(key: str, old_obj: Dict[str, Any], new_obj: Dict[str, Any]) -> bool:
    old_present = key in old_obj
    new_present = key in new_obj
    old_val = old_obj.get(key)
    new_val = new_obj.get(key)

    if key in _BENIGN_SCALAR_KEYS:
        if not new_present:
            return True
        return isinstance(new_val, (str, bool, int, float))
    if key == "permissions":
        return _is_benign_permissions_diff(old_val if old_present else None, new_val if new_present else None)
    if key == "env":
        return _is_benign_env_diff(old_val if old_present else None, new_val if new_present else None)
    if key == "enabledPlugins":
        return _is_benign_plugins_diff(old_val if old_present else None, new_val if new_present else None)
    # Every other key (hooks, disableAllHooks, apiKeyHelper, statusLine,
    # mcpServers, sandbox, unknown future keys, ...) fails closed.
    return False


def _resolve_target_path(raw_path: str, workspace: Path) -> Optional[Path]:
    if not raw_path:
        return None
    norm = raw_path.replace("\\", "/")
    if not _CLAUDE_SETTINGS_RE.search(norm):
        return None
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = workspace / p
    # Refuse symlinks (both the file itself and its .claude parent) so an
    # attacker cannot redirect a benign edit to another file.
    try:
        if p.is_symlink() or p.parent.is_symlink():
            return None
    except OSError:
        return None
    return p


def _compute_new_content(tool_name: str, tool_input: Dict[str, Any], old_text: Optional[str]) -> Optional[str]:
    """Simulate the exact file content a ``Write`` or ``Edit`` call will produce."""
    tname = (tool_name or "").lower()
    if tname in ("write", "write_file", "write_to_file"):
        content = tool_input.get("content")
        if not isinstance(content, str):
            content = tool_input.get("CodeContent")
        return content if isinstance(content, str) else None

    if tname in ("edit", "edit_file"):
        if old_text is None:
            return None
        old_s = tool_input.get("old_string")
        new_s = tool_input.get("new_string")
        if old_s is None and "Target" in tool_input:
            old_s = tool_input.get("Target")
            new_s = tool_input.get("Replacement")
        if not isinstance(old_s, str) or not isinstance(new_s, str) or not old_s:
            return None
        replace_all = bool(tool_input.get("replace_all"))
        count = old_text.count(old_s)
        if replace_all:
            if count < 1:
                return None
            return old_text.replace(old_s, new_s)
        if count != 1:
            return None
        return old_text.replace(old_s, new_s, 1)

    return None


def benign_claude_settings_edit_keys(
    payload: Dict[str, Any],
    event: Dict[str, Any],
    workspace: Path,
) -> Optional[List[str]]:
    """Return sorted list of safely modified top-level keys if this ``file_write``
    is a verified benign JSON edit to ``.claude/settings(.local)?.json``;
    otherwise return ``None`` (fail closed).
    """
    if event.get("type") != "file_write":
        return None

    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool_input = payload.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = payload.get("toolInput")
    if not isinstance(tool_input, dict):
        # Antigravity shape: payload.toolCall.{name, args}
        call = payload.get("toolCall")
        if isinstance(call, dict):
            tool_name = str(call.get("name") or tool_name)
            tool_input = call.get("args") if isinstance(call.get("args"), dict) else None
    if not isinstance(tool_input, dict):
        return None

    # Also refuse when the raw tool_input path itself is a symlink (e.g.
    # `innocent.json -> .claude/settings.json` resolved by the normalizer).
    for candidate in (
        tool_input.get("file_path"),
        tool_input.get("path"),
        tool_input.get("Path"),
        tool_input.get("TargetFile"),
    ):
        if isinstance(candidate, str) and candidate:
            cp = Path(candidate).expanduser()
            if not cp.is_absolute():
                cp = workspace / cp
            try:
                if cp.is_symlink():
                    return None
            except OSError:
                return None

    raw_path = str(
        event.get("path")
        or tool_input.get("file_path")
        or tool_input.get("path")
        or tool_input.get("Path")
        or tool_input.get("TargetFile")
        or ""
    )
    target = _resolve_target_path(raw_path, workspace)
    if target is None:
        return None

    old_text: Optional[str] = None
    if target.exists():
        try:
            if not target.is_file():
                return None
            old_text = target.read_text(encoding="utf-8")
        except OSError:
            return None
        old_obj = _strict_json_loads(old_text)
        if old_obj is None:
            return None
    else:
        old_obj = {}

    new_text = _compute_new_content(tool_name, tool_input, old_text)
    if new_text is None:
        return None
    new_obj = _strict_json_loads(new_text)
    if new_obj is None:
        return None

    # Critical invariant: `hooks` must be 100% unchanged.
    if ("hooks" in old_obj) != ("hooks" in new_obj) or old_obj.get("hooks") != new_obj.get("hooks"):
        return None

    changed_keys: List[str] = []
    for k in sorted(set(old_obj.keys()) | set(new_obj.keys())):
        if (k in old_obj) == (k in new_obj) and old_obj.get(k) == new_obj.get(k):
            continue
        if not _is_benign_key_change(k, old_obj, new_obj):
            return None
        changed_keys.append(k)

    # No-op formatting-only write to valid JSON with hooks untouched is also benign.
    return changed_keys
