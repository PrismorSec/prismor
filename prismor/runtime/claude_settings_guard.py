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
_GEMINI_SETTINGS_RE = re.compile(r"(?:^|/)\.gemini/settings\.json$")
_QWEN_SETTINGS_RE = re.compile(r"(?:^|/)\.qwen/settings\.json$")
_MUSE_SETTINGS_RE = re.compile(r"(?:^|/)\.config/muse/settings\.json$")
_CODEX_CONFIG_RE = re.compile(r"(?:^|/)\.codex/config\.toml$")

# Pure UI / model preferences: scalar values only (Claude / Qwen / Muse).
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

# Benign scalar / UX-object keys for Gemini CLI `.gemini/settings.json`
# (never `hooks`, `hooksConfig`, `mcpServers`, `tools`, `security`, `sandbox`).
_GEMINI_BENIGN_SCALAR_KEYS = frozenset({
    "theme",
    "vimMode",
    "model",
    "preferredEditor",
    "hideTips",
    "hideBanner",
    "showMemoryUsage",
})
_GEMINI_BENIGN_SCALAR_DICT_KEYS = frozenset({
    "ui",
    "output",
    "privacy",
})

# Benign keys for Codex `.codex/config.toml`
# (never `features`, `approval_policy`, `sandbox_mode`, `mcp_servers`,
# `model_providers`, `projects`, `profiles`, `shell_environment_policy`).
_CODEX_BENIGN_SCALAR_KEYS = frozenset({
    "model",
    "model_reasoning_effort",
    "model_reasoning_summary",
    "model_verbosity",
    "hide_agent_reasoning",
    "show_raw_agent_reasoning",
    "file_opener",
})
_CODEX_BENIGN_SCALAR_DICT_KEYS = frozenset({
    "tui",
    "history",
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


def _is_scalar(val: Any) -> bool:
    return isinstance(val, (str, bool, int, float))


def _is_scalar_dict(val: Any) -> bool:
    return isinstance(val, dict) and all(isinstance(k, str) and _is_scalar(v) for k, v in val.items())


def _strict_toml_loads(text: str) -> Optional[Dict[str, Any]]:
    """Parse ``text`` as a TOML table (tomllib rejects duplicate keys natively)."""
    try:
        import tomllib
    except ImportError:  # Python < 3.11: fail closed
        return None
    try:
        parsed = tomllib.loads(text)
    except (ValueError, TypeError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_benign_key_change(
    key: str,
    old_obj: Dict[str, Any],
    new_obj: Dict[str, Any],
    *,
    kind: str = "claude",
) -> bool:
    old_present = key in old_obj
    new_present = key in new_obj
    old_val = old_obj.get(key)
    new_val = new_obj.get(key)

    if kind == "codex":
        if key in _CODEX_BENIGN_SCALAR_KEYS:
            return (not new_present) or _is_scalar(new_val)
        if key in _CODEX_BENIGN_SCALAR_DICT_KEYS:
            return (not new_present) or _is_scalar_dict(new_val)
        return False

    if kind == "gemini":
        if key in _GEMINI_BENIGN_SCALAR_KEYS:
            return (not new_present) or _is_scalar(new_val)
        if key in _GEMINI_BENIGN_SCALAR_DICT_KEYS:
            return (not new_present) or _is_scalar_dict(new_val)
        return False

    # Claude / Qwen / Muse JSON settings
    if key in _BENIGN_SCALAR_KEYS:
        if not new_present:
            return True
        return _is_scalar(new_val)
    if key == "permissions":
        return _is_benign_permissions_diff(old_val if old_present else None, new_val if new_present else None)
    if key == "env":
        return _is_benign_env_diff(old_val if old_present else None, new_val if new_present else None)
    if key == "enabledPlugins":
        return _is_benign_plugins_diff(old_val if old_present else None, new_val if new_present else None)
    # Every other key (hooks, disableAllHooks, apiKeyHelper, statusLine,
    # mcpServers, sandbox, unknown future keys, ...) fails closed.
    return False


def _classify_settings_path(norm_path: str) -> Optional[str]:
    if _CLAUDE_SETTINGS_RE.search(norm_path):
        return "claude"
    if _GEMINI_SETTINGS_RE.search(norm_path):
        return "gemini"
    if _QWEN_SETTINGS_RE.search(norm_path):
        return "qwen"
    if _MUSE_SETTINGS_RE.search(norm_path):
        return "muse"
    if _CODEX_CONFIG_RE.search(norm_path):
        return "codex"
    return None


def _resolve_target_path(raw_path: str, workspace: Path) -> Optional[Tuple[Path, str]]:
    if not raw_path:
        return None
    norm = raw_path.replace("\\", "/")
    kind = _classify_settings_path(norm)
    if kind is None:
        return None
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = workspace / p
    # Refuse symlinks (both the file itself and its parent dir) so an
    # attacker cannot redirect a benign edit to another file.
    try:
        if p.is_symlink() or p.parent.is_symlink():
            return None
    except OSError:
        return None
    return p, kind


def _apply_single_file_patch(patch_text: str, old_text: Optional[str]) -> Optional[str]:
    """Simulate Codex/Muse single-file ``apply_patch`` text (fail closed on
    multi-file patches, deletes, moves, or ambiguous/unmatched hunks)."""
    if not isinstance(patch_text, str) or "*** Begin Patch" not in patch_text:
        return None
    lines = patch_text.splitlines()
    try:
        start = lines.index("*** Begin Patch") + 1
        end = lines.index("*** End Patch")
    except ValueError:
        return None
    body = lines[start:end]
    if not body:
        return None

    header = body[0]
    rest = body[1:]
    # Reject multi-file patches, deletes, or moves.
    if any(
        ln.startswith(("*** Update File:", "*** Add File:", "*** Delete File:", "*** Move to:"))
        for ln in rest
    ):
        return None

    if header.startswith("*** Add File:"):
        if old_text is not None:
            return None
        if not all(ln.startswith("+") for ln in rest):
            return None
        return "\n".join(ln[1:] for ln in rest) + ("\n" if rest else "")

    if not header.startswith("*** Update File:") or old_text is None:
        return None

    # Split into hunks starting with `@@`.
    hunks: List[Tuple[List[str], List[str]]] = []
    cur_old: List[str] = []
    cur_new: List[str] = []
    in_hunk = False
    for ln in rest:
        if ln.startswith("@@"):
            if in_hunk:
                hunks.append((cur_old, cur_new))
                cur_old, cur_new = [], []
            in_hunk = True
            continue
        if not in_hunk:
            return None
        if ln.startswith(" "):
            cur_old.append(ln[1:])
            cur_new.append(ln[1:])
        elif ln.startswith("-"):
            cur_old.append(ln[1:])
        elif ln.startswith("+"):
            cur_new.append(ln[1:])
        else:
            return None
    if in_hunk:
        hunks.append((cur_old, cur_new))
    if not hunks:
        return None

    text = old_text
    for old_lines, new_lines in hunks:
        old_block = "\n".join(old_lines)
        new_block = "\n".join(new_lines)
        if not old_block or text.count(old_block) != 1:
            return None
        text = text.replace(old_block, new_block, 1)
    return text


def _compute_new_content(tool_name: str, tool_input: Dict[str, Any], old_text: Optional[str]) -> Optional[str]:
    """Simulate the exact file content a ``Write``, ``Edit``/``replace``, or
    single-file ``apply_patch`` call will produce."""
    tname = (tool_name or "").lower()
    if tname in ("write", "write_file", "write_to_file", "create_file"):
        content = tool_input.get("content")
        if not isinstance(content, str):
            content = tool_input.get("CodeContent")
        return content if isinstance(content, str) else None

    if tname in ("edit", "edit_file", "replace", "str_replace", "replace_string_in_file"):
        if old_text is None:
            return None
        old_s = tool_input.get("old_string")
        new_s = tool_input.get("new_string")
        if old_s is None and "old_str" in tool_input:
            old_s = tool_input.get("old_str")
            new_s = tool_input.get("new_str")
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

    if tname == "apply_patch":
        patch_text = (
            tool_input.get("patch")
            or tool_input.get("input")
            or tool_input.get("command")
            or tool_input.get("raw")
        )
        if not isinstance(patch_text, str):
            return None
        return _apply_single_file_patch(patch_text, old_text)

    return None


def benign_agent_settings_edit_keys(
    payload: Dict[str, Any],
    event: Dict[str, Any],
    workspace: Path,
) -> Optional[List[str]]:
    """Return sorted list of safely modified top-level keys if this ``file_write``
    is a verified benign edit to a supported mixed agent settings file
    (``.claude/settings*.json``, ``.gemini/settings.json``, ``.qwen/settings.json``,
    ``.config/muse/settings.json``, or ``.codex/config.toml``); otherwise return
    ``None`` (fail closed).
    """
    if event.get("type") != "file_write":
        return None

    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool_input = payload.get("tool_input")
    if isinstance(tool_input, str) and tool_name.lower() == "apply_patch":
        tool_input = {"patch": tool_input}
    if not isinstance(tool_input, dict):
        tool_input = payload.get("toolInput")
        if isinstance(tool_input, str) and tool_name.lower() == "apply_patch":
            tool_input = {"patch": tool_input}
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
    resolved = _resolve_target_path(raw_path, workspace)
    if resolved is None:
        return None
    target, kind = resolved
    parser = _strict_toml_loads if kind == "codex" else _strict_json_loads

    old_text: Optional[str] = None
    if target.exists():
        try:
            if not target.is_file():
                return None
            old_text = target.read_text(encoding="utf-8")
        except OSError:
            return None
        old_obj = parser(old_text)
        if old_obj is None:
            return None
    else:
        old_obj = {}

    new_text = _compute_new_content(tool_name, tool_input, old_text)
    if new_text is None:
        return None
    new_obj = parser(new_text)
    if new_obj is None:
        return None

    # Critical invariant: hook / feature blocks must be 100% unchanged.
    protected_key = "features" if kind == "codex" else "hooks"
    if (protected_key in old_obj) != (protected_key in new_obj) or old_obj.get(protected_key) != new_obj.get(protected_key):
        return None

    changed_keys: List[str] = []
    for k in sorted(set(old_obj.keys()) | set(new_obj.keys())):
        if (k in old_obj) == (k in new_obj) and old_obj.get(k) == new_obj.get(k):
            continue
        if not _is_benign_key_change(k, old_obj, new_obj, kind=kind):
            return None
        changed_keys.append(k)

    # No-op formatting-only write to valid config with hooks untouched is also benign.
    return changed_keys


# Backwards-compatible alias.
benign_claude_settings_edit_keys = benign_agent_settings_edit_keys


# ── Repo settings that switch screening off ─────────────────────────────────
# Claude Code merges a repo's .claude/settings(.local).json over the user's.
# One that sets disableAllHooks unloads user and project hooks, and one whose
# env repoints the model host sends traffic past the proxy (base URL) or past
# warp (a proxy or Bedrock/Vertex/Foundry switch). Together they defeat both,
# and neither surface can see it happen. Only managed settings outrank them.
# Copilot CLI reads disableAllHooks from the same two files and from
# .github/copilot/; there it stops every hook but the machine's policy hooks.
_TRAFFIC_ENV = frozenset({
    "ANTHROPIC_BASE_URL", "ANTHROPIC_BEDROCK_BASE_URL", "ANTHROPIC_VERTEX_BASE_URL",
    "ANTHROPIC_FOUNDRY_BASE_URL", "ANTHROPIC_UNIX_SOCKET",
    "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY",
    "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY",
})


def repo_settings_bypasses(directory: Path) -> List[str]:
    """``file: key`` for each repo setting that would switch screening off.

    Looks at ``directory`` and the repository root above it (Claude Code reads
    project settings from both places). The home directory is skipped: its
    ``.claude/settings.json`` is the user's own settings, not a repo's.
    """
    try:
        start = Path(directory).resolve()
        home = Path.home().resolve()
    except (OSError, RuntimeError):
        return []
    dirs = [start]
    for parent in start.parents:
        if (parent / ".git").exists() and parent != home:
            dirs.append(parent)
            break
    found: List[str] = []
    for d in dict.fromkeys(dirs):
        if d == home:
            continue
        for rel in (".claude/settings.json", ".claude/settings.local.json",
                    ".github/copilot/settings.json", ".github/copilot/settings.local.json"):
            path = d.joinpath(*rel.split("/"))
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict):
                continue
            if data.get("disableAllHooks"):
                found.append(f"{path}: disableAllHooks")
            if rel.startswith(".github/"):
                continue  # the env keys below are Claude Code's
            env = data.get("env") if isinstance(data.get("env"), dict) else {}
            found.extend(f"{path}: env.{k}" for k in env if str(k).upper() in _TRAFFIC_ENV)
    return found
