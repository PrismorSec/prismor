"""Install/uninstall cloaking hooks in a Claude Code settings.json.

Mirrors the merge-in-place pattern used by ``prismor/runtime/hooks.py`` so that
cloaking hooks coexist cleanly with Prismor's existing runtime-monitor
hooks on the same ``.claude/settings.json`` file. Each hook entry is
identified by a unique marker string (its absolute script path), and
uninstall only strips entries matching the marker — leaving everything
else intact.

Currently supports Claude Code only. Cursor, Windsurf, OpenClaw, and Hermes
do not yet expose equivalent ``updatedInput`` / ``updatedMCPToolOutput``
fields.
"""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

from prismor.runtime import safe_git
from prismor.runtime.cloaking.secrets_store import pinned_secrets_dir, secrets_dir
from prismor.runtime.instruction_text import _CLAUDE_MD_BLOCK

# Hook scripts shipped under prismor/runtime/cloaking/hooks/
_HOOKS_SUBDIR = Path(__file__).resolve().parent / "hooks"

_DECLOAK = _HOOKS_SUBDIR / "decloak.sh"
_SECRET_GUARD = _HOOKS_SUBDIR / "secret-guard.sh"
_READ_GUARD = _HOOKS_SUBDIR / "read-guard.sh"
_ENV_GUARD = _HOOKS_SUBDIR / "env-guard.sh"
_RECLOAK_MCP = _HOOKS_SUBDIR / "recloak-mcp.sh"
_USERPROMPT_GUARD = _HOOKS_SUBDIR / "userprompt-guard.sh"
_SWEEP_ON_STOP = _HOOKS_SUBDIR / "sweep-on-stop.sh"
_KNOWN_HOOK_FILENAMES = {
    _DECLOAK.name,
    _SECRET_GUARD.name,
    _READ_GUARD.name,
    _ENV_GUARD.name,
    _RECLOAK_MCP.name,
    _USERPROMPT_GUARD.name,
    _SWEEP_ON_STOP.name,
}
_LEGACY_MARKERS = (
    "prismor/runtime/cloaking/hooks/",
    "/site-packages/warden/cloaking/hooks/",
    "/.prismor/warden/cloaking/hooks/",
)

# Not a hook: Claude Code runs every shell command through CLAUDE_CODE_SHELL_PREFIX.
_SHELL_PREFIX = _HOOKS_SUBDIR / "shell-prefix.sh"
_PREFIX_ENV = "CLAUDE_CODE_SHELL_PREFIX"

# Tools the detect-and-block guard scans for raw secrets. Bash is covered so
# raw secrets in shell commands are caught; the guard is order-independent vs
# decloak because it skips any value already present in the vault.
_SECRET_GUARD_MATCHER = "Bash|Monitor|Write|Edit|MultiEdit|mcp__.*"

# The env-guard covers the built-in Read and Grep tools and Bash commands.
_ENV_GUARD_MATCHER = "Read|Bash|Monitor|Grep"
_DECLOAK_MATCHER = "Bash|Monitor"

# Built-in tools whose output can carry file content but cannot be rewritten
# after the fact (PostToolUse only replaces MCP output): Read, a content-mode
# Grep, and the snippet an Edit/MultiEdit result echoes back.
_READ_GUARD_MATCHER = "Read|Grep|Edit|MultiEdit"

# All cloaking hook commands share this marker so uninstall can find them.
_MARKER = "prismor/runtime/cloaking/hooks/"


def _managed_hook_name(command: Any) -> str | None:
    # Quotes and backslashes: see _hook_entry. Older Windows installs wrote the
    # bare native path, which the forward-slash markers never matched.
    text = str(command or "").strip('"').replace("\\", "/")
    if not any(marker in text for marker in _LEGACY_MARKERS):
        return None
    name = Path(text).name
    return name if name in _KNOWN_HOOK_FILENAMES else None


def _dedupe_hook_list(hooks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    deduped: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for hook in hooks:
        key = _managed_hook_name(hook.get("command")) or str(hook.get("command", ""))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(hook)
    return deduped


def _claude_settings_path(workspace: Path, scope: str) -> Path:
    if scope == "project":
        return workspace / ".claude" / "settings.json"
    return Path.home() / ".claude" / "settings.json"


def _read_json(path: Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8-sig"))


def _write_json(path: Path, data: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _merge_claude_entries(
    entries: List[Dict[str, Any]], new_entry: Dict[str, Any]
) -> List[Dict[str, Any]]:
    """Merge a matcher block into an existing list, deduping by command.

    This mirrors the helper in ``prismor/runtime/hooks.py``. We do not import it
    directly to keep cloaking independently usable.
    """
    next_entries = list(entries)
    existing = next(
        (e for e in next_entries if e.get("matcher") == new_entry.get("matcher")),
        None,
    )
    if existing is None:
        next_entries.append({**new_entry, "hooks": _dedupe_hook_list(list(new_entry.get("hooks", [])))})
        return next_entries
    existing_hooks = list(existing.get("hooks", []))
    for hook in new_entry["hooks"]:
        managed_name = _managed_hook_name(hook.get("command"))
        if managed_name is not None:
            existing_hooks = [
                h for h in existing_hooks
                if _managed_hook_name(h.get("command")) != managed_name
            ]
        elif hook.get("command") in {h.get("command") for h in existing_hooks}:
            continue
        existing_hooks.append(hook)
    existing["hooks"] = _dedupe_hook_list(existing_hooks)
    return next_entries


def _drop_managed(entries: List[Dict[str, Any]], script: Path, keep_matcher: str) -> List[Dict[str, Any]]:
    """``entries`` without ``script``'s hook under any other matcher, so a
    widened matcher replaces the old one on re-install instead of running the
    hook twice. Blocks left with no hooks are dropped."""
    out = []
    for e in entries:
        if e.get("matcher") != keep_matcher:
            hooks = [h for h in e.get("hooks", []) if _managed_hook_name(h.get("command")) != script.name]
            if not hooks and e.get("hooks"):
                continue
            e = {**e, "hooks": hooks}
        out.append(e)
    return out


def _hook_entry(script: Path) -> Dict[str, Any]:
    # Quoted, forward slashes: the hook runs under sh (Git Bash on Windows),
    # where an unquoted `C:\Program Files\...` splits at the space and the
    # backslashes are escapes, so the guard never ran and cloaking reported
    # installed while screening nothing.
    return {"type": "command", "command": f'"{script.as_posix()}"'}


def _inject_claude_md(workspace: Path) -> None:
    """Append the cloak convention block to the project CLAUDE.md if missing."""
    claude_md = workspace / "CLAUDE.md"
    marker = "@@SECRET:"
    if claude_md.exists() and marker in claude_md.read_text(encoding="utf-8"):
        return
    with claude_md.open("a", encoding="utf-8") as f:
        f.write(_CLAUDE_MD_BLOCK)


def _shim_path() -> Path:
    return Path(os.environ.get("PRISMOR_HOME") or Path.home() / ".prismor") / "shell-prefix.sh"


def _env_settings_path(workspace: Path, scope: str) -> Path:
    """Where the prefix is set. It is an absolute path on this machine, so never
    the committed project settings.json: a teammate who pulled it would have no
    such file and every shell command would fail."""
    path = _claude_settings_path(workspace, scope)
    return path.with_name("settings.local.json") if scope == "project" else path


def _keep_out_of_git(path: Path) -> None:
    """Claude Code ignores settings.local.json when it creates it; when we do,
    nothing may. Ignore it in this clone, and refuse a committed one."""
    def git(*args: str) -> subprocess.CompletedProcess:
        # safe_git: the agent can write this repository's config
        return safe_git.run(args, path.parents[1], timeout=10)
    try:
        if git("rev-parse", "--is-inside-work-tree").returncode != 0:
            return
        if git("ls-files", "--error-unmatch", str(path)).returncode == 0:
            raise ValueError(f"{path} is committed to git, and the prefix is a path on this machine only")
        if git("check-ignore", "-q", str(path)).returncode == 0:
            return
        exclude = Path(os.fsdecode(git("rev-parse", "--git-path", "info/exclude").stdout).strip())
        if not exclude.is_absolute():
            exclude = path.parents[1] / exclude
        exclude.parent.mkdir(parents=True, exist_ok=True)
        old = exclude.read_text(encoding="utf-8") if exclude.exists() else ""
        sep = "" if not old or old.endswith("\n") else "\n"
        exclude.write_text(f"{old}{sep}**/.claude/settings.local.json\n", encoding="utf-8")
    except (OSError, subprocess.SubprocessError):
        return  # no git binary, or it hung


def _install_shell_prefix(workspace: Path, scope: str) -> str:
    """Point CLAUDE_CODE_SHELL_PREFIX at a shim under the Prismor home."""
    shim = _shim_path()
    if os.name == "nt":
        raise ValueError("--exec-wrap is not supported on Windows")
    if " " in str(shim):
        raise ValueError(f"--exec-wrap needs a path without spaces, got {shim}")
    path = _env_settings_path(workspace, scope)
    config = _read_json(path)
    user = _read_json(Path.home() / ".claude" / "settings.json")
    for current in (config.get("env", {}).get(_PREFIX_ENV), user.get("env", {}).get(_PREFIX_ENV),
                    os.environ.get(_PREFIX_ENV)):
        if current and current != str(shim):
            raise ValueError(f"{_PREFIX_ENV} is already set to {current}; not replacing it")
    if scope == "project":
        _keep_out_of_git(path)
    shim.parent.mkdir(parents=True, exist_ok=True)
    # The shim outlives the package: an upgrade can move it, and with the prefix
    # pointing at a missing file every command and hook would fail.
    shim.write_text(
        "#!/usr/bin/env bash\n"
        "# Written by `prismor cloak install --exec-wrap`; CLAUDE_CODE_SHELL_PREFIX points here.\n"
        f"w={shlex.quote(_SHELL_PREFIX.as_posix())}\n"
        '[ -f "$w" ] && exec /bin/bash "$w" "$1"\n'
        'exec /bin/bash -c "$1"\n',
        encoding="utf-8",
    )
    shim.chmod(0o755)
    _write_json(path, {**config, "env": {**config.get("env", {}), _PREFIX_ENV: str(shim)}})
    return str(path)


def _uninstall_shell_prefix(workspace: Path, scope: str) -> bool:
    """Drop our prefix from the env block. The shim stays: other projects may
    point at it, and it passes commands through once the package is gone."""
    path = _env_settings_path(workspace, scope)
    if not path.exists():
        return False
    config = _read_json(path)
    env = dict(config.get("env", {}))
    if env.get(_PREFIX_ENV) != str(_shim_path()):
        return False
    del env[_PREFIX_ENV]
    config = {**config, "env": env}
    if not env:
        del config["env"]
    _write_json(path, config)
    return True


def install(
    *,
    workspace: Path,
    scope: str = "project",
    enable_userprompt_guard: bool = True,
    enable_secret_guard: bool = True,
    enable_read_guard: bool = True,
    enable_env_guard: bool = True,
    enable_sweep_on_stop: bool = False,
    enable_exec_wrap: bool = False,
    config_path: Path | None = None,
) -> Dict[str, Any]:
    """Install the cloaking hooks into ``settings.json``.

    Args:
        workspace: Project directory (used when ``scope='project'``).
        scope: ``'project'`` writes to ``<workspace>/.claude/settings.json``;
            ``'user'`` writes to ``~/.claude/settings.json``.
        enable_userprompt_guard: Wire the soft-block UserPromptSubmit hook.
            Disable if you plan to use a clipboard-level filter instead.
        enable_secret_guard: Wire the PreToolUse detect-and-block hook that
            catches raw secrets the model emits directly (not via a
            placeholder) and denies the call after vaulting the value.
        enable_read_guard: Wire the PreToolUse hook that denies a Read of a
            file containing a registered secret. The built-in Read tool has no
            output-rewrite channel, so the read is blocked rather than scrubbed;
            the model is told to use the ``@@SECRET:name@@`` placeholder instead.
        enable_env_guard: Wire the PreToolUse hook that denies Read/Bash content
            access to a dotenv-style file while it holds values not yet in the
            vault, directing the model to ``prismor cloak add --env-file``
            first. Closes the bootstrap gap where an unimported ``.env`` is
            unprotected by the registration-based guards.
        enable_sweep_on_stop: Wire the Stop hook that checks what each turn
            added to the session transcript and warns the user when a secret is
            there. Off by default: it adds a scan to every turn.
        enable_exec_wrap: Also set ``CLAUDE_CODE_SHELL_PREFIX`` so Bash output
            is scrubbed at execution time and calls without placeholders are
            not rewritten (auto mode refuses some rewritten calls). Off by
            default: the prefix fronts every hook and MCP server start too.
        config_path: Write to this settings.json instead (one extra account
            folder). A user-scope install without it covers every account.

    Returns:
        Dict with ``configPath``, ``hooksInstalled`` (list of event names),
        and ``secretsDir``.
    """
    # Ensure the secrets directory exists with correct permissions before
    # the first hook fires. It is the one the hooks will resolve: the pinned
    # override, else the default under this HOME.
    pinned = pinned_secrets_dir()
    sdir = pinned or Path.home() / ".prismor" / "secrets"
    sdir.mkdir(parents=True, exist_ok=True)
    try:
        sdir.chmod(0o700)
    except PermissionError:
        pass

    path = config_path or _claude_settings_path(workspace, scope)
    config = _read_json(path)
    hooks = dict(config.get("hooks", {}))

    installed: List[str] = []

    # PreToolUse: detect-and-block raw secrets. Registered BEFORE decloak so
    # it scans the model's original input; it is also order-independent because
    # it skips any value already present in the vault.
    if enable_secret_guard:
        hooks["PreToolUse"] = _merge_claude_entries(
            _drop_managed(hooks.get("PreToolUse", []), _SECRET_GUARD, _SECRET_GUARD_MATCHER),
            {"matcher": _SECRET_GUARD_MATCHER, "hooks": [_hook_entry(_SECRET_GUARD)]},
        )
        installed.append(f"PreToolUse:{_SECRET_GUARD_MATCHER} (secret-guard)")

    # PreToolUse: deny reads of files that hold a registered secret. Built-in
    # Read has no post-hoc output scrub, so containment means blocking the read.
    if enable_read_guard:
        hooks["PreToolUse"] = _merge_claude_entries(
            _drop_managed(hooks.get("PreToolUse", []), _READ_GUARD, _READ_GUARD_MATCHER),
            {"matcher": _READ_GUARD_MATCHER, "hooks": [_hook_entry(_READ_GUARD)]},
        )
        installed.append(f"PreToolUse:{_READ_GUARD_MATCHER} (read-guard)")

    # PreToolUse: deny content access to env files with unimported entries.
    # The deny reason routes the model to `prismor cloak add --env-file`, which
    # ingests every entry without the values entering context; once imported,
    # read-guard and the decloak output scrub take over and this hook no-ops.
    if enable_env_guard:
        hooks["PreToolUse"] = _merge_claude_entries(
            _drop_managed(hooks.get("PreToolUse", []), _ENV_GUARD, _ENV_GUARD_MATCHER),
            {"matcher": _ENV_GUARD_MATCHER, "hooks": [_hook_entry(_ENV_GUARD)]},
        )
        installed.append(f"PreToolUse:{_ENV_GUARD_MATCHER} (env-guard)")

    # PreToolUse: decloak on every tool that runs a shell command. Substitutes
    # @@SECRET@@ placeholders and wraps the command so its output is scrubbed
    # of registered secret values (not only placeholder-mediated ones).
    # Monitor runs a command and streams its output back, so it needs the same
    # scrub (GHSA-hr8v-v7w5-mxp4). PowerShell is not here: the wrap is bash.
    hooks["PreToolUse"] = _merge_claude_entries(
        _drop_managed(hooks.get("PreToolUse", []), _DECLOAK, _DECLOAK_MATCHER),
        {"matcher": _DECLOAK_MATCHER, "hooks": [_hook_entry(_DECLOAK)]},
    )
    installed.append(f"PreToolUse:{_DECLOAK_MATCHER} (decloak + output scrub)")

    # PostToolUse: recloak MCP responses.
    hooks["PostToolUse"] = _merge_claude_entries(
        hooks.get("PostToolUse", []),
        {"matcher": "mcp__.*", "hooks": [_hook_entry(_RECLOAK_MCP)]},
    )
    installed.append("PostToolUse:mcp__.* (recloak)")

    # UserPromptSubmit: soft-block with auto-cloak.
    if enable_userprompt_guard:
        hooks["UserPromptSubmit"] = _merge_claude_entries(
            hooks.get("UserPromptSubmit", []),
            {"hooks": [_hook_entry(_USERPROMPT_GUARD)]},
        )
        installed.append("UserPromptSubmit (guard)")

    # Stop: check what the turn added to the transcript.
    if enable_sweep_on_stop:
        # The hook needs an interpreter that has Prismor installed, and the PATH
        # a desktop app gives a hook often lacks one.
        meta = sdir / ".meta"
        meta.mkdir(mode=0o700, exist_ok=True)
        (meta / "sweep-python").write_text(sys.executable, encoding="utf-8")
        hooks["Stop"] = _merge_claude_entries(
            hooks.get("Stop", []),
            {"hooks": [_hook_entry(_SWEEP_ON_STOP)]},
        )
        installed.append("Stop (sweep)")

    # Pin the secrets dir only when it was chosen on purpose (see
    # pinned_secrets_dir); otherwise the hooks resolve it from HOME when they
    # run, and a pin left by an earlier install is dropped.
    env = dict(config.get("env", {}))
    if pinned is not None:
        env["PRISMOR_SECRETS_DIR"] = str(pinned)
    else:
        env.pop("PRISMOR_SECRETS_DIR", None)

    new_config = {**config, "hooks": hooks}
    if env:
        new_config["env"] = env
    else:
        new_config.pop("env", None)
    _write_json(path, new_config)

    if enable_exec_wrap:
        try:
            where = _install_shell_prefix(workspace, scope)
            installed.append(f"env:{_PREFIX_ENV} in {where} (output scrub without rewriting Bash calls)")
        except ValueError as exc:
            installed.append(f"NOT set: {exc}. Bash calls keep being rewritten.")

    if scope == "project":
        _inject_claude_md(workspace)
    elif config_path is None:
        for extra in _account_settings(path):
            # No exec wrap there: Bash calls are rewritten instead, which scrubs the same.
            try:
                install(workspace=workspace, scope=scope, config_path=extra,
                        enable_userprompt_guard=enable_userprompt_guard,
                        enable_secret_guard=enable_secret_guard, enable_read_guard=enable_read_guard,
                        enable_env_guard=enable_env_guard, enable_sweep_on_stop=enable_sweep_on_stop)
                installed.append(f"same hooks in {extra}")
            except (OSError, ValueError, AttributeError) as exc:
                installed.append(f"NOT installed in {extra}: {exc}")

    try:
        from prismor.runtime import hook_drift
        hook_drift.record("cloak", "cloak", scope, workspace, True)
    except Exception:
        pass

    return {
        "configPath": str(path),
        "hooksInstalled": installed,
        "secretsDir": str(sdir),
    }


def _account_settings(main: Path) -> List[Path]:
    """settings.json in every other Claude account folder. One linked to
    ``main`` already has whatever main has."""
    from prismor.runtime.agent_accounts import account_homes
    paths = [home / "settings.json" for home in account_homes("claude")]
    return [p for p in paths if p.resolve() != main.resolve()]


def uninstall(*, workspace: Path, scope: str = "project", config_path: Path | None = None) -> Dict[str, Any]:
    """Remove cloaking hooks from ``settings.json``.

    Only entries whose command path contains ``_MARKER`` are stripped. Any
    other Prismor or user hooks in the file are left untouched.
    """
    path = config_path or _claude_settings_path(workspace, scope)
    prefix_removed = False
    if config_path is None:
        prefix_removed = _uninstall_shell_prefix(workspace, scope)
        for extra in _account_settings(path) if scope != "project" else []:
            try:
                prefix_removed |= uninstall(workspace=workspace, scope=scope, config_path=extra)["removed"]
            except (OSError, ValueError, AttributeError):
                pass  # an unreadable account folder must not keep the main hooks in place
    if not path.exists():
        return {"configPath": str(path), "removed": prefix_removed}

    config = _read_json(path)
    hooks = dict(config.get("hooks", {}))
    removed_any = False

    for event_name in list(hooks.keys()):
        entries = hooks[event_name]
        if not isinstance(entries, list):
            continue
        cleaned: List[Dict[str, Any]] = []
        for entry in entries:
            inner = entry.get("hooks", [])
            filtered = [h for h in inner if _managed_hook_name(h.get("command")) is None]
            if len(filtered) < len(inner):
                removed_any = True
            if filtered:
                cleaned.append({**entry, "hooks": filtered})
        hooks[event_name] = cleaned
        # Drop the event key entirely if it became empty.
        if not cleaned:
            del hooks[event_name]

    env = dict(config.get("env", {}))
    if "PRISMOR_SECRETS_DIR" in env:
        del env["PRISMOR_SECRETS_DIR"]
        removed_any = True

    new_config = {**config, "hooks": hooks}
    if env:
        new_config["env"] = env
    elif "env" in new_config:
        del new_config["env"]

    if removed_any:
        _write_json(path, new_config)

    if removed_any:
        try:
            from prismor.runtime import hook_drift
            hook_drift.record("cloak", "cloak", scope, workspace, False)
        except Exception:
            pass
    return {"configPath": str(path), "removed": removed_any or prefix_removed}


# The installed cloak hooks that only allow or deny. decloak is left out: it
# rewrites and runs the call.
_DENY_GUARDS = (_SECRET_GUARD.name, _READ_GUARD.name, _ENV_GUARD.name)


def precheck(tool: str, tool_input: Dict[str, Any], *, workspace: Path, cwd: str) -> str:
    """Deny reason of the first installed cloak guard that would block this
    call, else "". For `prismor check`: policy (and pausing it) never reaches
    these hooks, so the policy verdict alone said PASS for calls they block.
    Runs the hook scripts themselves, so the verdict cannot drift from them."""
    import re
    import subprocess
    payload = json.dumps({"tool_name": tool, "tool_input": tool_input, "cwd": cwd})
    done: set = set()
    for scope in ("project", "global"):
        try:
            entries = _read_json(_claude_settings_path(workspace, scope)).get("hooks", {}).get("PreToolUse", [])
        except (OSError, ValueError, AttributeError):
            continue
        for entry in entries if isinstance(entries, list) else []:
            try:
                if not re.fullmatch(entry.get("matcher") or ".*", tool):
                    continue
            except (re.error, TypeError):
                continue
            for h in entry.get("hooks", []):
                name = _managed_hook_name(h.get("command"))
                if name not in _DENY_GUARDS or name in done:
                    continue
                done.add(name)
                try:
                    out = subprocess.run(["bash", str(_HOOKS_SUBDIR / name)], input=payload, capture_output=True,
                                         text=True, timeout=60,
                                         # a dry run blocks nothing, so it records nothing
                                         env={**os.environ, "PRISMOR_CLOAK_LEDGER": os.devnull}).stdout
                    hso = json.loads(out)["hookSpecificOutput"] if out.strip() else {}
                except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
                    continue   # no bash (or a hook crash): nothing to report, the hook itself decides at run time
                if hso.get("permissionDecision") == "deny":
                    return str(hso.get("permissionDecisionReason") or name)
    return ""


def status(*, workspace: Path, scope: str = "project", config_path: Path | None = None) -> Dict[str, Any]:
    """Report installation state of cloaking hooks."""
    path = config_path or _claude_settings_path(workspace, scope)
    result: Dict[str, Any] = {
        "configPath": str(path),
        "installed": False,
        "events": [],
        "secretsDir": str(secrets_dir()),
    }
    if not path.exists():
        return result

    try:
        config = _read_json(path)
    except json.JSONDecodeError:
        return result

    events_found: List[str] = []
    for event_name, entries in config.get("hooks", {}).items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            for h in entry.get("hooks", []):
                if _managed_hook_name(h.get("command")) is not None:
                    label = f"{event_name}"
                    matcher = entry.get("matcher")
                    if matcher:
                        label += f":{matcher}"
                    if label not in events_found:
                        events_found.append(label)

    result["installed"] = bool(events_found)
    result["events"] = events_found
    return result
