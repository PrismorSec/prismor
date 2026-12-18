"""Startup context: what a coding agent loads before the first message, per workspace.

Every plugin, MCP server, memory file and CLAUDE.md a session loads is text the
model reads on every turn. This module lists those pieces for one workspace,
switches them off for new sessions in that workspace only, and measures what a
session really costs.

Claude Code: switches go in ``<workspace>/.claude/settings.local.json``, which
outranks user settings for that folder:

* plugin           -> ``enabledPlugins: {"<id>": false}`` (its skills, servers and hooks go)
* MCP server       -> ``permissions.deny: ["mcp__<server>"]`` (its tools leave the tool list;
                      the server's own instruction text can still load)
* auto memory      -> ``autoMemoryEnabled: false``
* CLAUDE.md files  -> ``claudeMdExcludes: [<path>]`` for ones outside the workspace

What was added is recorded in Prismor's home (``startup_context.json``, keyed by
workspace) so a later apply removes exactly that and leaves the user's own
entries alone. It is kept out of the workspace on purpose: turning a row back
on removes ``permissions.deny`` entries, and a record an agent could edit would
let it name the user's own deny rules for removal.

Codex: its project config only applies in trusted folders and turning plugins
off there did not lower the startup tokens it reports, so Codex is listed
read-only with a measure.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["agent_kind", "state", "apply", "save_profile", "delete_profile", "measure"]

_MCP_LIST_TTL_S = 600
_MEASURE_PROMPT = "Reply with just: ok"
_mcp_list_cache: Dict[str, Tuple[float, List[Dict[str, str]]]] = {}


def agent_kind(agent: str) -> Optional[str]:
    a = (agent or "").lower()
    if a in ("claude", "claude-code", "claude-desktop", "claude-agent-sdk"):
        return "claude"
    if a in ("codex", "codex-cli"):
        return "codex"
    return None


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".prismor.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _home() -> Path:
    from prismor.runtime.store import prismor_home
    return prismor_home()


def _read_settings(path: Path) -> Dict[str, Any]:
    """The settings file as a dict; refuses one it cannot parse, so an apply
    never replaces a file the user would have to rebuild."""
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"{path} is not valid JSON ({exc}); fix it first, nothing was changed")
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object; nothing was changed")
    return data


def _ledger_path() -> Path:
    return _home() / "startup_context.json"


def _ledger(workspace: Path) -> Dict[str, Any]:
    return (_read_json(_ledger_path()) or {}).get(str(workspace)) or {}


def _save_ledger(workspace: Path, entry: Dict[str, Any]) -> None:
    data = _read_json(_ledger_path()) or {}
    if any(entry.get(k) for k in ("added_plugins", "added_deny", "added_excludes", "added_keys")):
        data[str(workspace)] = entry
    else:
        data.pop(str(workspace), None)
    _write_json(_ledger_path(), data)


def _is_prismor(pid: str) -> bool:
    """Prismor's own plugin: switching it off here would be switching Prismor off."""
    return pid.partition("@")[0].lower().startswith("prismor")


def _prismor_blocked(workspace: Path) -> List[str]:
    """Names of MCP servers the Extensions page has Prismor blocking calls to."""
    try:
        from prismor.runtime.extensions import disabled_ids
        return [str(v.get("name") or "") for k, v in disabled_ids(workspace).items() if k.startswith("mcp:")]
    except Exception:
        return []


def _approx_tokens(path: Path) -> int:
    try:
        return round(path.stat().st_size / 4)
    except OSError:
        return 0


# ── Claude Code: what loads ────────────────────────────────────────────────

def _settings_files(workspace: Path) -> List[Path]:
    return [Path.home() / ".claude" / "settings.json", workspace / ".claude" / "settings.json",
            workspace / ".claude" / "settings.local.json"]


def _enabled_plugins(workspace: Path) -> Dict[str, bool]:
    merged: Dict[str, bool] = {}
    for f in _settings_files(workspace):
        ep = (_read_json(f) or {}).get("enabledPlugins")
        if isinstance(ep, dict):
            merged.update({str(k): bool(v) for k, v in ep.items()})
    return merged


def _plugin_root(pid: str) -> Optional[Path]:
    installed = (_read_json(Path.home() / ".claude" / "plugins" / "installed_plugins.json") or {}).get("plugins") or {}
    entry = installed.get(pid)
    entry = entry[0] if isinstance(entry, list) and entry else entry
    root = Path(str((entry or {}).get("installPath") or "")) if isinstance(entry, dict) else None
    return root if root and root.is_dir() else None


def _claude_mcp_list(workspace: Path, refresh: bool = False) -> List[Dict[str, str]]:
    """Servers ``claude mcp list`` reports for this folder, claude.ai connectors
    included. Costs no tokens but connects to each server, so it is cached."""
    key = str(workspace)
    hit = _mcp_list_cache.get(key)
    if hit and not refresh and time.time() - hit[0] < _MCP_LIST_TTL_S:
        return hit[1]
    exe = shutil.which("claude")
    rows: List[Dict[str, str]] = []
    if exe:
        try:
            out = subprocess.run([exe, "mcp", "list"], cwd=workspace, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60).stdout
        except (OSError, subprocess.TimeoutExpired):
            out = ""
        for line in out.splitlines():
            name, sep, rest = line.partition(": ")
            if not sep or " - " not in rest:
                continue
            status = rest.rpartition(" - ")[2].strip(" ✔✘!-").strip()
            rows.append({"name": name.strip(), "status": status})
    _mcp_list_cache[key] = (time.time(), rows)
    return rows


def _server_key(name: str) -> str:
    """The name Claude Code puts in tool names: ``claude.ai Apollo.io`` -> ``claude_ai_Apollo_io``."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def _claude_items(workspace: Path, refresh: bool = False) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    blocked = _prismor_blocked(workspace)
    for pid, on in sorted(_enabled_plugins(workspace).items()):
        root = _plugin_root(pid)
        skills = len(list(root.glob("skills/*/SKILL.md"))) if root else 0
        hooks = bool(root and (root / "hooks" / "hooks.json").exists())
        items.append({"id": f"plugin:{pid}", "group": "Plugins", "name": pid.partition("@")[0],
                      "note": ", ".join(filter(None, [f"{skills} skills" if skills else "",
                                                      "runs hooks" if hooks else "", pid])),
                      "effect": {"plugin": pid}, "own": _is_prismor(pid)})
    for srv in _claude_mcp_list(workspace, refresh):
        if srv["name"].startswith("plugin:"):
            continue  # belongs to a plugin row
        key = _server_key(srv["name"])
        from prismor.runtime.extensions import _serves
        items.append({"id": f"mcp:{key}", "group": "MCP servers and connectors", "name": srv["name"],
                      "note": srv["status"], "effect": {"deny": f"mcp__{key}"},
                      # Blocked is not unloaded: its tools still cost tokens until the row is off.
                      "blocked": any(_serves(b, key) for b in blocked)})
    mem = Path.home() / ".claude" / "projects" / re.sub(r"[^A-Za-z0-9]", "-", str(workspace)) / "memory" / "MEMORY.md"
    items.append({"id": "memory:auto", "group": "Memory and instructions", "name": "Auto memory",
                  "note": ("MEMORY.md about %s tokens, plus memory instructions" % format(_approx_tokens(mem), ","))
                  if mem.exists() else "memory instructions; Claude stops remembering across sessions",
                  "effect": {"key": ["autoMemoryEnabled", False]}})
    seen = set()
    for md in [Path.home() / ".claude" / "CLAUDE.md"] + [d / "CLAUDE.md" for d in workspace.parents]:
        if md.is_file() and md not in seen:
            seen.add(md)
            items.append({"id": f"claudemd:{md}", "group": "Memory and instructions", "name": str(md).replace(str(Path.home()), "~", 1),
                          "note": "CLAUDE.md outside this folder, about %s tokens" % format(_approx_tokens(md), ","),
                          "effect": {"exclude": str(md)}})
    return items


# ── Claude Code: what is switched off ──────────────────────────────────────

def _local(workspace: Path) -> Path:
    return workspace / ".claude" / "settings.local.json"


def _is_off(item: Dict[str, Any], merged_plugins: Dict[str, bool], deny: List[str], settings: Dict[str, Any]) -> bool:
    e = item["effect"]
    if "plugin" in e:
        return merged_plugins.get(e["plugin"]) is False
    if "deny" in e:
        return e["deny"] in deny
    if "key" in e:
        return settings.get(e["key"][0]) == e["key"][1]
    if "exclude" in e:
        return e["exclude"] in (settings.get("claudeMdExcludes") or [])
    return False


def _claude_state(workspace: Path, refresh: bool) -> Dict[str, Any]:
    items = _claude_items(workspace, refresh)
    ledger = _ledger(workspace)
    merged = _enabled_plugins(workspace)
    user_plugins = (_read_json(_settings_files(workspace)[0]) or {}).get("enabledPlugins") or {}
    deny: List[str] = []
    settings: Dict[str, Any] = {}
    for f in _settings_files(workspace):
        s = _read_json(f) or {}
        deny += list((s.get("permissions") or {}).get("deny") or [])
        settings.update({k: v for k, v in s.items() if k in ("autoMemoryEnabled", "claudeMdExcludes")})
    ours = set(ledger.get("added_plugins") or []) | set(ledger.get("added_deny") or []) \
        | set(ledger.get("added_excludes") or []) | set(ledger.get("added_keys") or [])
    for it in items:
        it["off"] = _is_off(it, merged, deny, settings)
        e = it["effect"]
        tag = e.get("plugin") or e.get("deny") or e.get("exclude") or (e.get("key") or [None])[0]
        # Off by a setting Prismor didn't write: shown, but left for the user to change.
        it["locked"] = it["off"] and tag not in ours
        if it["locked"]:
            everywhere = "plugin" in e and user_plugins.get(e["plugin"]) is False
            it["why"] = ("Off for every folder. Turn it on under Extensions." if everywhere
                         else "Off in this folder's own settings, not by Prismor.")
        elif it.pop("own", False):
            it["locked"] = True
            it["why"] = "Part of Prismor. Use prismor pause to switch Prismor off."
    out: Dict[str, Any] = {"items": items}
    try:
        _read_settings(_local(workspace))
    except ValueError as exc:
        out["warning"] = str(exc).replace("; fix it first, nothing was changed", "") + ". Apply is refused until it is fixed."
        return out
    if not shutil.which("claude"):
        out["warning"] = "The claude command is not on PATH, so MCP servers and connectors can't be listed or measured."
    elif not any(i["id"].startswith("mcp:") for i in items):
        out["warning"] = "Claude Code reported no MCP servers. Use Refresh list if that looks wrong."
    return out


def _undo(settings: Dict[str, Any], ledger: Dict[str, Any]) -> None:
    ep = settings.get("enabledPlugins") or {}
    for p in ledger.get("added_plugins") or []:
        ep.pop(p, None)
    settings["enabledPlugins"] = ep
    perms = settings.get("permissions") or {}
    gone = set(ledger.get("added_deny") or [])
    perms["deny"] = [d for d in perms.get("deny") or [] if d not in gone]
    settings["permissions"] = perms
    gone = set(ledger.get("added_excludes") or [])
    settings["claudeMdExcludes"] = [x for x in settings.get("claudeMdExcludes") or [] if x not in gone]
    for k in ledger.get("added_keys") or []:
        settings.pop(k, None)


def _tidy(settings: Dict[str, Any]) -> None:
    for k in ("enabledPlugins", "claudeMdExcludes"):
        if not settings.get(k):
            settings.pop(k, None)
    perms = settings.get("permissions")
    if isinstance(perms, dict):
        if not perms.get("deny"):
            perms.pop("deny", None)
        if not perms:
            settings.pop("permissions", None)


def _overlay(items: List[Dict[str, Any]], off: List[str]) -> Dict[str, Any]:
    """The settings that switch the given item ids off."""
    want = set(off)
    out: Dict[str, Any] = {"enabledPlugins": {}, "permissions": {"deny": []}, "claudeMdExcludes": []}
    for it in items:
        if it["id"] not in want:
            continue
        e = it["effect"]
        if "plugin" in e:
            out["enabledPlugins"][e["plugin"]] = False
        elif "deny" in e:
            out["permissions"]["deny"].append(e["deny"])
        elif "exclude" in e:
            out["claudeMdExcludes"].append(e["exclude"])
        elif "key" in e:
            out[e["key"][0]] = e["key"][1]
    _tidy(out)
    return out


def _claude_apply(workspace: Path, off: List[str]) -> Dict[str, Any]:
    items = _claude_items(workspace)
    known = {it["id"] for it in items if not it.get("own")}
    unknown = [i for i in off if i not in known]
    if unknown:
        raise ValueError(f"unknown items: {unknown}")
    path = _local(workspace)
    settings = _read_settings(path)
    _undo(settings, _ledger(workspace))
    want = _overlay(items, off)
    ep = settings.setdefault("enabledPlugins", {})
    added_plugins = [p for p in want.get("enabledPlugins", {}) if p not in ep]
    for p in added_plugins:
        ep[p] = False
    deny = settings.setdefault("permissions", {}).setdefault("deny", [])
    added_deny = [d for d in (want.get("permissions") or {}).get("deny", []) if d not in deny]
    deny += added_deny
    excludes = settings.setdefault("claudeMdExcludes", [])
    added_excludes = [x for x in want.get("claudeMdExcludes", []) if x not in excludes]
    excludes += added_excludes
    added_keys = [k for k in ("autoMemoryEnabled",) if k in want and k not in settings]
    for k in added_keys:
        settings[k] = want[k]
    _tidy(settings)
    if settings or path.exists():
        _write_json(path, settings)
    _save_ledger(workspace, {"off": sorted(off), "added_plugins": added_plugins, "added_deny": added_deny,
                              "added_excludes": added_excludes, "added_keys": added_keys,
                              "applied_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
    return _claude_state(workspace, False)


# ── Codex: read-only ───────────────────────────────────────────────────────

def _codex_items(workspace: Path) -> List[Dict[str, Any]]:
    home = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    try:
        import tomllib  # Python 3.11+; older Pythons list only the AGENTS.md files
        cfg = tomllib.loads((home / "config.toml").read_text(encoding="utf-8"))
    except (ImportError, OSError, ValueError):
        cfg = {}
    items: List[Dict[str, Any]] = []
    for pid, conf in sorted((cfg.get("plugins") or {}).items()):
        on = not isinstance(conf, dict) or conf.get("enabled", True) is not False
        items.append({"id": f"plugin:{pid}", "group": "Plugins", "name": pid.partition("@")[0], "note": pid, "off": not on})
    for name, conf in sorted((cfg.get("mcp_servers") or {}).items()):
        on = not isinstance(conf, dict) or conf.get("enabled", True) is not False
        items.append({"id": f"mcp:{name}", "group": "MCP servers", "name": name,
                      "note": str((conf or {}).get("url") or (conf or {}).get("command") or "")[:80], "off": not on})
    for md in [home / "AGENTS.md", workspace / "AGENTS.md"]:
        if md.is_file():
            items.append({"id": f"agentsmd:{md}", "group": "Instructions", "name": str(md).replace(str(Path.home()), "~", 1),
                          "note": "about %s tokens" % format(_approx_tokens(md), ","), "off": False})
    for it in items:
        it["locked"] = True
    return items


# ── Profiles, measurement, entry points ────────────────────────────────────

def _profiles_path() -> Path:
    return _home() / "startup_profiles.json"


def _profiles(kind: str) -> List[Dict[str, Any]]:
    data = _read_json(_profiles_path()) or {}
    return list(data.get(kind) or [])


def save_profile(agent: str, name: str, off: List[str]) -> List[Dict[str, Any]]:
    kind = agent_kind(agent)
    name = str(name or "").strip()[:60]
    if kind != "claude":
        raise ValueError("profiles are only for Claude Code")
    if not name:
        raise ValueError("a profile needs a name")
    data = _read_json(_profiles_path()) or {}
    rows = [p for p in data.get(kind) or [] if p.get("name") != name]
    rows.append({"name": name, "off": sorted(set(map(str, off)))})
    data[kind] = rows
    _write_json(_profiles_path(), data)
    return rows


def delete_profile(agent: str, name: str) -> List[Dict[str, Any]]:
    kind = agent_kind(agent) or ""
    data = _read_json(_profiles_path()) or {}
    data[kind] = [p for p in data.get(kind) or [] if p.get("name") != name]
    _write_json(_profiles_path(), data)
    return data[kind]


def _last_measure_path() -> Path:
    return _home() / "startup_measure.json"


def state(agent: str, workspace: Path, refresh: bool = False) -> Dict[str, Any]:
    kind = agent_kind(agent)
    if kind is None:
        return {"supported": False}
    body = _claude_state(workspace, refresh) if kind == "claude" else {"items": _codex_items(workspace)}
    last = (_read_json(_last_measure_path()) or {}).get(f"{kind}:{workspace}")
    return {"supported": True, "kind": kind, "editable": kind == "claude", "workspace": str(workspace),
            "profiles": _profiles(kind), "measured": last, "applied_off": sorted(i["id"] for i in body["items"] if i.get("off")), **body}


def apply(agent: str, workspace: Path, off: List[str]) -> Dict[str, Any]:
    if agent_kind(agent) != "claude":
        raise ValueError("only Claude Code startup context can be changed per folder")
    return _claude_apply(workspace, [str(x) for x in off])


def _measure_claude(workspace: Path, off: List[str]) -> Dict[str, Any]:
    exe = shutil.which("claude")
    if not exe:
        raise RuntimeError("claude is not on PATH")
    extra = _overlay(_claude_items(workspace), off)
    fd, tmp = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as f:
        json.dump(extra, f)
    try:
        proc = subprocess.run([exe, "-p", _MEASURE_PROMPT, "--settings", tmp, "--output-format", "stream-json",
                               "--verbose", "--max-turns", "1"], cwd=workspace, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=240)
    finally:
        os.unlink(tmp)
    out: Dict[str, Any] = {}
    for line in proc.stdout.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if d.get("subtype") == "init":
            by: Dict[str, int] = {}
            for t in d.get("tools") or []:
                srv = t.split("__")[1] if t.startswith("mcp__") and t.count("__") >= 2 else ""
                if srv:
                    by[srv] = by.get(srv, 0) + 1
            out.update(tools=len(d.get("tools") or []), skills=len(d.get("skills") or []), tools_by_server=by)
        if d.get("type") == "result":
            u = d.get("usage") or {}
            out["tokens"] = sum(int(u.get(k) or 0) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"))
            out["cost_usd"] = d.get("total_cost_usd")
    if "tokens" not in out:
        raise RuntimeError("the measuring session gave no result: " + proc.stderr[-300:])
    return out


def _measure_codex(workspace: Path) -> Dict[str, Any]:
    exe = shutil.which("codex")
    if not exe:
        raise RuntimeError("codex is not on PATH")
    proc = subprocess.run([exe, "exec", "--json", "--skip-git-repo-check", _MEASURE_PROMPT],
                          cwd=workspace, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=240)
    usage = None
    for line in proc.stdout.splitlines():
        try:
            d = json.loads(line)
        except ValueError:
            continue
        if isinstance(d.get("usage"), dict):
            usage = d["usage"]
    if usage is None:
        raise RuntimeError("the measuring session gave no result: " + proc.stderr[-300:])
    return {"tokens": int(usage.get("input_tokens") or 0)}


def measure(agent: str, workspace: Path, off: List[str]) -> Dict[str, Any]:
    """Start one short headless session and report its first-turn input tokens.
    Spends one small model call on the user's account."""
    kind = agent_kind(agent)
    if kind == "claude":
        out = _measure_claude(workspace, [str(x) for x in off])
    elif kind == "codex":
        out = _measure_codex(workspace)
    else:
        raise ValueError("no measure for this agent")
    out.update(at=time.strftime("%Y-%m-%dT%H:%M:%S"), off=sorted(map(str, off)))
    data = _read_json(_last_measure_path()) or {}
    data[f"{kind}:{workspace}"] = out
    _write_json(_last_measure_path(), data)
    return out
