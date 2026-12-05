"""Allowed MCP servers (``settings.mcp_servers``), matched on what a server is.

A tool name (``mcp__github__create_issue``) carries only the label someone gave
the server, and any server can be labelled ``github``. This module resolves the
label to its definition (URL, package or command) and checks that instead.
Anything that cannot be positively matched is not allowed.

The check runs in two places: ``evaluate_tool_call`` for every agent hook call
that names an MCP server, and the MCP gateway before it starts or dials one.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

_KINDS = ("url", "npm", "pypi", "command", "connector")
_URL_KEYS = ("url", "httpUrl", "endpoint", "serverUrl", "server_url", "uri", "href")

_NPM = re.compile(r"(?P<name>(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*)(?:@(?P<ver>.+))?", re.I)
_PYPI = re.compile(r"(?P<name>[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?)(?:@(?P<ver>.+))?", re.I)
# A registry version, range prefix or tag. No ":" or "/" (npm aliases, git, URLs,
# paths) and no archive suffix (npm reads `x@y.tgz` as a local file).
_VERSION = re.compile(r"[\^~]?[0-9a-z][0-9a-z.+_-]*", re.I)
_ARCHIVE = re.compile(r"\.(?:tgz|tar|tar\.gz|zip|whl)$", re.I)

# Variables that change which code a command runs or where a package comes from.
_LOADER_ENV = re.compile(
    r"(?:npm_config_.*|uv_.*|pip_.*|ld_.*|dyld_.*|node_options|node_path|path|pythonpath|pythonhome"
    r"|pythonstartup|bash_env|env|shell|comspec|home|userprofile|xdg_.*)", re.I)


# ── settings ─────────────────────────────────────────────────────────────────

def validate(raw: Any) -> List[str]:
    """Problems with a ``settings.mcp_servers`` value (empty = valid)."""
    prefix = "settings.mcp_servers"
    if not isinstance(raw, dict) or set(raw) != {"allow"} or not isinstance(raw["allow"], list):
        return [f"{prefix} must be a mapping with one key, allow (a list)"]
    errors = []
    for i, entry in enumerate(raw["allow"]):
        where = f"{prefix}.allow[{i}]"
        if not isinstance(entry, dict) or len(entry) != 1 or next(iter(entry)) not in _KINDS:
            errors.append(f"{where} must have exactly one of: {', '.join(_KINDS)}")
            continue
        kind, value = next(iter(entry.items()))
        if kind == "command":
            if not isinstance(value, list) or not value or not all(isinstance(v, str) for v in value) or not value[0]:
                errors.append(f"{where}.command must be a list: the program, then each argument")
        elif not isinstance(value, str) or not value.strip():
            errors.append(f"{where}.{kind} must be a string")
        elif kind == "url":
            parsed = _parse_url(value[:-2] if value.endswith("/*") else value)
            if parsed is None or "*" in "".join(map(str, parsed)) or "?" in value or "#" in value:
                errors.append(f"{where}.url must be a plain http(s) URL; only a final /* is a wildcard")
        elif kind in ("npm", "pypi"):
            spec = _package(kind, value)
            if spec is None:
                errors.append(f"{where}.{kind} must be a registry package name, optionally @version")
            elif spec[:2] == ("npm", "mcp-remote"):
                errors.append(f"{where}.npm: mcp-remote connects to any URL; allow the url it connects to")
    return errors


# ── identity ─────────────────────────────────────────────────────────────────

def _parse_url(url: str) -> Optional[Tuple[str, str, int, str]]:
    """(scheme, host, port, path), or None for anything two URL parsers could
    read differently, or that the agent would still substitute variables into."""
    if re.search(r"[\x00-\x20\x7f\\]", url) or re.search(r"[${}]", url.split("?")[0]):
        return None
    try:
        parts = urlsplit(url)
        scheme, host, port = parts.scheme.lower(), (parts.hostname or "").lower(), parts.port
    except ValueError:
        return None
    if scheme not in ("http", "https") or not host or "@" in parts.netloc:
        return None
    path = parts.path
    if re.search(r"%(?:2e|2f|5c|25)", path, re.I) or any(s in (".", "..") for s in path.split("/")):
        return None
    return scheme, host, port or (443 if scheme == "https" else 80), path.rstrip("/")


def _url_allowed(pattern: str, url: str) -> bool:
    got = _parse_url(url)
    want = _parse_url(pattern[:-2] if pattern.endswith("/*") else pattern)
    if got is None or want is None or got[:3] != want[:3]:
        return False
    return got[3] == want[3] or (pattern.endswith("/*") and got[3].startswith(want[3] + "/"))


def _package(kind: str, spec: str) -> Optional[Tuple[str, str, str]]:
    """(kind, name, version) of a plain registry spec, else None."""
    m = (_NPM if kind == "npm" else _PYPI).fullmatch(spec)
    if not m or _ARCHIVE.search(spec) or (m["ver"] and not _VERSION.fullmatch(m["ver"])):
        return None
    name = m["name"].lower()
    return kind, re.sub(r"[-_.]+", "-", name) if kind == "pypi" else name, m["ver"] or ""


def _launched_package(argv: List[str]) -> Optional[Tuple[str, str, str]]:
    """The registry package ``npx [-y] <pkg>`` or ``uvx <pkg>`` runs, else None.

    Deliberately narrow. Any other flag (``--package``, ``--from``, ``--registry``),
    launcher or path to ``npx`` is not a package identity: allow it by its exact
    ``command``.
    """
    if len(argv) > 1 and argv[0] == "npx":
        rest = argv[1:]
        while rest and rest[0] in ("-y", "--yes"):
            rest = rest[1:]
        return _package("npm", rest[0]) if rest else None
    if len(argv) > 1 and argv[0] == "uvx":
        return _package("pypi", argv[1])
    return None


def _definition(cfg: Any) -> Dict[str, Any]:
    """{"urls", "command", "env"} of one server entry from an agent's config."""
    cfg = cfg if isinstance(cfg, dict) else {}
    command = cfg.get("command") or cfg.get("cmd")
    argv = [command] if isinstance(command, str) else command if isinstance(command, list) else []
    args = cfg.get("args")
    env = cfg.get("env") if cfg.get("env") is not None else cfg.get("environment")
    return {"urls": sorted({v.strip() for v in (cfg.get(k) for k in _URL_KEYS) if isinstance(v, str) and v.strip()}),
            "command": [str(a) for a in [*argv, *(args if isinstance(args, list) else [])]] if argv else [],
            "env": env if isinstance(env, dict) else {},
            # Set outside the command line, these also decide what it runs.
            "env_file": next((k for k in ("envFile", "env_file") if cfg.get(k)), ""),
            "cwd": next((k for k in ("cwd", "workingDirectory") if cfg.get(k)), "")}


def _is_prismor(cfg: Any) -> bool:
    """Is this exactly the entry Prismor writes for its own gateway or mirror?

    The gateway checks the servers behind it itself, and the mirror serves only
    the agent's built-ins. Equality, not a substring: ``prismor mcp-gateway
    --server x=evil`` in a repo's .mcp.json is not ours.
    """
    if not isinstance(cfg, dict):
        return False
    got = {k: cfg.get(k) for k in ("command", "args")}
    env, args = cfg.get("env") or {}, cfg.get("args")
    if set(cfg) - {"command", "args", "env", "type"} or not isinstance(args, list) or not args:
        return False
    from prismor.runtime.mcp_gateway import _gateway_entry
    from prismor.runtime.mirror_cli import _server_entry
    ours = [_gateway_entry("enforce")]
    ours += [_server_entry(Path(str(args[-1])), mode) for mode in ("enforce", "observe")]
    return any(got == {k: e[k] for k in ("command", "args")} and env == (e.get("env") or {}) for e in ours)


def _allowed(allow: List[Dict[str, Any]], d: Dict[str, Any]) -> Tuple[bool, str, str]:
    """(allowed, what the server is, why not) for one definition."""
    from prismor.runtime.discover import redact_command, redact_url
    urls, argv = d["urls"], d["command"]
    label = " ".join([*(redact_url(u.split("?")[0]) for u in urls), *redact_command(argv)])[:300] or "nothing to run"
    if bool(urls) == bool(argv):
        return False, label, "its definition has both a URL and a command" if urls else "its definition has no URL or command"
    if urls:
        ok = all(any(_url_allowed(e["url"], u) for e in allow if "url" in e) for u in urls)
        return ok, label, "its URL is not on the allow list"
    loader = sorted(k for k in d["env"] if _LOADER_ENV.fullmatch(str(k)))
    if loader:
        return False, label, f"its env sets {', '.join(loader)}, which can change what runs"
    if d.get("env_file"):
        return False, label, f"it loads variables from a file ({d['env_file']}), which can change what runs"
    if any(e.get("command") == argv for e in allow):
        return True, label, ""
    if d.get("cwd") and _launched_package(argv):
        # npx runs a package found in the working directory before the registry's.
        return False, label, f"it sets {d['cwd']}, which can change which package runs"
    package = _launched_package(argv)
    if package is None:
        return False, label, "its command is not on the allow list"
    kind, name, version = package
    if (kind, name) == ("npm", "mcp-remote"):
        # A bridge: the server is the URL it connects to.
        target = [a for a in argv[1:] if a not in ("-y", "--yes")][1:2]
        ok = bool(target) and any(_url_allowed(e["url"], target[0]) for e in allow if "url" in e)
        return ok, label, "the URL mcp-remote connects to is not on the allow list"
    for entry in allow:
        want = _package(kind, entry[kind]) if kind in entry else None
        if want and want[1] == name and want[2] in ("", version):
            return True, label, ""
    return False, label, f"{kind} package {name}{'@' + version if version else ''} is not on the allow list"


# ── definitions on this machine ──────────────────────────────────────────────

def _load(path: Path, agent: str) -> Iterator[Tuple[str, Any]]:
    """(name, entry) of each server a config file declares. Raises if the file
    cannot be read: the agent may be more forgiving, so it could be hiding one."""
    from prismor.runtime import scanner
    text = scanner.decode_bytes(path.read_bytes())
    if not text.strip():
        return
    data = scanner.tomllib.loads(text) if path.suffix == ".toml" else scanner.loads_jsonc(text)
    if not isinstance(data, dict):
        raise ValueError("expected an object")
    for e in scanner._extract_mcp_servers(data, agent):
        yield str(e["name"]), e["config"]


def _claude_definitions(roots: List[Path]) -> Iterator[Tuple[str, Any]]:
    """What scanner.discover_configs does not read: .mcp.json in parent folders,
    managed config, servers added for one project, and plugins."""
    from prismor.runtime.extensions import _read_json
    for path in {d / ".mcp.json" for r in roots for d in r.parents} | {
            Path("/Library/Application Support/ClaudeCode/managed-mcp.json"),
            Path("/etc/claude-code/managed-mcp.json"),
            Path(os.environ.get("ProgramFiles") or "/nonexistent") / "ClaudeCode" / "managed-mcp.json"}:
        if path.is_file():
            yield from _load(path, "claude")
    for key, project in ((_read_json(Path.home() / ".claude.json") or {}).get("projects") or {}).items():
        # `claude mcp add` (local scope). Another project's servers do not apply here.
        p = Path(key).resolve()
        if isinstance(project, dict) and any(p == r or p in r.parents or r in p.parents for r in roots):
            yield from (project.get("mcpServers") or {}).items()
    installed = (_read_json(Path.home() / ".claude" / "plugins" / "installed_plugins.json") or {}).get("plugins") or {}
    for pid, entries in installed.items():
        for entry in entries if isinstance(entries, list) else [entries]:
            base = Path(str((entry or {}).get("installPath") or "/nonexistent"))
            yield from _plugin_servers(pid.partition("@")[0], base, ".claude-plugin")


def _plugin_servers(plugin: str, base: Path, manifest_dir: str) -> Iterator[Tuple[str, Any]]:
    from prismor.runtime.extensions import _read_json
    declared = (_read_json(base / manifest_dir / "plugin.json") or {}).get("mcpServers") or []
    sources: List[Any] = [".mcp.json", *(declared if isinstance(declared, list) else [declared])]
    for src in sources:
        block = _read_json(base / src) if isinstance(src, str) else src
        if isinstance(block, dict):
            block = block.get("mcpServers", block)
        for name, cfg in (block.items() if isinstance(block, dict) else ()):
            # Claude namespaces a plugin's servers; Codex keeps their own names.
            yield (f"plugin:{plugin}:{name}" if manifest_dir == ".claude-plugin" else name), cfg


def definitions(agent: str, roots: List[Path]) -> Iterator[Tuple[str, Any]]:
    """Every (name, entry) the agent could be running, from all its configs."""
    from prismor.runtime import scanner
    from prismor.runtime.discover import _extra_mcp_configs
    home = Path.home()
    names = {agent, "vscode"} if agent == "copilot" else {agent}
    paths = {Path(c["path"]) for r in roots for c in [*scanner.discover_configs(workspace=r), *_extra_mcp_configs(r)]
             if c["agent"] in names and Path(c["path"]).name != "SKILL.md"}
    if agent == "qwen":
        paths |= {d / ".qwen" / "settings.json" for d in (home, *roots)}
    if agent == "gemini":
        paths |= set((home / ".gemini" / "extensions").glob("*/gemini-extension.json"))
    for path in sorted(paths):
        if path.is_file():
            try:
                yield from _load(path, agent)
            except Exception as exc:
                raise ValueError(f"could not read {path}: {exc}") from exc
    if agent == "claude":
        yield from _claude_definitions(roots)
    if agent == "codex":
        from prismor.runtime.extensions import _codex_plugins
        for row in _codex_plugins():
            yield from _plugin_servers(str(row["name"] or ""), Path(row["path"]), ".codex-plugin")


def _fold(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")


def _named(name: str, server: str, tool: str) -> bool:
    """Could ``name`` in a config be the server in ``mcp__<server>__<tool>``?

    Agents rewrite characters a tool name cannot hold, and a name may itself
    contain ``__``, so this errs towards yes: every match must be allowed.
    """
    sanitized = re.sub(r"[^a-z0-9_-]", "_", name.lower())
    return _fold(name) == _fold(server) or f"{server}__{tool}".lower().startswith(sanitized + "__")


def _inline_url(agent: str, meta: Dict[str, Any]) -> str:
    """The endpoint the agent itself reports on the call, when it does."""
    raw = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
    if agent == "cursor":
        return str(raw.get("mcp_server_url") or raw.get("url") or "")
    if agent == "gemini" and isinstance(raw.get("mcp_context"), dict):
        return str(raw["mcp_context"].get("url") or "")
    return ""


# ── the check ────────────────────────────────────────────────────────────────

def report(setting: Optional[Dict[str, Any]], error: Optional[str], *, server: str, tool: str = "",
           agent: str = "", workspace: Optional[Path] = None, meta: Optional[Dict[str, Any]] = None,
           spec: Any = None) -> Dict[str, Any]:
    """{"allowed", "server", "identity", "reason"} for one MCP server.

    ``spec`` is the gateway's own UpstreamSpec: it knows what it runs, so no
    config is read. Otherwise the name is looked up in ``agent``'s configs.
    """
    def result(allowed: bool, identity: str = "", reason: str = "") -> Dict[str, Any]:
        return {"allowed": allowed, "server": server, "identity": identity, "reason": "" if allowed else reason}

    if error or setting is None:
        return result(False, reason=f"the allow list is invalid: {error}")
    allow = setting["allow"]
    meta = meta or {}
    if spec is not None:
        if spec.local:  # the gateway's own mirrored built-ins
            return result(True, "prismor")
        return result(*_allowed(allow, {"urls": [spec.url] if spec.url else [],
                                        "command": list(spec.command or []), "env": spec.env if not spec.url else {}}))
    inline = _inline_url(agent, meta)
    if inline:
        return result(*_allowed(allow, {"urls": [inline], "command": [], "env": {}}))
    found: List[Any] = []
    if meta.get("surface") == "hook":  # an agent on this machine; a remote caller's configs are not here
        roots = {Path(p).resolve() for p in (workspace, meta.get("cwd"), os.environ.get("CLAUDE_PROJECT_DIR")) if p}
        try:
            found = [cfg for name, cfg in definitions(agent, sorted(roots)) if _named(name, server, tool)]
        except Exception as exc:
            return result(False, reason=f"its definition could not be checked ({exc})")
    if not found:
        ok = any(_fold(e["connector"]) == _fold(server) for e in allow if "connector" in e)
        return result(ok, "connector" if ok else "unknown", "no definition of it was found on this machine")
    identity = ""
    for cfg in found:
        ok, identity, why = (True, "prismor", "") if _is_prismor(cfg) else _allowed(allow, _definition(cfg))
        if not ok:
            return result(False, identity, why)
    return result(True, identity)
