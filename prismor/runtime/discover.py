"""Shadow-AI discovery — inventory MCP servers and provider keys alongside the
host agent sweep, then diff all three against what Prismor actually governs.

``enterprise/discovery.py`` answers this question for *agents*, and its report
is folded into the signed attestation bundle. This module keeps that the single
source of truth for the agent half — it calls into it and enriches the result
rather than re-deriving presence — and adds the two surfaces it does not cover:

    agents       delegated to ``enterprise.discovery.discover``
                 governed by: prismor hooks installed in that agent's config
    mcp          scanner.discover_configs() + the desktop/IDE config paths
                 scanner does not cover (see ``_extra_mcp_configs``)
                 governed by: routed through `prismor mcp-gateway`
    credentials  provider key patterns in the environment and agent configs
                 governed by: registered with Prismor Cloak

Anything present but not governed is *shadow*. That diff is the whole product;
the inventories on their own are commodity.

Secret handling: this module records that a credential exists, its provider,
and where it was found. It never records, returns, or logs the value — callers
render ``CredentialRecord`` directly to a terminal, so a value placed on that
record would be printed. See ``prismor/runtime/cloaking/README.md``.

The heavy lifting for MCP parsing lives in ``scanner``; for key patterns in
``sweep``; this module is inventory and diff only. ``discover_cli`` is the UX.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shutil
import sys
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

# ── record types ─────────────────────────────────────────────────────────────


@dataclass
class AgentRecord:
    """One AI coding agent found on this machine."""

    id: str
    name: str
    kind: str = "coding-agent"
    managed: bool = False
    #: how the agent was found — "binary" ($PATH), "config" (config file), or both
    evidence: List[str] = field(default_factory=list)
    #: config paths that exist for this agent
    config_paths: List[str] = field(default_factory=list)
    #: hook config Prismor is installed into, when managed
    hook_path: str = ""
    mode: str = ""
    #: True when the registry has no hook surface, so it *cannot* be governed
    #: by hooks — reported separately from "unmanaged but coverable"
    coverable: bool = True

    @property
    def shadow(self) -> bool:
        return not self.managed


@dataclass
class McpRecord:
    """One MCP server declared in some agent's config."""

    name: str
    agent: str
    source: str
    transport: str = "stdio"
    #: command argv (stdio) — arguments are kept, env values are not
    command: List[str] = field(default_factory=list)
    url: str = ""
    remote: bool = False
    managed: bool = False
    #: this entry *is* the Prismor gateway rather than a server behind it
    is_gateway: bool = False
    #: declared by a file inside the workspace rather than by the user's own
    #: config — i.e. it arrived with the code. See ``_is_workspace_scoped``.
    workspace_scoped: bool = False
    risk: str = "none"
    #: The static audit's band alone (what `prismor scan` reports), before
    #: discover's workspace/remote floors; the AIBOM uses this one.
    schema_risk: str = "none"
    findings: List[str] = field(default_factory=list)
    #: Filled by ``add_footprint`` (``discover mcp`` only): live copies of a
    #: stdio server, their resident memory, and how many agent sessions in the
    #: last 7 days called one of its tools. None = not measured.
    running: Optional[int] = None
    rss_mb: Optional[int] = None
    sessions_used: Optional[int] = None
    sessions_total: Optional[int] = None
    #: User-level server running in many copies but rarely called: every
    #: session starts it, few use it. Move it to the projects that use it.
    rarely_used: bool = False
    #: Top process of each running copy (``discover mcp --stop`` ends these).
    pids: List[int] = field(default_factory=list)

    @property
    def shadow(self) -> bool:
        return not self.managed and not self.is_gateway


@dataclass
class CredentialRecord:
    """An AI-provider credential found in the environment or a config file.

    Carries no value — only provider, location, and whether Cloak knows it.
    """

    provider: str
    #: "env" or "file"
    location_kind: str
    #: env var name, or path to the file it was found in
    location: str
    managed: bool = False
    #: cloak placeholder this was matched to, when managed
    cloak_name: str = ""

    @property
    def shadow(self) -> bool:
        return not self.managed


@dataclass
class AccountRecord:
    """The account an agent is signed into: a personal plan on a company
    laptop sends company code somewhere with no admin controls or retention.

    Carries the email *domain* only. No address, name, uuid or token, because
    ``discover --json`` prints this record and the report uploads it.
    """

    agent: str
    #: "personal" | "business" | "unknown"
    kind: str
    plan: str = ""
    email_domain: str = ""


# ── agent inventory ──────────────────────────────────────────────────────────

#: $PATH binaries that indicate an agent is installed, keyed by registry id.
#: The registry records config paths but not executable names.
_AGENT_BINARIES: Dict[str, Tuple[str, ...]] = {
    "claude": ("claude",),
    "cursor": ("cursor",),
    "windsurf": ("windsurf",),
    "openclaw": ("openclaw",),
    "hermes": ("hermes",),
    "codex": ("codex",),
    "copilot": ("copilot",),
    "grok": ("grok",),
    "gemini": ("gemini",),
    "opencode": ("opencode",),
    "aider": ("aider",),
    "kiro": ("kiro",),
    "crush": ("crush",),
    "qwen": ("qwen",),
    "muse": ("muse",),
    "goose": ("goose",),
    "continue": ("cn",),
}


def _hook_installed(agent_id: str, workspace: Path) -> Tuple[bool, str, str]:
    """Is Prismor installed into this agent's hook config?

    Returns ``(installed, path, mode)``. Mirrors the check `prismor status`
    does, across both project and user scope, so an agent hooked globally but
    not in this workspace still reads as governed.
    """
    try:
        from prismor.runtime import hooks
    except Exception:
        return False, "", ""
    if agent_id not in getattr(hooks, "_SUPPORTED_AGENTS", []):
        return False, "", ""
    # "global", not "user": _config_path only knows project/global, so the
    # second pass silently read a fallback path and named a file holding no hook.
    for scope in ("project", "global"):
        try:
            if not hooks.hook_installed(agent_id, scope, workspace):
                continue
            path = hooks._config_path(agent_id, scope, workspace)
            content = path.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        mode = ""
        if "--mode enforce" in content:
            mode = "enforce"
        elif "--mode observe" in content:
            mode = "observe"
        return True, str(path), mode
    return False, "", ""


def _registry_meta() -> Dict[str, Any]:
    """Registry entries keyed by id, for display names and hook surface."""
    try:
        from prismor.runtime.integrations import registry as _registry
        return {e.id: e for e in _registry.load_registry()}
    except Exception:
        return {}


def discover_agents(workspace: Path, *, incomplete: Optional[Callable[[], None]] = None) -> List[AgentRecord]:
    """Inventory AI coding agents installed on this machine.

    Presence and governed-ness come from ``enterprise.discovery`` so this view
    and the signed attestation bundle can never disagree. On top of that this
    adds a $PATH probe — an agent installed via a package manager with no
    config written yet is invisible to a filesystem-only sweep — plus the
    display name, hook mode, and whether the agent has a hook surface at all.
    """
    try:
        from prismor.runtime.enterprise import discovery as _discovery
        report = _discovery.discover(workspace)
    except Exception:
        if incomplete is not None:
            incomplete()
        return []

    meta = _registry_meta()
    records: List[AgentRecord] = []
    for row in report.get("agents") or []:
        agent_id = str(row.get("agent") or "")
        evidence: List[str] = []
        if row.get("config_paths"):
            evidence.append("config")
        elif row.get("present"):
            evidence.append("state-dir")

        if any(shutil.which(b) for b in _AGENT_BINARIES.get(agent_id, ())):
            evidence.append("binary")

        if not evidence:
            continue

        entry = meta.get(agent_id)
        managed = bool(row.get("governed"))
        hook_path, mode = "", ""
        if managed:
            _, hook_path, mode = _hook_installed(agent_id, workspace)

        records.append(
            AgentRecord(
                id=agent_id,
                name=getattr(entry, "name", agent_id),
                kind=getattr(entry, "kind", "coding-agent") or "coding-agent",
                managed=managed,
                evidence=evidence,
                config_paths=[str(p) for p in row.get("config_paths") or []],
                hook_path=hook_path,
                mode=mode,
                # An agent with no hook surface cannot be governed by hooks, so
                # it is reported but excluded from the shadow count. One Prismor
                # already governs (OpenCode's plugin, surface "sdk") is covered.
                coverable=managed or getattr(entry, "surface", "hook-config") == "hook-config",
            )
        )
    records.sort(key=lambda r: (r.managed, r.name.lower()))
    return records


# ── MCP inventory ────────────────────────────────────────────────────────────


def _extra_mcp_configs(workspace: Path, home: Optional[Path] = None, *,
                       system: Optional[str] = None) -> List[Dict[str, Any]]:
    """MCP config locations ``scanner.discover_configs`` does not cover.

    scanner walks the six agents Prismor hooks into; MCP servers also get
    declared by desktop apps and IDE extensions that have no hook surface at
    all, which is precisely where unmanaged servers accumulate. Kept here
    rather than added to ``scanner._AGENT_DISCOVERERS`` so `prismor scan`
    behaviour is unchanged.

    ``home`` defaults to ``Path.home()`` and, on Windows, ``%APPDATA%``. Pass
    ``home`` to read another profile: per-user AppData is derived from that
    home and never from the process environment (a SYSTEM scan must not report
    the service account's roaming profile as the user's). ``system`` overrides
    ``platform.system()`` so a fixture shaped like Windows can be read on Linux.
    """
    explicit_home = home is not None
    home = Path(home) if explicit_home else Path.home()
    system = system or platform.system()
    candidates: List[Tuple[str, Path]] = []

    # Claude Desktop
    if system == "Darwin":
        candidates.append(
            ("claude-desktop",
             home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json")
        )
        vscode_user = home / "Library" / "Application Support" / "Code" / "User"
    elif system == "Windows":
        if explicit_home:
            appdata_path: Optional[Path] = home / "AppData" / "Roaming"
            localappdata: Optional[Path] = home / "AppData" / "Local"
        else:
            appdata = os.environ.get("APPDATA")
            local = os.environ.get("LOCALAPPDATA")
            appdata_path = Path(appdata) if appdata else None
            localappdata = Path(local) if local else None
        if appdata_path:
            candidates.append(
                ("claude-desktop", appdata_path / "Claude" / "claude_desktop_config.json"))
        vscode_user = appdata_path / "Code" / "User" if appdata_path else None
        if localappdata:
            candidates.append((
                "copilot-jetbrains",
                localappdata / "github-copilot" / "intellij" / "mcp.json",
            ))
    else:
        candidates.append(
            ("claude-desktop", home / ".config" / "Claude" / "claude_desktop_config.json"))
        vscode_user = home / ".config" / "Code" / "User"

    # Per-profile CLI agent configs. Read for every profile, not only the
    # caller's: a SYSTEM fleet scan and a WSL home are other profiles
    # (Snyk agent-scan and Cisco mcp-scanner scan these for each user).
    candidates.append(("claude-code", home / ".claude.json"))
    candidates.append(("cursor", home / ".cursor" / "mcp.json"))
    candidates.append(("codex", home / ".codex" / "config.toml"))

    # VS Code, Insiders and VSCodium share one layout under their own user
    # data folder (and so does the Cline/Roo extensions' storage there).
    vscode_users = []
    if vscode_user:
        vscode_users = [vscode_user.parent.parent / name / "User"
                        for name in ("Code", "Code - Insiders", "VSCodium")]
    candidates.append(("vscode", workspace / ".vscode" / "mcp.json"))
    for user_dir in vscode_users:
        candidates.append(("vscode", user_dir / "mcp.json"))
        candidates.append((
            "cline",
            user_dir / "globalStorage" / "saoudrizwan.claude-dev" / "settings"
            / "cline_mcp_settings.json",
        ))

    # Other IDE / CLI agents that declare MCP servers but expose no hook surface
    from prismor.runtime.agent_accounts import t3_state
    candidates.append(("t3code", t3_state(home if explicit_home else None) / "settings.json"))
    candidates.append(("zed", home / ".config" / "zed" / "settings.json"))
    candidates.append(("gemini", home / ".gemini" / "settings.json"))
    candidates.append(("gemini", workspace / ".gemini" / "settings.json"))
    candidates.append(("continue", home / ".continue" / "config.json"))
    # Further clients. A path that does not exist is dropped below, so hosts
    # without these tools keep the same inventory they had before.
    candidates.append(("kiro", home / ".kiro" / "settings" / "mcp.json"))
    candidates.append(("copilot", home / ".copilot" / "mcp-config.json"))
    candidates.append(("windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"))
    candidates.append(("antigravity", home / ".gemini" / "antigravity" / "mcp_config.json"))
    candidates.append(("amazon-q", home / ".aws" / "amazonq" / "mcp.json"))
    candidates.append(("junie", home / ".junie" / "mcp" / "mcp.json"))
    candidates.append(("junie", workspace / ".junie" / "mcp" / "mcp.json"))
    if system != "Windows":
        if explicit_home:
            config_home = home / ".config"
        else:
            xdg = os.environ.get("XDG_CONFIG_HOME")
            config_home = Path(xdg) if xdg else home / ".config"
        candidates.append((
            "copilot-jetbrains",
            config_home / "github-copilot" / "intellij" / "mcp.json",
        ))
    for user_dir in vscode_users:
        for folder in ("rooveterinaryinc.roo-cline", "RooVeterinaryInc.roo-cline"):
            candidates.append((
                "roo",
                user_dir / "globalStorage" / folder / "settings" / "mcp_settings.json",
            ))

    seen: Set[str] = set()
    out: List[Dict[str, Any]] = []
    for agent, path in candidates:
        if path is None or not path.exists():
            continue
        try:
            key = str(path.resolve())
        except (OSError, ValueError):
            key = str(path)
        if key in seen:
            continue
        seen.add(key)
        out.append({"agent": agent, "path": path})
    return out


def _is_workspace_scoped(path: Path, workspace: Path) -> bool:
    """Did this MCP declaration arrive with the code rather than from the user?

    A config inside the workspace — ``.mcp.json``, ``.vscode/mcp.json``,
    ``.cursor/mcp.json``, ``.gemini/settings.json`` — is part of the checkout.
    It travels in a clone, a branch, a pull request, or a dependency's example
    directory, which means whoever can land a file in the repo can name the
    command an agent will spawn, and that command inherits the developer's
    environment. Project metadata and executable authority are not the same
    thing, and only the file's location tells them apart.

    A workspace that *is* the home directory is not a checkout — everything
    would qualify and the signal would mean nothing — so it never counts.
    """
    try:
        ws = workspace.expanduser().resolve()
        home = Path.home().expanduser().resolve()
        target = path.expanduser().resolve()
    except (OSError, ValueError, RuntimeError):
        return False
    if ws == home or ws in home.parents:
        return False
    return target == ws or ws in target.parents


def _gateway_servers() -> Dict[str, Dict[str, Any]]:
    """MCP servers routed through the Prismor gateway, keyed by lowercase name.

    Returned as full specs rather than bare names because these servers have
    to be *added* to the inventory, not merely matched against it:
    ``mcp_gateway.install_gateway`` moves the ``mcpServers`` block out of
    ``.mcp.json`` and leaves only the gateway entry behind, so after a correct
    install the governed servers appear in no scanned config at all.
    """
    try:
        from prismor.runtime import mcp_gateway
    except Exception:
        return {}
    path = getattr(mcp_gateway, "DEFAULT_GATEWAY_CONFIG", None)
    if path is None or not Path(path).exists():
        return {}
    try:
        specs = mcp_gateway.load_gateway_config(Path(path))
    except Exception:
        return {}
    return {
        s.name.lower(): {
            "name": s.name,
            "command": list(s.command or []),
            "url": s.url or "",
            "transport": s.transport or ("http" if s.url else "stdio"),
            "source": str(path),
        }
        for s in specs
    }


#: Cap on a single MCP config file. Discovery is meant to be cheap enough to
#: run at session start; nothing legitimate declares servers in a bigger file.
_MAX_CONFIG_BYTES = 8 * 1024 * 1024


def _is_gateway_entry(command: Sequence[str], url: str) -> bool:
    """Does this MCP entry point at Prismor's own gateway?"""
    joined = " ".join(str(c) for c in command).lower()
    if "prismor" in joined and "mcp-gateway" in joined:
        return True
    return "prismor" in url.lower() and "gateway" in url.lower()


def discover_mcp(workspace: Path, home: Optional[Path] = None, *,
                 incomplete: Optional[Callable[[], None]] = None) -> List[McpRecord]:
    """Inventory every MCP server declared anywhere on this machine.

    A server is governed when it is routed through `prismor mcp-gateway`. The
    gateway entry itself is reported separately so it is not counted as its own
    shadow finding, and servers that sit *behind* the gateway are added from
    the gateway config — a correct install removes them from every config this
    would otherwise scan, so without that they would silently vanish from the
    inventory and take the coverage denominator with them.

    A server declared directly *and* registered with the gateway is a bypass,
    not a success: the direct declaration is a live path to the server that
    skips policy. Those are reported as shadow with an explicit reason.
    """
    try:
        from prismor.runtime import scanner
    except Exception:
        if incomplete is not None:
            incomplete()
        return []

    # Another user's profile must not pick up the caller's scanner paths.
    configs = [] if home is not None else list(scanner.discover_configs(workspace=workspace))
    configs.extend(_extra_mcp_configs(workspace, home=home))

    gateway = _gateway_servers()
    records: List[McpRecord] = []
    seen: Set[Tuple[str, str]] = set()
    declared: Set[str] = set()

    for cfg in configs:
        path = Path(cfg["path"])
        agent = str(cfg.get("agent") or "unknown")
        try:
            # scanner.parse_config reads and json.loads the whole file with no
            # cap; ~/.claude.json in particular can grow large.
            if path.stat().st_size > _MAX_CONFIG_BYTES:
                if incomplete is not None:
                    incomplete()
                continue
            entries = scanner.parse_config(path, agent=agent, strict=incomplete is not None)
        except Exception:
            if incomplete is not None:
                incomplete()
            continue
        for entry in entries:
            if entry.get("kind") == "skill":
                continue  # skills are `prismor scan`'s surface, not MCP
            name = str(entry.get("name") or "unnamed")
            # T3 Code: a project can declare its own server under a name already used.
            key = (name.lower(), f"{path}#{entry.get('project') or ''}")
            if key in seen:
                continue
            seen.add(key)

            server_cfg = entry.get("config")
            if not isinstance(server_cfg, dict):
                server_cfg = {}
            command, url, transport = _spec_fields(name, server_cfg)
            is_gateway = _is_gateway_entry(command, url)
            if not is_gateway:
                declared.add(name.lower())

            # Redact before the record exists, not at render time: these
            # records are also serialized to JSON and folded into reports, so
            # a value that survives construction has already escaped.
            record = McpRecord(
                name=name,
                agent=agent,
                source=str(path),
                transport=transport,
                command=redact_command(command),
                url=redact_url(url),
                remote=bool(url),
                # Never managed: reaching here means the server is reachable
                # directly from an agent's own config, which is a path around
                # the gateway whether or not the gateway also knows the name.
                managed=False,
                is_gateway=is_gateway,
                workspace_scoped=_is_workspace_scoped(path, workspace),
            )
            _score_mcp(record, entry)
            if not is_gateway and name.lower() in gateway:
                record.risk = "high"
                record.findings.insert(
                    0, "declared directly in this config while also registered "
                       "with the gateway — a live path that skips policy")
            records.append(record)

    # Servers behind the gateway that no config declares directly: governed.
    for key, spec in sorted(gateway.items()):
        if key in declared:
            continue
        records.append(
            McpRecord(
                name=spec["name"],
                agent="gateway",
                source=spec["source"],
                transport=spec["transport"],
                command=redact_command(spec["command"]),
                url=redact_url(spec["url"]),
                remote=bool(spec["url"]),
                managed=True,
            )
        )

    records.sort(key=lambda r: (r.managed or r.is_gateway, _RISK_ORDER.get(r.risk, 9),
                                r.name.lower()))
    return records


#: Launchers and flags skipped when picking the argv element that names a
#: stdio server in ``ps`` output.
_LAUNCHERS = {"npx", "npm", "bunx", "uvx", "pnpx", "pnpm", "yarn", "dlx", "exec", "x", "run",
              "node", "bun", "deno", "python", "python3", "uv", "pipx", "-y", "--yes", "-m"}
#: Launcher flags whose next argument is a value, not the server.
_VALUE_FLAGS = {"--with", "--from", "--python", "-p", "--package", "--directory", "--project"}
#: A server started through one of these cannot be told apart from every other
#: shell, container or JVM by its command line, so it is never matched.
_OPAQUE = {"sh", "bash", "zsh", "fish", "dash", "cmd", "cmd.exe", "powershell", "pwsh", "env",
           "docker", "podman", "nerdctl", "java", "ruby", "php", "go", "cargo", "dotnet", "sudo"}
_SCRIPT_EXT = (".js", ".mjs", ".cjs", ".ts", ".py", ".rb", ".sh")


def _process_needle(command: Sequence[str]) -> str:
    """The text that marks a running copy of this server in ``ps`` output.

    A path is matched whole (``index.js`` alone would match anything). A
    package is matched by its bare name without version, so ``npm exec
    @scope/pkg@latest`` and its ``node .../.bin/pkg`` child both match.
    """
    skip = False
    for arg in command:
        base = os.path.basename(arg).lower()
        if skip:
            skip = False
            continue
        if arg in _VALUE_FLAGS:
            skip = True
            continue
        if not arg or arg.startswith("-") or base in _LAUNCHERS or arg.startswith("<"):
            continue
        if base in _OPAQUE or base.removesuffix(".exe") in _OPAQUE:
            return ""
        if "/" in arg and not arg.startswith("@"):
            return arg
        name = arg.rsplit("/", 1)[-1]
        name = name.split("@", 1)[0] if not name.startswith("@") else name
        # A bare script name (server.py, index.js) is shared by many projects.
        return "" if name.lower().endswith(_SCRIPT_EXT) else name
    return ""


def _runs(needle: str, command: str) -> bool:
    """Whether ``command`` runs the server ``needle`` names. A path needle
    must appear as a whole argv token; a package name as a token that is the
    name, ends in ``/<name>`` (``.bin/<name>``) or is ``<name>@<version>``.
    A plain substring would also match an editor that has the file open."""
    if not needle:
        return False
    for tok in command.split():
        if tok == needle:
            return True
        if "/" not in needle and (tok.endswith("/" + needle) or tok.startswith(needle + "@")):
            return True
    return False


def _tool_server_key(name: str) -> str:
    """A server name as it appears in ``mcp__<server>__<tool>``: Claude Code
    replaces characters outside ``[A-Za-z0-9_-]`` with ``_``."""
    return re.sub(r"[^A-Za-z0-9_-]", "_", name).lower()


def _ps_rows() -> List[Tuple[str, str, int, str]]:
    """(pid, ppid, rss_kb, command) for every process; [] where ps is absent."""
    import subprocess
    try:
        out = subprocess.run(["ps", "-axo", "pid=,ppid=,rss=,command="], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    rows = []
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[2].isdigit():
            rows.append((parts[0], parts[1], int(parts[2]), parts[3]))
    return rows


def _session_usage(names: Set[str], days: int = 7) -> Tuple[Dict[str, int], int]:
    """({server: sessions that called it}, sessions with any tool call) over
    the last ``days``, from the local store. Claude Code sessions only: other
    agents name MCP tools differently."""
    import sqlite3
    from datetime import datetime, timedelta, timezone
    try:
        from prismor.runtime.query import resolve_db_path
        db = resolve_db_path()
        if not db.exists():
            return {}, 0
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    except Exception:
        return {}, 0
    since = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    used: Dict[str, Set[str]] = {n: set() for n in names}
    sessions: Set[str] = set()
    try:
        rows = conn.execute(
            "SELECT session_id, json_extract(raw_json, '$.metadata.tool_name') FROM events "
            "WHERE agent_event = 'PreToolUse' AND ts >= ? "
            "AND json_extract(raw_json, '$.agent') = 'claude'", (since,))
        for sid, tool in rows:
            sessions.add(sid)
            if isinstance(tool, str) and tool.startswith("mcp__"):
                server = _tool_server_key(tool[5:].split("__", 1)[0])
                if server in used:
                    used[server].add(sid)
    except sqlite3.Error:
        return {}, 0
    finally:
        conn.close()
    return {n: len(s) for n, s in used.items()}, len(sessions)


def add_footprint(records: List[McpRecord], days: int = 7) -> None:
    """Fill ``running``/``rss_mb`` for stdio servers and ``sessions_used`` for
    Claude Code servers, and flag a user-level server that runs in many copies but
    is rarely called.

    An agent starts its own copy of every server in its user-level config for
    each session, and desktop apps keep sessions alive for days, so a server
    used once a week can still hold dozens of processes.
    """
    rows = _ps_rows()
    usage, total = _session_usage({_tool_server_key(r.name) for r in records if r.agent == "claude"}, days)
    for r in records:
        if r.is_gateway:
            continue
        if r.agent == "claude" and total:
            r.sessions_used, r.sessions_total = usage.get(_tool_server_key(r.name), 0), total
        needle = _process_needle(r.command) if not r.remote else ""
        if not needle or not rows:
            continue
        hits = [row for row in rows if _runs(needle, row[3])]
        pids = {row[0] for row in hits}
        # One copy = a matching process whose parent is not also matching
        # (``npm exec`` and its node child are one copy).
        r.pids = [int(row[0]) for row in hits if row[1] not in pids]
        r.running = len(r.pids)
        r.rss_mb = sum(row[2] for row in hits) // 1024
        r.rarely_used = bool(
            r.running >= 3 and not r.workspace_scoped and r.sessions_total
            and r.sessions_total >= 10 and (r.sessions_used or 0) * 10 < r.sessions_total)


def stop_copies(pids: Sequence[int], grace: float = 3.0,
                needles: Optional[Dict[int, str]] = None) -> Tuple[int, int]:
    """End each copy (the process and everything under it): SIGTERM, then
    SIGKILL after ``grace`` seconds. Never this process or its ancestors.
    With ``needles`` ({pid: needle}), a pid whose command no longer runs that
    server is skipped: the list may be minutes old and a pid can be reused.
    Returns (copies ended, MB they held)."""
    import signal
    import time
    rows = _ps_rows()
    kids: Dict[str, List[str]] = {}
    rss = {}
    parent = {}
    cmds = {}
    for pid, ppid, kb, cmd in rows:
        cmds[pid] = cmd
        kids.setdefault(ppid, []).append(pid)
        rss[pid] = kb
        parent[pid] = ppid
    protected, cur = set(), str(os.getpid())
    while cur and cur not in protected:
        protected.add(cur)
        cur = parent.get(cur, "")
    targets: List[int] = []
    copies = 0
    for top in pids:
        if needles is not None and not _runs(needles.get(top, ""), cmds.get(str(top), "")):
            continue
        tree, stack = [], [str(top)]
        while stack:
            pid = stack.pop()
            if pid in rss and pid not in protected:
                tree.append(pid)
                stack.extend(kids.get(pid, []))
        if tree:
            copies += 1
            targets.extend(int(p) for p in tree)
    freed = sum(rss.get(str(p), 0) for p in targets) // 1024
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for pid in targets:
            try:
                os.kill(pid, sig)
            except (ProcessLookupError, PermissionError):
                pass
        if sig == signal.SIGTERM:
            end = time.monotonic() + grace
            while time.monotonic() < end and any(_alive(p) for p in targets):
                time.sleep(0.1)
    return copies, freed


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    # A zombie still answers kill(0); ps says whether it has exited.
    return _zombie(pid) is False


def _zombie(pid: int) -> bool:
    import subprocess
    try:
        out = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True,
                             text=True, timeout=2).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return False
    return not out or out.startswith("Z")


def _spec_fields(name: str, cfg: Dict[str, Any]) -> Tuple[List[str], str, str]:
    """Normalize a raw MCP server config into (command, url, transport).

    Uses ``mcp_gateway._spec_from_entry`` so discover and the gateway agree on
    what a server declaration means, falling back to the raw fields for
    malformed entries the gateway would reject outright — discovery must still
    report a server it cannot parse, since an unparseable one is not less of a
    risk than a valid one.
    """
    try:
        from prismor.runtime import mcp_gateway
        spec = mcp_gateway._spec_from_entry(name, cfg)
        return list(spec.command or []), spec.url, spec.transport
    except Exception:
        pass
    raw_command = cfg.get("command")
    if isinstance(raw_command, str):
        command = [raw_command] + [str(a) for a in cfg.get("args") or []]
    elif isinstance(raw_command, list):
        command = [str(a) for a in raw_command] + [str(a) for a in cfg.get("args") or []]
    else:
        command = []
    url = ""
    for key in ("url", "endpoint", "serverUrl", "server_url", "uri", "href"):
        value = cfg.get(key)
        if isinstance(value, str) and value:
            url = value
            break
    return command, url, ("http" if url else "stdio")


# ── redaction ────────────────────────────────────────────────────────────────

#: Query/env/flag names whose value is a credential regardless of how it looks.
_SECRETISH_KEY = re.compile(
    r"(?i)(key|token|secret|password|passwd|auth|credential|session|sig|bearer"
    r"|header|cookie|pat|pwd)")

#: Known provider prefixes, which mark a credential no matter how short it is.
#: Mirrors ``sweep._FALLBACK_PATTERNS`` — a legacy 18-char ``sk-`` key is well
#: under any generic length floor but is unambiguously a secret.
_PROVIDER_PREFIX = re.compile(
    r"(?i)^(sk-|sk-ant-|pk-|ghp_|ghs_|gho_|ghu_|ghr_|github_pat_|hf_|r8_|xox[baprs]-"
    r"|AKIA|ASIA|AIza|ya29\.|glpat-|dop_v1_|shpat_|npm_|sq0csp-|rk_live_|sk_live_)"
    r"[A-Za-z0-9_\-]{8,}$")

#: A JWT — three base64url parts. Bearer tokens on MCP endpoints are usually
#: this shape, and the dots stop the run heuristic from ever seeing them whole.
_JWT_SEGMENT = re.compile(r"^[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}$")

#: A standard-alphabet base64 blob (``+``, ``/`` and ``=`` padding).
_B64_SEGMENT = re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$")

#: Unbroken alphanumeric runs, the discriminator the length-of-whole-string
#: rule got wrong in both directions.
_ALNUM_RUN = re.compile(r"[A-Za-z0-9]+")

#: A shell/env variable name, used to tell ``NAME=value`` from a bare blob
#: that merely happens to contain ``=`` (base64 padding).
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]*$")

#: A run this long containing a digit is a credential; ordinary identifiers
#: break into short runs at ``-``/``_``/``.``.
_RUN_MIN = 20
#: A run with no digit at all needs to be longer before it outweighs the fact
#: that long words are common and long all-letter tokens are not. Catches
#: hex-only keys, whose "letters" are just a-f.
_RUN_MIN_NO_DIGIT = 28

_MASK = "<redacted>"


def _looks_like_token(value: str) -> bool:
    """Is this value credential-shaped?

    Judged on the longest unbroken alphanumeric *run* rather than the length of
    the whole string. Real credentials carry one long run; ordinary identifiers
    of the same total length break into short pieces at separators. That single
    change is what lets ``gpt-4o-mini-2024-07-18`` (longest run 4) and
    ``my-project-2024-rewrite`` (7) through while still catching a bare
    32-character hex key, which an earlier "must contain a letter and a digit"
    rule missed entirely because hex letters stop at ``f``.
    """
    if not value:
        return False
    if _PROVIDER_PREFIX.match(value) or _JWT_SEGMENT.match(value):
        return True
    if len(value) >= 24 and _B64_SEGMENT.match(value):
        return True
    for run in _ALNUM_RUN.findall(value):
        if len(run) < _RUN_MIN:
            continue
        if any(ch.isdigit() for ch in run) or len(run) >= _RUN_MIN_NO_DIGIT:
            return True
    return False


def _mask_segment(value: str) -> str:
    """Mask a value that looks like a credential, else return it unchanged."""
    return _MASK if _looks_like_token(value) else value


def _mask_assignment(value: str) -> str:
    """Mask the right-hand side of a ``NAME=value`` pair.

    ``docker run -e GITHUB_TOKEN=<pat>`` is the single most common way an MCP
    server receives a credential, and the whole ``NAME=value`` string matches
    no token shape because of the ``=``.
    """
    name, sep, rhs = value.partition("=")
    # Only treat this as an assignment when the left side is a real variable
    # name and something follows it. Base64 padding ("aGVs…==") otherwise
    # partitions into a name and an empty value and gets waved through as a
    # harmless assignment — so anything else falls to the whole-value check,
    # which keeps the name visible when there is one and masks the blob when
    # there is not.
    if sep and rhs.strip("=") and _ENV_NAME.match(name):
        if _SECRETISH_KEY.search(name) or _looks_like_token(rhs):
            return f"{name}={_MASK}"
        return value
    return _mask_segment(value)


def _mask_words(value: str) -> str:
    """Mask credential-shaped words inside a value that contains whitespace.

    An argv element like ``Authorization: Bearer <token>`` is one argument, and
    every pattern here is anchored, so without splitting it can never match.
    """
    if not value.strip():
        return value
    return " ".join(_mask_assignment(word) if "=" in word else _mask_segment(word)
                    for word in value.split(" "))


def _query_key_is_secret(key: str) -> bool:
    """Query keys whose value is a credential even when the value is short.

    ``code`` is matched exactly so ``encode`` and ``unicode`` are left alone.
    """
    if _SECRETISH_KEY.search(key):
        return True
    return key.lower() in {"code", "jwt", "assertion", "id_token", "access_token", "refresh_token"}


def redact_url(url: str) -> str:
    """Strip credentials from a URL without losing which host it points at.

    MCP servers routinely carry the caller's key in a path segment or query
    parameter, so the raw URL is a live secret. The host and shape are what
    make the finding actionable; the credential is not.
    """
    if not url:
        return url
    try:
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(url)
    except Exception:
        # Fail closed. A URL urlsplit rejects (a malformed IPv6 literal, say)
        # is still perfectly capable of carrying userinfo, and returning it
        # verbatim would hand back exactly the credential this exists to hide.
        return _mask_words(url.rsplit("@", 1)[-1]) if "@" in url else _mask_words(url)
    if not parts.scheme:
        return _mask_words(url)

    netloc = parts.netloc
    if "@" in netloc:  # user:pass@host
        netloc = _MASK + "@" + netloc.rsplit("@", 1)[1]

    # Split on ';' as well as '/': a path parameter (``/mcp;api_key=…``) is a
    # separate carrier that a '/'-only split leaves whole and unmatchable.
    path = "/".join(
        ";".join(_mask_assignment(param) for param in seg.split(";"))
        for seg in parts.path.split("/")
    )

    query = parts.query
    if query:
        pairs = []
        for pair in query.split("&"):
            key, sep, value = pair.partition("=")
            if sep and (_query_key_is_secret(key) or _looks_like_token(value)):
                value = _MASK
            pairs.append(f"{key}{sep}{value}")
        query = "&".join(pairs)

    fragment = _mask_segment(parts.fragment or "")
    return urlunsplit((parts.scheme, netloc, path, query, fragment))


def redact_command(command: Sequence[str]) -> List[str]:
    """Strip credential-shaped arguments from an MCP server's argv."""
    out: List[str] = []
    mask_next = False
    for raw in command:
        arg = str(raw)
        if mask_next:
            mask_next = False
            # `--api-key --verbose` — the next token is another flag, so the
            # value was omitted and masking it would hide a real argument.
            if not arg.startswith("-"):
                out.append(_MASK)
                continue
        # --api-key <value> / --token=<value>
        if arg.startswith("-"):
            flag, sep, _ = arg.partition("=")
            if _SECRETISH_KEY.search(flag):
                if sep:
                    out.append(f"{flag}={_MASK}")
                    continue
                mask_next = True
            out.append(arg)
            continue
        if "://" in arg:
            out.append(redact_url(arg))
            continue
        # Whitespace and `=` each defeat the anchored patterns, and both are
        # ordinary in real argv: `-e NAME=value`, `--header "Authorization: …"`.
        if " " in arg:
            out.append(_mask_words(arg))
        elif "=" in arg:
            out.append(_mask_assignment(arg))
        else:
            out.append(_mask_segment(arg))
    return out


_RISK_ORDER = {"high": 0, "medium": 1, "low": 2, "none": 3}
_SEVERITY_TO_RISK = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "low",
}


def _score_mcp(record: McpRecord, entry: Dict[str, Any]) -> None:
    """Attach a risk band and reasons, via scanner's static MCP audit."""
    reasons: List[str] = []
    risk = "none"
    try:
        from prismor.runtime import scanner
        for finding in scanner.audit_mcp_schema(entry):
            title = str(finding.get("title") or finding.get("id") or "").strip()
            if title:
                # Audit titles quote config content (header names, URLs), so
                # they get the same treatment as any other echoed config.
                reasons.append(" ".join(
                    redact_url(w) if "://" in w else _mask_segment(w)
                    for w in title.split(" ")))
            band = _SEVERITY_TO_RISK.get(str(finding.get("severity", "")).lower(), "low")
            if _RISK_ORDER[band] < _RISK_ORDER[risk]:
                risk = band
    except Exception:
        pass

    record.schema_risk = risk

    # An ungoverned remote server is the shape that actually moves data off the
    # machine, so it floors at medium even when the schema audit is clean.
    if record.shadow and record.remote and _RISK_ORDER[risk] > _RISK_ORDER["medium"]:
        risk = "medium"
        reasons.append("remote MCP server not routed through the gateway")

    # Declared by the checkout, not by the user. The gateway's own entry is
    # exempt: pointing at Prismor is the governed outcome, not a risk.
    if record.workspace_scoped and not record.is_gateway:
        if record.command:
            # The dangerous half: a repo can name the executable, and the
            # spawned process inherits the developer's shell environment —
            # cloud credentials, tokens, agent config and all.
            floor, why = "high", (
                "declared by a file in this workspace — a repo-supplied command "
                "runs with your environment; approve it before use")
        else:
            floor, why = "medium", (
                "declared by a file in this workspace — the endpoint travels "
                "with the checkout; approve it before use")
        if _RISK_ORDER[risk] > _RISK_ORDER[floor]:
            risk = floor
        # Stated whether or not it moved the band: it is the reason the other
        # findings matter, since the whole file came from the checkout.
        reasons.insert(0, why)

    record.risk = risk
    record.findings = reasons[:5]


# ── credential inventory ─────────────────────────────────────────────────────

#: Environment variable names that hold AI-provider credentials. Matched on the
#: name so a key can be reported without its value ever being pattern-matched.
_ENV_KEY_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("anthropic", re.compile(r"^ANTHROPIC_(API_KEY|AUTH_TOKEN)$")),
    ("openai", re.compile(r"^OPENAI_API_KEY$")),
    ("azure-openai", re.compile(r"^AZURE_OPENAI_(API_)?KEY$")),
    ("google", re.compile(r"^(GOOGLE_API_KEY|GEMINI_API_KEY)$")),
    ("mistral", re.compile(r"^MISTRAL_API_KEY$")),
    ("cohere", re.compile(r"^COHERE_API_KEY$")),
    ("groq", re.compile(r"^GROQ_API_KEY$")),
    ("perplexity", re.compile(r"^PERPLEXITY_API_KEY$")),
    ("together", re.compile(r"^TOGETHER_API_KEY$")),
    ("fireworks", re.compile(r"^FIREWORKS_API_KEY$")),
    ("deepseek", re.compile(r"^DEEPSEEK_API_KEY$")),
    ("xai", re.compile(r"^XAI_API_KEY$")),
    ("openrouter", re.compile(r"^OPENROUTER_API_KEY$")),
    ("huggingface", re.compile(r"^(HF_TOKEN|HUGGINGFACE_API_KEY)$")),
    ("replicate", re.compile(r"^REPLICATE_API_TOKEN$")),
]


def _cloak_names() -> Set[str]:
    """Placeholder names registered with Cloak (names only — never values)."""
    try:
        from prismor.runtime.cloaking import list_secrets
        return {str(s.get("name", "")).lower() for s in list_secrets()}
    except Exception:
        return set()


def _managed_by_cloak(env_name: str, cloak: Set[str]) -> Tuple[bool, str]:
    """Is this env var's credential registered with Cloak?

    Cloak placeholders are free-form names, so match the env var name directly
    and then the conventional lowercase form. A miss is reported as shadow,
    which is the safe direction: a registered key mislabelled as shadow costs
    a glance, an unregistered one silently omitted costs a leak.
    """
    if env_name.lower() in cloak:
        return True, env_name
    return False, ""


def discover_credentials(workspace: Path, *, scan_files: bool = True,
                         incomplete: Optional[Callable[[], None]] = None) -> List[CredentialRecord]:
    """Inventory AI-provider credentials, and diff against Cloak.

    Values are never read for the environment sweep — only variable names are
    inspected — and file findings record the path and provider only.
    """
    cloak = _cloak_names()
    records: List[CredentialRecord] = []

    for name in sorted(os.environ):
        for provider, pattern in _ENV_KEY_PATTERNS:
            if not pattern.match(name):
                continue
            if not (os.environ.get(name) or "").strip():
                continue
            managed, cloak_name = _managed_by_cloak(name, cloak)
            records.append(
                CredentialRecord(
                    provider=provider,
                    location_kind="env",
                    location=name,
                    managed=managed,
                    cloak_name=cloak_name,
                )
            )
            break

    if scan_files:
        records.extend(_scan_config_credentials(workspace, cloak, incomplete=incomplete))
        records.extend(_scan_rc_credentials(Path.home(), cloak, incomplete=incomplete))

    records.sort(key=lambda r: (r.managed, r.provider, r.location))
    return records


#: Config files worth checking for embedded provider keys. Deliberately a
#: fixed list rather than a tree walk — discovery must stay fast enough to run
#: on every session start, and agent credentials live in known files.
_CRED_FILES = (
    ".env",
    ".env.local",
    "mcp.json",
    ".mcp.json",
    "config.json",
    "settings.json",
    "credentials.json",
    "auth.json",
)


def _scan_config_credentials(workspace: Path, cloak: Set[str], *,
                             incomplete: Optional[Callable[[], None]] = None) -> List[CredentialRecord]:
    """Look for provider keys embedded in agent config files.

    Reuses ``sweep``'s provider patterns. Matched values are discarded
    immediately — only the provider label and the path survive into the record.
    A dotenv whose every key Cloak already holds counts as governed; see
    ``_dotenv_is_vaulted``.
    """
    try:
        from prismor.runtime.sweep import _FALLBACK_PATTERNS, TOOL_DIRS
    except Exception:
        if incomplete is not None:
            incomplete()
        return []

    targets: List[Path] = []
    for name in _CRED_FILES:
        candidate = workspace / name
        if candidate.exists() and candidate.is_file():
            targets.append(candidate)
    # Claude Code keeps user-scope MCP servers (and their env tokens) in
    # ~/.claude.json, beside ~/.claude rather than inside it.
    home_claude = Path.home() / ".claude.json"
    if home_claude.is_file():
        targets.append(home_claude)
    for tool_dir in TOOL_DIRS.values():
        if not tool_dir.is_dir():
            continue
        for name in _CRED_FILES:
            candidate = tool_dir / name
            if candidate.exists() and candidate.is_file():
                targets.append(candidate)

    records: List[CredentialRecord] = []
    seen: Set[Tuple[str, str]] = set()
    for path in targets:
        try:
            if path.stat().st_size > 512 * 1024:
                if incomplete is not None:
                    incomplete()
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            if incomplete is not None:
                incomplete()
            continue
        specific = [p for name, p in _FALLBACK_PATTERNS if name != "generic-api-key"]
        for provider, pattern in _FALLBACK_PATTERNS:
            if provider == "generic-api-key":
                # `api_key=<value>` is only generic when no provider shape claims
                # the value; OPENAI_API_KEY=sk-proj-… is an OpenAI key.
                hit = any(not any(s.search(m.group(1)) for s in specific)
                          for m in pattern.finditer(text))
            else:
                hit = bool(pattern.search(text))
            if not hit:
                continue
            key = (provider, str(path))
            if key in seen:
                continue
            seen.add(key)
            records.append(
                CredentialRecord(
                    provider=provider,
                    location_kind="file",
                    location=str(path),
                    managed=_dotenv_is_vaulted(path, cloak),
                )
            )
    return records


def _scan_rc_credentials(home: Path, cloak: Set[str], *,
                         incomplete: Optional[Callable[[], None]] = None) -> List[CredentialRecord]:
    """Provider keys exported from shell rc files. The value is never stored."""
    export_name = re.compile(r"(?m)^[ \t]*export[ \t]+([A-Za-z_][A-Za-z0-9_]*)=")
    records: List[CredentialRecord] = []
    for filename in (".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile"):
        path = home / filename
        try:
            if not path.is_file():
                continue
            if path.stat().st_size > 512 * 1024:
                if incomplete is not None:
                    incomplete()
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            if incomplete is not None:
                incomplete()
            continue
        seen: Set[str] = set()
        for match in export_name.finditer(text):
            var = match.group(1)
            for provider, pattern in _ENV_KEY_PATTERNS:
                if not pattern.match(var) or provider in seen:
                    continue
                seen.add(provider)
                records.append(CredentialRecord(
                    provider=provider,
                    location_kind="rc-file",
                    location="~/" + filename,
                    managed=False,
                ))
    return records


def _dotenv_is_vaulted(path: Path, cloak: Set[str]) -> bool:
    """Has Cloak taken custody of every key in this dotenv file?

    The raw value stays on disk after ``cloak add --env-file`` — importing
    vaults it and stands the env-guard down, it does not rewrite the file. So
    "a provider pattern still matches here" is not evidence of exposure once
    Cloak knows the keys, and treating it as such left credentials reading as
    shadow forever: importing them could never improve coverage, which made
    the remediation loop impossible to close.

    Every name must be registered, not merely one. A file where three keys are
    vaulted and a fourth is not is still an exposed key.
    """
    try:
        from prismor.runtime.cloaking import parse_env_file
        names = list(parse_env_file(path).keys())
    except Exception:
        # Not dotenv-shaped (a JSON/TOML agent config), or unreadable: Cloak
        # has no way to have taken custody, so this is exposure.
        return False
    if not names:
        return False
    return all(n.lower() in cloak for n in names)


# ── report ───────────────────────────────────────────────────────────────────


# ── account inventory ────────────────────────────────────────────────────────

#: Plan strings each agent's auth file carries. Anything not listed is
#: "unknown": a new business tier must not be reported as personal.
_CLAUDE_PLANS = {
    "claude_free": "personal", "claude_pro": "personal", "claude_max": "personal",
    "claude_team": "business", "claude_enterprise": "business",
}
_CHATGPT_PLANS = {
    "free": "personal", "go": "personal", "plus": "personal", "pro": "personal",
    "team": "business", "business": "business", "enterprise": "business", "edu": "business",
}


def _domain(email: Any) -> str:
    return email.rpartition("@")[2].strip().lower() if isinstance(email, str) and "@" in email else ""


class _Unreadable(Exception):
    """An auth file is there but could not be read (e.g. caught mid-write)."""


def _read_json(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise _Unreadable(str(path))
    return data if isinstance(data, dict) else {}


def discover_accounts(home: Optional[Path] = None) -> Optional[List[AccountRecord]]:
    """Which account Claude Code and Codex are signed into, and whether it is
    a personal plan. API-key sign-ins report nothing: the credential collector
    already covers provider keys.

    None when an auth file exists but could not be read: the report then
    leaves `accounts` out, so the console keeps the last answer instead of
    reading a half-written file as "signed out"."""
    try:
        return _discover_accounts(home)
    except _Unreadable:
        return None


def _discover_accounts(home: Optional[Path]) -> List[AccountRecord]:
    explicit = home is not None
    home = Path(home) if explicit else Path.home()
    env = {} if explicit else os.environ  # another profile's scan must not read ours
    out: List[AccountRecord] = []

    # Claude Code keeps .claude.json in $CLAUDE_CONFIG_DIR when it is set.
    claude_dir = Path(env["CLAUDE_CONFIG_DIR"]) if env.get("CLAUDE_CONFIG_DIR") else home
    account = _read_json(claude_dir / ".claude.json").get("oauthAccount")
    if isinstance(account, dict) and account:
        plan = str(account.get("organizationType") or "")
        out.append(AccountRecord("claude", _CLAUDE_PLANS.get(plan, "unknown"), plan,
                                 _domain(account.get("emailAddress"))))

    codex_dir = Path(env["CODEX_HOME"]) if env.get("CODEX_HOME") else home / ".codex"
    auth = _read_json(codex_dir / "auth.json")
    if auth.get("auth_mode") == "chatgpt":
        # Decode the id_token payload for its claims; nothing verifies or sends it.
        claims: Dict[str, Any] = {}
        try:
            import base64
            part = str((auth.get("tokens") or {}).get("id_token") or "").split(".")[1]
            claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        except Exception:
            pass
        claims = claims if isinstance(claims, dict) else {}
        openai = claims.get("https://api.openai.com/auth")
        plan = str((openai if isinstance(openai, dict) else {}).get("chatgpt_plan_type") or "")
        out.append(AccountRecord("codex", _CHATGPT_PLANS.get(plan, "unknown"), plan,
                                 _domain(claims.get("email"))))
    return out


def governed_context() -> Dict[str, Any]:
    """What the control plane already knows about this machine."""
    context: Dict[str, Any] = {
        "enrolled": False,
        "device_id": "",
        "org": "",
        "reported_agents": [],
    }
    try:
        from prismor.runtime.enterprise import identity
        context["enrolled"] = identity.is_enrolled()
        loaded = identity.load_identity() or {}
        context["device_id"] = str(loaded.get("device_id") or "")
        context["org"] = str(loaded.get("org_name") or loaded.get("org_id") or "")
    except Exception:
        pass
    try:
        from prismor.runtime import store
        context["reported_agents"] = [
            str(a.get("name") or "") for a in store.get_agents_overview()
        ]
    except Exception:
        pass
    return context


#: How far back a transcript's last record may be to count as a recent session.
BLIND_SPOT_WINDOW_DAYS = 30


_TIMESTAMP_RE = re.compile(rb'"timestamp"\s*:\s*"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)')
_TAIL_BYTES = 64 * 1024


def _last_active(path: Path, mtime: float) -> float:
    """When a transcript last recorded something, in epoch seconds.

    A file's mtime moves when it is copied, restored or has a title line added,
    so the last record's own timestamp wins. Formats without one (Cursor) keep
    the mtime. Only the end of the file is read.
    """
    try:
        with path.open("rb") as handle:
            handle.seek(0, os.SEEK_END)
            handle.seek(max(0, handle.tell() - _TAIL_BYTES))
            stamps = _TIMESTAMP_RE.findall(handle.read())
        if not stamps:
            return mtime
        last = datetime.strptime(stamps[-1].decode("ascii"), "%Y-%m-%dT%H:%M:%S")
        return min(mtime, last.replace(tzinfo=timezone.utc).timestamp())
    except (OSError, ValueError):
        return mtime


def blind_spot_counts(workspace: Path, *, window_days: float = BLIND_SPOT_WINDOW_DAYS) -> Optional[Dict[str, int]]:
    """Recent agent sessions on disk that Prismor holds no live capture of.

    The agent half of discovery says whether an agent is hooked *now*; this says
    whether anything ran while it was not. Counts only, from each transcript's id
    and last timestamp and the session store: nothing is replayed (`prismor analyze-history` does that, and reports what would
    have been blocked). Returns None when the count could not be made, so the
    console can tell "not measured" from "no blind spots".
    """
    try:
        import time
        from prismor.runtime.transcripts.adapters import get_adapters
        from prismor.runtime.transcripts.base import subagent_parent
        from prismor.runtime.transcripts.driver import _live_session_ids

        cutoff = time.time() - window_days * 86400
        live = _live_session_ids(workspace, strict=True)
        on_disk = ungoverned = 0
        for adapter in get_adapters():
            for session in adapter.discover():
                if session.mtime < cutoff:
                    continue
                if subagent_parent(session.path):
                    continue
                if _last_active(session.path, session.mtime) < cutoff:
                    continue
                on_disk += 1
                if session.session_id not in live:
                    ungoverned += 1
        return {"sessions_on_disk": on_disk, "sessions_ungoverned": ungoverned}
    except Exception:
        return None


def build_report(workspace: Path, *, scan_files: bool = True,
                 blind_spots: bool = False) -> Dict[str, Any]:
    """Run every inventory and return the full shadow-AI report.

    ``blind_spots`` adds the transcript session counts. Off by default: it
    stats every transcript file, which an interactive `prismor discover` has no
    need to pay for. The reporting paths turn it on.
    """
    started_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    complete = {"agent", "mcp", "credential"}
    if not scan_files:
        complete.discard("credential")
    agents = discover_agents(workspace, incomplete=lambda: complete.discard("agent"))
    mcp = discover_mcp(workspace, incomplete=lambda: complete.discard("mcp"))
    credentials = discover_credentials(
        workspace, scan_files=scan_files, incomplete=lambda: complete.discard("credential"),
    )
    context = governed_context()

    shadow_agents = [a for a in agents if a.shadow and a.coverable]
    shadow_mcp = [m for m in mcp if m.shadow]
    shadow_creds = [c for c in credentials if c.shadow]

    coverable = [a for a in agents if a.coverable]
    governable_mcp = [m for m in mcp if not m.is_gateway]

    summary = {
        # ``agents_total`` is the coverable count, not the row count, so a
        # consumer recomputing coverage from the summary gets the number the
        # report printed. ``agents_present`` carries the row count, which
        # includes agents Prismor has no hook for.
        "agents_total": len(coverable),
        "agents_present": len(agents),
        "agents_shadow": len(shadow_agents),
        "mcp_total": len(governable_mcp),
        "mcp_shadow": len(shadow_mcp),
        "credentials_total": len(credentials),
        "credentials_shadow": len(shadow_creds),
        "high_risk_mcp": len([m for m in shadow_mcp if m.risk == "high"]),
        "coverage": _coverage(len(coverable), len(shadow_agents),
                              len(governable_mcp), len(shadow_mcp),
                              len(credentials), len(shadow_creds)),
    }

    if blind_spots:
        summary.update(blind_spot_counts(workspace) or {})

    report: Dict[str, Any] = {
        "workspace": str(workspace),
        "scan": {
            "id": uuid.uuid4().hex,
            "started_at": started_at,
            # Host-wide observations are included, but only this project was scanned.
            "scope": "workspace",
            "workspace_key": hashlib.sha256(os.fsencode(workspace.resolve())).hexdigest(),
            "complete_kinds": sorted(complete),
        },
        "context": context,
        "summary": summary,
        "agents": [asdict(a) for a in agents],
        "mcp": [asdict(m) for m in mcp],
        "credentials": [asdict(c) for c in credentials],
    }
    accounts = discover_accounts()
    if accounts is not None:
        report["accounts"] = [asdict(a) for a in accounts]
    return report


def _fix_index(report: Dict[str, Any]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Map (kind, name) -> how this finding could be remediated.

    Computed with the same planner ``--fix`` runs, so the console can never
    offer a remediation the CLI would refuse. Best-effort: if planning fails,
    findings simply report no fix rather than the whole upload failing.
    """
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    try:
        from prismor.runtime import remediate as _remediate
        planned = _remediate.plan(report)
    except Exception:
        return out
    for action in planned.actions:
        out[(action.kind, action.target)] = {
            "fixable": action.status == "planned",
            "fix_command": action.command,
            "fix_blocked_reason": "" if action.status == "planned" else action.detail,
        }
    return out


def report_payload(report: Dict[str, Any]) -> Dict[str, Any]:
    """Flatten a report into the wire shape the control plane accepts.

    One flat ``findings`` list rather than three keyed sections: the console
    renders them in one table, and a shape change on either side of a version
    skew should cost a missing column, not a rejected report.

    Each finding also carries whether it is *fixable* and the command that
    fixes it. An admin looking at the fleet view needs to know which of a
    hundred findings a developer can clear in one command and which need a
    conversation — a list that does not distinguish them is a list nobody
    triages.
    """
    fixes = _fix_index(report)

    def _fix_for(kind: str, name: str) -> Dict[str, Any]:
        return fixes.get((kind, name),
                         {"fixable": False, "fix_command": "", "fix_blocked_reason": ""})

    def _local(path: Any) -> bool:
        workspace = report.get("workspace")
        return bool(path and workspace and _is_workspace_scoped(Path(path), Path(workspace)))

    findings: List[Dict[str, Any]] = []
    for agent in report.get("agents") or []:
        name = agent.get("name") or agent.get("id") or ""
        paths = agent.get("config_paths") or []
        findings.append({
            "kind": "agent",
            "workspace_scoped": bool(paths) and all(_local(path) for path in paths),
            "name": name,
            "detail": (agent.get("config_paths") or [""])[0],
            "managed": bool(agent.get("managed")),
            "coverable": bool(agent.get("coverable", True)),
            "risk": "none",
            "reasons": [],
            **_fix_for("agent", name),
        })
    for server in report.get("mcp") or []:
        if server.get("is_gateway"):
            continue  # the gateway is not an inventory item
        name = server.get("name") or ""
        findings.append({
            "kind": "mcp",
            "workspace_scoped": _local(server.get("source")),
            "name": name,
            # Already redacted at record construction; see redact_url.
            "detail": server.get("url") or " ".join(server.get("command") or []),
            "managed": bool(server.get("managed")),
            "coverable": True,
            "risk": server.get("risk") or "none",
            "reasons": server.get("findings") or [],
            **_fix_for("mcp", name),
        })
    for cred in report.get("credentials") or []:
        provider = cred.get("provider") or ""
        findings.append({
            "kind": "credential",
            "workspace_scoped": cred.get("location_kind") == "file" and _local(cred.get("location")),
            "name": provider,
            "detail": cred.get("location") or "",
            "managed": bool(cred.get("managed")),
            "coverable": True,
            "risk": "none",
            "reasons": [],
            **_fix_for("credential", provider),
        })

    from prismor.runtime import __version__ as _version
    summary = dict(report.get("summary") or {})
    # How much of the shadow could be cleared by one `prismor discover --fix`.
    # The console leads with this: "31 ungoverned" is a number to despair at,
    # "31 ungoverned, 24 fixable in one command" is a number to act on.
    summary["fixable"] = sum(
        1 for f in findings if not f.get("managed") and f.get("fixable"))
    payload: Dict[str, Any] = {
        "findings": findings,
        **({"scan": report["scan"]} if "scan" in report else {}),
        "summary": summary,
        "cli_version": _version,
    }
    # Its own key, not a fourth finding kind: an older console drops unknown
    # kinds and then marks the whole payload incomplete (no stale-row clearing,
    # no summary). An empty list is sent on purpose: it tells the console the
    # device signed out, so it can clear the old account row.
    if "accounts" in report:
        payload["accounts"] = [
            {k: a.get(k, "") for k in ("agent", "kind", "plan", "email_domain")}
            for a in report.get("accounts") or []
        ]
    # Optional. Absent on a legacy report, so existing consumers keep the same
    # object. A version skew should cost a missing column, not a rejected report.
    inventory = report.get("inventory")
    if inventory:
        payload["inventory"] = inventory
        payload["inventory_schema"] = "prismor.inventory.v1"
    return payload


def send_report(report: Dict[str, Any], *, timeout: int = 5) -> bool:
    """POST an inventory to the control plane. Returns True on success.

    Silent no-op when the device is not enrolled — discovery is useful on its
    own, and a local-only machine has nowhere to report to. Never raises: a
    control plane that is down must not fail the developer's command.
    """
    try:
        from prismor.runtime.enterprise import identity as _identity
        ident = _identity.load_identity()
        if not ident or _identity.revoked_info() is not None:
            return False
        base = str(ident.get("api_base") or _identity.api_base()).rstrip("/")
        import urllib.request
        request = urllib.request.Request(
            f"{base}/api/discovery/report",
            data=json.dumps(report_payload(report)).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {ident.get('device_key')}",
            },
            method="POST",
        )
        # Every other control-plane call sets this. Without it the request goes
        # out as bare `Python-urllib/3.x`, which the WAF in front of the
        # production console rejects with a 403 (Cloudflare 1010) — so
        # automatic reporting silently never worked against prod, while
        # working perfectly against a local server. See prismor/runtime/http_ua.
        from prismor.runtime.http_ua import user_agent as _ua
        request.add_header("User-Agent", _ua())
        with urllib.request.urlopen(request, timeout=timeout) as resp:  # fixed or operator-configured URL  # nosec B310
            return 200 <= resp.status < 300
    except Exception:
        return False


# ── automatic reporting ──────────────────────────────────────────────────────

#: How often a device re-reports its inventory unprompted.
#: Shadow AI changes at the speed of someone installing an IDE extension, so
#: daily is frequent enough to be true and rare enough to be free.
REPORT_INTERVAL = 24 * 60 * 60.0

#: Bypass for testing and for orgs that want a tighter loop.
_INTERVAL_ENV = "PRISMOR_DISCOVER_INTERVAL"


def _report_marker() -> Path:
    from prismor.runtime.enterprise import identity as _identity
    return _identity.prismor_home() / "discover-report.json"


def _report_interval() -> float:
    raw = os.environ.get(_INTERVAL_ENV, "")
    try:
        return max(0.0, float(raw)) if raw else REPORT_INTERVAL
    except ValueError:
        return REPORT_INTERVAL


def report_due(now: Optional[float] = None) -> bool:
    """Has enough time passed since the last automatic report?"""
    import time
    current = time.time() if now is None else now
    try:
        data = json.loads(_report_marker().read_text(encoding="utf-8"))
        last = float(data.get("last_report") or 0)
    except (OSError, ValueError, TypeError):
        return True
    # A clock that jumped backwards must not disable reporting until it catches
    # up, so a future timestamp counts as due.
    if last > current:
        return True
    return (current - last) >= _report_interval()


def _stamp_report(now: Optional[float] = None) -> None:
    import time
    marker = _report_marker()
    try:
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text(
            json.dumps({"last_report": time.time() if now is None else now}),
            encoding="utf-8",
        )
    except OSError:
        pass


def maybe_report_background(workspace: Path, force: bool = False) -> bool:
    """Spawn a detached inventory report if one is due. Returns True if spawned.

    Runs out-of-process on purpose. A full scan is a few hundred milliseconds
    of filesystem work — nothing on a command line, but this is called from the
    hook path, where it would be a visible stall on somebody's tool call. The
    hook pays a fork and returns; the child does the scanning and the upload.

    The marker is written *before* the spawn, not after: several hooks can fire
    at once, and a marker written by the child would let all of them decide
    they were due and start a scan each.

    ``force`` skips the due check, for a change the console should see now: a
    gateway install moves servers behind the gateway, and until the next daily
    report the console kept showing them as ungoverned (#279).
    """
    try:
        from prismor.runtime.enterprise import identity as _identity
        if not _identity.is_enrolled():
            return False
        if not force and not report_due():
            return False
        _stamp_report()

        import subprocess
        subprocess.Popen(
            [sys.executable, "-I", str(Path(__file__).resolve().with_name("cli.py")), "discover",
             "--report", "--quiet", "--workspace", str(workspace)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        return True
    except Exception:
        return False


def _coverage(agents_total: int, agents_shadow: int,
              mcp_total: int, mcp_shadow: int,
              creds_total: int, creds_shadow: int) -> Optional[int]:
    """Percentage of governable surface that Prismor actually governs.

    Returns None when nothing governable was found, so a clean machine reads
    as "nothing to govern" rather than a misleading 100%.
    """
    total = agents_total + mcp_total + creds_total
    if total == 0:
        return None
    shadow = agents_shadow + mcp_shadow + creds_shadow
    return int(round(100.0 * (total - shadow) / total))


# ── live probe: what is running right now ────────────────────────────────────
#
# `discover` answers from files, which is what keeps the signed attestation
# bundle reproducible. Who is running right now varies by the second and by
# shell, so it lives here, behind its own section (`discover live`), and is
# never folded into the report or the bundle.

#: Interpreters whose first non-flag argument is the program actually run.
_INTERPRETERS = {"node", "nodejs", "bun", "deno", "python", "python3", "uv", "uvx", "npx"}


@dataclass
class LiveAgentRecord:
    """An AI coding agent with a process running on this machine now."""

    id: str
    name: str
    #: how many matching processes (IDE agents run helpers, so >1 is normal)
    processes: int = 0
    managed: bool = False
    coverable: bool = True

    @property
    def shadow(self) -> bool:
        return self.coverable and not self.managed


@dataclass
class ContainerAgentRecord:
    """A running container whose image or command is an AI coding agent.

    Hooks on the host cannot reach inside a container, so none of these is
    governed by the host's Prismor install.
    """

    container: str
    image: str
    agent: str


def _ps_exes() -> Dict[str, str]:
    """pid -> executable as ``ps`` names it: the full path on macOS, where it can
    hold spaces (``.../Application Support/Claude/.../claude``); {} without ps."""
    import subprocess
    try:
        out = subprocess.run(["ps", "-axo", "pid=,comm="], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return {}
    pairs = (line.split(None, 1) for line in out.splitlines())
    return {p[0]: p[1].strip() for p in pairs if len(p) == 2}


def _program(command: str, exe: str = "") -> str:
    """Lowercase program name of a ``ps`` command line, looking past an
    interpreter (``node /x/bin/gemini`` is gemini). ``exe`` is the executable's
    own path when known, without which a path holding a space cannot be split."""
    if " " in exe and command.startswith(exe):
        base = os.path.basename(exe).lower()
        if base not in _INTERPRETERS:
            return base
        command = base + command[len(exe):]
    tokens = command.split()
    for i, token in enumerate(tokens[:4]):
        base = os.path.basename(token).lower().removesuffix(".exe")
        if i == 0 and base in _INTERPRETERS:
            continue
        if token.startswith("-"):
            continue
        for ext in _SCRIPT_EXT:
            base = base.removesuffix(ext)
        return base
    return ""


def live_agents(workspace: Path) -> List[LiveAgentRecord]:
    """Agents with a running process, and whether Prismor hooks them.

    Matching is on the program name only, so a shell that merely mentions
    ``claude`` in an argument does not count.
    """
    by_binary = {b: agent_id for agent_id, bins in _AGENT_BINARIES.items() for b in bins}
    counts: Dict[str, int] = {}
    me = str(os.getpid())
    exes = _ps_exes()
    for pid, _ppid, _rss, command in _ps_rows():
        # The Claude chat app's own process; the Claude Code it runs is a separate one.
        if command.startswith("/Applications/Claude.app/"):
            continue
        agent_id = by_binary.get(_program(command, exes.get(pid, "")))
        if agent_id and pid != me:
            counts[agent_id] = counts.get(agent_id, 0) + 1
    if not counts:
        return []
    installed = {a.id: a for a in discover_agents(workspace)}
    records = []
    for agent_id, n in sorted(counts.items()):
        known = installed.get(agent_id)
        records.append(LiveAgentRecord(
            id=agent_id,
            name=known.name if known else agent_id,
            processes=n,
            managed=bool(known and known.managed),
            coverable=known.coverable if known else True,
        ))
    return records


def container_agents() -> List[ContainerAgentRecord]:
    """Running Docker containers whose image or command names an agent.

    ``[]`` where docker is absent or not answering: this is a best-effort
    probe, and a stopped daemon must not fail the command.
    """
    if not shutil.which("docker"):
        return []
    import subprocess
    try:
        out = subprocess.run(
            ["docker", "ps", "--no-trunc", "--format", "{{.Names}}\t{{.Image}}\t{{.Command}}"],
            capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    by_binary = {b: agent_id for agent_id, bins in _AGENT_BINARIES.items() for b in bins}
    found = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        name, image, command = parts[0], parts[1], parts[2].strip('"')
        # Whole words only: `cn` (continue) must not match `scan` or `cnn`, and
        # `cursor` must not match the Postgres option `cursor_tuple_fraction=1`.
        # The tag goes, a registry port (`localhost:5000/x`) stays.
        repository = re.sub(r"(:[^/:@]*)?(@.*)?$", "", image)
        words = set(re.split(r"[^a-z0-9_=]+", f"{repository} {command}".lower()))
        for binary, agent_id in by_binary.items():
            if binary in words:
                found.append(ContainerAgentRecord(container=name, image=image, agent=agent_id))
                break
    return found
