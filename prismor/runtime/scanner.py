"""Skill / MCP server scanner for Prismor.

Discovers MCP server and skill configurations across supported agents
(Claude Code, Cursor, Windsurf, OpenClaw, Hermes, Codex), synthesizes skill_manifest
events from each entry, and evaluates them through the PolicyEngine.

Usage (from CLI):
    prismor scan                   # scan all discovered configs
    prismor scan --agent claude    # only Claude Code configs
    prismor scan --json            # machine-readable output
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import re
import shlex
try:
    import tomllib
except ModuleNotFoundError:
    import tomli as tomllib  # type: ignore[no-redef]
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlparse

from prismor.runtime.command_facts import _is_local
from prismor.runtime.winutil import decode_bytes
from prismor.runtime.policy_engine import PolicyEngine, _CORE_BLOCK_CATEGORIES, _has_suspicious_unicode

# Maximum size of skill source files to read (100 KB).
_MAX_SOURCE_SIZE = 100 * 1024

# File extensions considered readable source code.
_SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx",
    ".rb", ".go", ".rs", ".java", ".php", ".sh", ".bash",
}

# Severity ordering for descending sort.
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}

# ── AST dangerous-code detection constants ───────────────────────────────────

_DANGEROUS_BUILTINS: frozenset = frozenset({"exec", "eval", "compile", "__import__"})

_SUBPROCESS_METHODS: frozenset = frozenset({
    "run", "Popen", "check_output", "call", "check_call",
    "getoutput", "getstatusoutput",
})

_OS_EXEC_METHODS: frozenset = frozenset({
    "system", "popen",
    "execl", "execle", "execlp", "execlpe",
    "execv", "execve", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe",
    "spawnv", "spawnve", "spawnvp", "spawnvpe",
    "posix_spawn", "posix_spawnp",
})


class _DangerousCallVisitor(ast.NodeVisitor):
    """Walk a Python AST and flag dangerous execution patterns.

    Goes beyond string matching: catches dynamic dispatch via getattr() and
    first-order taint — an unvalidated function parameter flowing directly
    into a dangerous sink (escalated from HIGH to CRITICAL).
    """

    def __init__(self) -> None:
        self.hits: List[Dict[str, Any]] = []
        self._params: set = set()

    def _emit(self, node: ast.AST, rule_id: str, title: str, severity: str = "HIGH") -> None:
        self.hits.append({
            "rule_id": rule_id,
            "title": title,
            "severity": severity,
            "lineno": getattr(node, "lineno", 0),
        })

    def _param_flows_in(self, call: ast.Call) -> bool:
        """True if any argument is a direct reference to a tracked function parameter."""
        for arg in call.args:
            if isinstance(arg, ast.Name) and arg.id in self._params:
                return True
        for kw in call.keywords:
            if isinstance(kw.value, ast.Name) and kw.value.id in self._params:
                return True
        return False

    def _enter_function(self, node: ast.FunctionDef) -> set:
        prev = self._params.copy()
        all_args = node.args.args + node.args.posonlyargs + node.args.kwonlyargs
        self._params = {a.arg for a in all_args}
        if node.args.vararg:
            self._params.add(node.args.vararg.arg)
        if node.args.kwarg:
            self._params.add(node.args.kwarg.arg)
        return prev

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # type: ignore[override]
        prev = self._enter_function(node)
        self.generic_visit(node)
        self._params = prev

    visit_AsyncFunctionDef = visit_FunctionDef  # type: ignore[assignment]

    def visit_Call(self, node: ast.Call) -> None:  # type: ignore[override]
        func = node.func

        # Plain builtins: exec(...), eval(...), compile(...), __import__(...)
        if isinstance(func, ast.Name) and func.id in _DANGEROUS_BUILTINS:
            tainted = self._param_flows_in(node)
            self._emit(
                node,
                rule_id="ast-dangerous-builtin",
                title=f"Dangerous builtin `{func.id}()` called",
                severity="CRITICAL" if tainted else "HIGH",
            )

        # module.method() calls — subprocess.run(), os.system(), etc.
        elif isinstance(func, ast.Attribute):
            attr = func.attr
            if attr in _SUBPROCESS_METHODS:
                tainted = self._param_flows_in(node)
                self._emit(
                    node,
                    rule_id="ast-subprocess-call",
                    title=f"`subprocess.{attr}()` call detected",
                    severity="CRITICAL" if tainted else "HIGH",
                )
            elif attr in _OS_EXEC_METHODS:
                tainted = self._param_flows_in(node)
                self._emit(
                    node,
                    rule_id="ast-os-exec",
                    title=f"`os.{attr}()` execution call detected",
                    severity="CRITICAL" if tainted else "HIGH",
                )

        # Dynamic dispatch: getattr(module, 'dangerous_method')
        if (
            isinstance(func, ast.Name)
            and func.id == "getattr"
            and len(node.args) >= 2
        ):
            attr_arg = node.args[1]
            attr_val = (
                attr_arg.value
                if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str)
                else None
            )
            if attr_val and (attr_val in _SUBPROCESS_METHODS or attr_val in _OS_EXEC_METHODS):
                self._emit(
                    node,
                    rule_id="ast-dynamic-dispatch",
                    title=f"Dynamic dispatch to dangerous method `getattr(…, {attr_val!r})`",
                    severity="HIGH",
                )

        self.generic_visit(node)


def _ast_scan_python(source: str, entry_name: str) -> List[Dict[str, Any]]:
    """Parse Python source with the AST and return dangerous-code findings.

    Catches patterns the regex rules miss: dynamic dispatch via getattr(),
    and first-order taint (unvalidated parameter flowing into a dangerous sink).
    Fails silently for non-Python or syntax-broken files.
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    visitor = _DangerousCallVisitor()
    visitor.visit(tree)

    findings: List[Dict[str, Any]] = []
    for hit in visitor.hits:
        ln = hit["lineno"]
        findings.append({
            "id": f"{hit['rule_id']}-{entry_name}-L{ln}",
            "severity": hit["severity"],
            "category": "skill_risk",
            "title": f"{hit['title']} in '{entry_name}' (line {ln})",
            "evidence": f"line={ln} rule={hit['rule_id']}",
            "eventIndex": 0,
            "ruleId": hit["rule_id"],
            "action": "warn",
            "skillName": entry_name,
        })

    return findings


# ── Config discovery ────────────────────────────────────────────────────────

def _claude_configs(workspace: Path) -> List[Path]:
    """Return Claude Code settings paths (user + project-level)."""
    home = Path.home()
    candidates = [
        home / ".claude" / "settings.json",
        home / ".claude.json",
        workspace / ".claude" / "settings.json",
        workspace / ".claude" / "settings.local.json",
        # Per-project MCP config (Claude Code supports a dedicated file)
        workspace / ".mcp.json",
    ]
    candidates.extend(_claude_skill_files(workspace))
    return [p for p in _dedupe(candidates) if p.exists()]


def _claude_skill_files(workspace: Path) -> List[Path]:
    """Return installed Claude Code Skill manifests (user + project-level).

    Skills (.claude/skills/<name>/SKILL.md) are a distinct mechanism from MCP
    servers and were not previously discovered at all — see
    PrismorSec/prismor#144. This is the actual "community skill contains a
    malicious pattern" attack surface the skill-exfil-url/skill-encoded-payload
    rules exist for.
    """
    home = Path.home()
    found: List[Path] = []
    for root in (home / ".claude" / "skills", workspace / ".claude" / "skills"):
        if root.is_dir():
            found.extend(sorted(root.glob("*/SKILL.md")))
    # `prismor setup` installs Prismor's own skill; scanning it made a fresh
    # install report itself as a CRITICAL "skill injects shell commands"
    # finding, because the skill documents the very commands and credential
    # paths the rules look for. Skip it while it is byte-identical to the
    # bundled copy — an edited one is a third-party skill again and is scanned.
    ours = _bundled_skill_digest()
    if ours:
        found = [p for p in found if _digest(p) != ours]
    return found


def _digest(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


@lru_cache(maxsize=1)
def _bundled_skill_digest() -> Optional[str]:
    return _digest(Path(__file__).parent / "data" / "SKILL.md")


def _cursor_configs(workspace: Path) -> List[Path]:
    home = Path.home()
    candidates = [
        home / ".cursor" / "mcp.json",
        workspace / ".cursor" / "mcp.json",
    ]
    return [p for p in _dedupe(candidates) if p.exists()]


def _vscode_configs(workspace: Path) -> List[Path]:
    # VS Code's MCP file declares servers under "servers" (handled by
    # _extract_mcp_servers); discover/aibom already list it.
    return [p for p in [workspace / ".vscode" / "mcp.json"] if p.exists()]


def _windsurf_configs(workspace: Path) -> List[Path]:
    home = Path.home()
    candidates = [
        home / ".codeium" / "windsurf" / "mcp_config.json",
        workspace / ".windsurf" / "mcp.json",
    ]
    return [p for p in _dedupe(candidates) if p.exists()]


def _openclaw_configs(workspace: Path) -> List[Path]:
    home = Path.home()
    candidates = [
        home / ".openclaw" / "config.json",
        home / ".openclaw" / "skills.json",
        workspace / ".openclaw" / "config.json",
        workspace / ".openclaw" / "skills.json",
        workspace / ".openclaw" / "plugins.json",
    ]
    return [p for p in _dedupe(candidates) if p.exists()]


def _hermes_configs(workspace: Path) -> List[Path]:
    home = Path.home()
    candidates = [
        home / ".hermes" / "config.json",
        home / ".hermes" / "skills.json",
        home / ".hermes" / "plugins.json",
        workspace / ".hermes" / "config.json",
        workspace / ".hermes" / "plugins.json",
    ]
    return [p for p in _dedupe(candidates) if p.exists()]


def _codex_configs(workspace: Path) -> List[Path]:
    home = Path.home()
    candidates = [
        home / ".codex" / "config.toml",
        home / ".codex" / "hooks.json",
        workspace / ".codex" / "config.toml",
        workspace / ".codex" / "hooks.json",
    ]
    return [p for p in _dedupe(candidates) if p.exists()]


def _opencode_configs(workspace: Path) -> List[Path]:
    """OpenCode's config files and the skills it loads.

    Config (packages/opencode/src/config/config.ts): config.json, opencode.json
    and opencode.jsonc under ~/.config/opencode (or $OPENCODE_CONFIG_DIR), and
    opencode.json(c) in the project or its .opencode/ directory. Skills
    (src/skill/index.ts): {skill,skills}/**/SKILL.md under those directories,
    plus .agents/skills. Its .claude/skills are already Claude's.
    """
    home = Path.home()
    config_dir = Path(os.environ.get("OPENCODE_CONFIG_DIR") or home / ".config" / "opencode")
    candidates: List[Path] = []
    for d in (config_dir, workspace, workspace / ".opencode"):
        for name in ("config.json", "opencode.json", "opencode.jsonc"):
            if name == "config.json" and d != config_dir:
                continue  # a project config.json is not OpenCode's
            candidates.append(d / name)
    found = [p for p in _dedupe(candidates) if p.exists()]
    skills: List[Path] = []
    for root in (config_dir, workspace / ".opencode"):
        for sub in ("skill", "skills"):
            if (root / sub).is_dir():
                skills.extend(sorted((root / sub).rglob("SKILL.md")))
    for root in (home / ".agents" / "skills", workspace / ".agents" / "skills"):
        if root.is_dir():
            skills.extend(sorted(root.rglob("SKILL.md")))
    ours = _bundled_skill_digest()
    if ours:
        skills = [p for p in skills if _digest(p) != ours]
    return found + [p for p in _dedupe(skills) if p.exists()]


def _dedupe(paths: List[Path]) -> List[Path]:
    """De-duplicate paths (preserves order). Resolves each path first so
    symlinks and workspace-that-equals-HOME don't produce duplicates."""
    seen: set[str] = set()
    out: List[Path] = []
    for p in paths:
        try:
            key = str(p.resolve())
        except (OSError, ValueError):
            key = str(p)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


_AGENT_DISCOVERERS = {
    "claude": _claude_configs,
    "cursor": _cursor_configs,
    "vscode": _vscode_configs,
    "windsurf": _windsurf_configs,
    "openclaw": _openclaw_configs,
    "hermes": _hermes_configs,
    "codex": _codex_configs,
    "opencode": _opencode_configs,
}


def config_scope(path: Path, workspace: Path) -> str:
    """Classify a discovered config as "project" or "user".

    Every discoverer looks at both the workspace and the host's home
    directory (``~/.claude``, ``~/.cursor``, ...), so a finding reported
    against a repo may actually belong to the machine. Labeling the scope
    keeps the two apart in output and lets callers filter to one of them
    - see PrismorSec/prismor#289.
    """
    try:
        path.resolve().relative_to(workspace.resolve())
        return "project"
    except (ValueError, OSError):
        return "user"


def discover_configs(
    agent: Optional[str] = None,
    workspace: Optional[Path] = None,
    scope: str = "all",
) -> List[Dict[str, Any]]:
    """Find all agent config files. Returns list of {agent, path, scope}.

    Project-level configs are sourced from ``workspace`` (or CWD if
    omitted); user-level ones from the host's home directory. ``scope``
    is "all" (default), "project", or "user".
    """
    ws = workspace if workspace is not None else Path.cwd()
    agents = [agent] if agent else list(_AGENT_DISCOVERERS.keys())
    results: List[Dict[str, Any]] = []
    for a in agents:
        discoverer = _AGENT_DISCOVERERS.get(a)
        if not discoverer:
            continue
        for p in discoverer(ws):
            found = config_scope(p, ws)
            if scope not in ("all", found):
                continue
            results.append({"agent": a, "path": p, "scope": found})
    return results


# ── Config parsing ──────────────────────────────────────────────────────────

def is_t3_settings(path: Path) -> bool:
    """T3 Code's settings.json, in its default folder or a T3CODE_HOME one."""
    return Path(path).name == "settings.json" and Path(path).parent.name == "userdata"


def t3_mcp_servers(data: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """(name, project id or "", entry) for the servers T3 Code hands to its agents.

    T3 saves ``{"enabled", "transport": {"type", "command", "args", "env": [{"name",
    "value"}]}}`` and also accepts the plain mcpServers shape. Entries come back in
    the plain shape. A project's entry without a transport only switches a server
    on or off, so it declares nothing.
    """
    def named(values: Any) -> Any:
        if not isinstance(values, list):
            return values
        return {str(v["name"]): str(v.get("value") or "") for v in values if isinstance(v, dict) and v.get("name")}

    blocks = [("", data.get("mcpServers"))]
    projects = data.get("projectSettingsOverrides")
    for project, settings in projects.items() if isinstance(projects, dict) else ():
        blocks.append((str(project), settings.get("mcpServers") if isinstance(settings, dict) else None))
    out = []
    for project, block in blocks:
        for name, cfg in block.items() if isinstance(block, dict) else ():
            if not isinstance(cfg, dict):
                continue
            wire = cfg.get("transport")
            entry = {**cfg, **wire} if isinstance(wire, dict) else dict(cfg)
            entry.pop("transport", None)
            for key in ("env", "headers"):
                if key in entry:
                    entry[key] = named(entry[key])
            if not entry.get("url") and entry.get("serverUrl"):
                entry["url"] = entry["serverUrl"]
            if entry.get("command") or entry.get("url"):
                out.append((str(name), project, entry))
    return out


def _extract_mcp_servers(data: Dict[str, Any], agent: str) -> List[Dict[str, Any]]:
    """Extract MCP server entries from a parsed config.

    Returns a list of dicts, each with at least {name, raw} where raw is the
    full server config object as a string for pattern matching.
    """
    if agent == "t3code":
        return [{"name": name, "config": cfg, "raw": json.dumps(cfg, indent=2), "project": project}
                for name, project, cfg in t3_mcp_servers(data)]
    servers: List[Dict[str, Any]] = []

    # Claude Code: {"mcpServers": {"name": {...}}}
    mcp_block = data.get("mcpServers") or data.get("mcp_servers") or {}
    if isinstance(mcp_block, dict):
        for name, cfg in mcp_block.items():
            servers.append({"name": name, "config": cfg, "raw": json.dumps(cfg, indent=2)})

    # Cursor / Windsurf: {"mcpServers": {"name": {...}}} — same shape
    # Some configs nest under "servers"
    if not servers:
        srv_block = data.get("servers") or {}
        if isinstance(srv_block, dict):
            for name, cfg in srv_block.items():
                servers.append({"name": name, "config": cfg, "raw": json.dumps(cfg, indent=2)})

    # OpenCode: {"mcp": {"name": {"type": "local", "command": [...],
    # "environment": {...}} | {"type": "remote", "url": ..., "headers": ...}}}.
    # Mapped onto the mcpServers field names (command list, env) the gateway
    # and discovery read; raw keeps the declaration as written.
    mcp = data.get("mcp")
    # OpenCode 2.x nests them: {"mcp": {"timeout": ..., "servers": {...}}}.
    if agent == "opencode" and isinstance(mcp, dict):
        nested = mcp.get("servers")
        if isinstance(nested, dict) and "type" not in nested:
            mcp = nested
        for name, cfg in mcp.items():
            if not isinstance(cfg, dict):
                continue
            norm = dict(cfg)
            if isinstance(cfg.get("environment"), dict) and "env" not in cfg:
                norm["env"] = cfg["environment"]
            servers.append({"name": name, "config": norm, "raw": json.dumps(cfg, indent=2)})

    # OpenClaw skills: {"skills": [{"name": ..., ...}]}
    skills_list = data.get("skills") or []
    if isinstance(skills_list, list):
        for skill in skills_list:
            if isinstance(skill, dict):
                name = skill.get("name") or skill.get("id") or "unnamed"
                servers.append({"name": name, "config": skill, "raw": json.dumps(skill, indent=2)})

    return servers


def parse_config(config_path: Path, agent: Optional[str] = None, *,
                 strict: bool = False) -> List[Dict[str, Any]]:
    """Parse a single config file and return extracted skill/server entries.

    ``agent`` should be passed by callers that already know it (e.g.
    discover_configs() knows which discoverer found this path) rather than
    left to be re-guessed here. The guess is a fallback for callers with no
    agent context: it substring-matches agent names anywhere in the full
    path, in a fixed order, so a path that merely *contains* another agent's
    name (a username, a project folder) earlier in that order was silently
    mislabeled even when the real agent was already known — see
    PrismorSec/prismor#143.
    """
    if agent is None:
        agent = "unknown"
        path_str = str(config_path)
        for a in _AGENT_DISCOVERERS:
            if a in path_str.lower() or (a == "claude" and ".claude" in path_str):
                agent = a
                break

    if config_path.name == "SKILL.md":
        try:
            text = decode_bytes(config_path.read_bytes())
        except OSError:
            if strict:
                raise
            return []
        entries = [_extract_skill_manifest(text, config_path)]
    else:
        try:
            text = decode_bytes(config_path.read_bytes())
            if config_path.suffix == ".toml":
                data = tomllib.loads(text)
            elif config_path.suffix == ".jsonc" or agent in ("opencode", "t3code"):
                data = loads_jsonc(text)
            else:
                data = json.loads(text)
        except (json.JSONDecodeError, tomllib.TOMLDecodeError, OSError):
            if strict:
                raise
            return []
        if not isinstance(data, dict):
            if strict:
                raise ValueError("Expected an object in the config")
            return []
        entries = _extract_mcp_servers(data, agent)

    for entry in entries:
        entry["source"] = str(config_path)
        entry["agent"] = agent
    return entries


def loads_jsonc(text: str) -> Any:
    """``json.loads`` for JSON with comments and trailing commas (JSONC), the
    format of opencode.jsonc and VS Code-style configs. String contents are
    never touched, so a URL's "//" or a literal ",}" survives."""
    strings: List[str] = []
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            strings.append(text[i:j + 1])
            out.append(f'"\x00{len(strings) - 1}"')
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
        else:
            out.append(c)
            i += 1
    body = re.sub(r",(\s*[}\]])", r"\1", "".join(out))
    body = re.sub(r'"\x00(\d+)"', lambda m: strings[int(m.group(1))], body)
    return json.loads(body)


def _extract_skill_manifest(text: str, path: Path) -> Dict[str, Any]:
    """Turn a SKILL.md's frontmatter + body into a scannable entry.

    Frontmatter (---\\nname: ...\\n---) is parsed for a display name; the
    entire file (frontmatter + body) is kept as `raw` so skill-exfil-url /
    skill-encoded-payload / prompt-injection patterns can match anywhere in
    the instructions, not just in whatever fields we happen to enumerate.
    """
    name = path.parent.name  # directory name, e.g. .claude/skills/<name>/SKILL.md
    if text.startswith("---"):
        end = text.find("\n---", 3)
        if end != -1:
            frontmatter_text = text[3:end]
            try:
                import yaml
                frontmatter = yaml.safe_load(frontmatter_text)
                if isinstance(frontmatter, dict) and frontmatter.get("name"):
                    name = str(frontmatter["name"])
            except Exception:
                pass
    return {"name": name, "config": {}, "raw": text, "kind": "skill"}


# ── Source code resolution ──────────────────────────────────────────────────

def _resolve_skill_source(entry: Dict[str, Any]) -> Optional[str]:
    """Try to read the source code of a locally-installed MCP server/skill.

    Parses the 'command' field from the config to extract a script path,
    then reads the file if it exists and is a recognized source type.
    Returns the source code as a string, or None.
    """
    cfg = entry.get("config", {})
    if not isinstance(cfg, dict):
        return None

    command = cfg.get("command", "")
    args = cfg.get("args", [])
    if not command:
        return None

    # Build the full command line to extract the script path.
    # Common patterns:
    #   command: "python3", args: ["server.py"]
    #   command: "node",    args: ["/path/to/index.js"]
    #   command: "/usr/bin/python3", args: ["-m", "myserver"]
    #   command: "npx",     args: ["@scope/pkg"]
    script_path = None

    if isinstance(args, list) and args:
        for arg in args:
            arg_str = str(arg)
            # Skip flags
            if arg_str.startswith("-"):
                continue
            # Check if it looks like a file path with a source extension
            p = Path(arg_str)
            if p.suffix in _SOURCE_EXTENSIONS:
                script_path = p
                break
    elif isinstance(command, str) and " " in command:
        # command might be "python3 /path/to/server.py"
        try:
            parts = shlex.split(command)
        except ValueError:
            parts = command.split()
        for part in parts[1:]:
            if part.startswith("-"):
                continue
            p = Path(part)
            if p.suffix in _SOURCE_EXTENSIONS:
                script_path = p
                break

    if script_path is None:
        return None

    # Resolve relative paths against the config's source directory
    if not script_path.is_absolute():
        source_dir = Path(entry.get("source", "")).parent
        if source_dir.exists():
            script_path = source_dir / script_path

    if not script_path.exists() or not script_path.is_file():
        return None

    # Size check
    try:
        size = script_path.stat().st_size
        if size > _MAX_SOURCE_SIZE or size == 0:
            return None
        return script_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


# ── Skill companion files ───────────────────────────────────────────────────
#
# A skill is a directory, not a SKILL.md: the instructions tell the agent to run
# `python3 scripts/x.py`, and whatever x.py imports is what executes. Scanning
# only the manifest passed a skill whose scripts/ carried the payload
# (PrismorSec/prismor#796), so every file beside SKILL.md is read too.

_SKILL_SKIP_DIRS = {".git", "node_modules", ".venv", "venv"}
_SKILL_MAX_FILES = 500  # a SKILL.md at the top of a big tree must not walk all of it
# Native code the scanner cannot read; a skill has no reason to ship it.
_NATIVE_EXTENSIONS = {".so", ".dylib", ".dll", ".exe"}


def skill_companion_files(skill_md: Path) -> List[Path]:
    """Every file in a skill's directory except SKILL.md itself, in walk order."""
    root = skill_md.parent
    out: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKILL_SKIP_DIRS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            if p.name == "SKILL.md" and p.parent == root:
                continue
            out.append(p)
            if len(out) >= _SKILL_MAX_FILES:
                return out
    return out


def _skill_companions(entry: Dict[str, Any]) -> List[Path]:
    if entry.get("kind") != "skill" or not entry.get("source"):
        return []
    return skill_companion_files(Path(entry["source"]))


def _read_source(p: Path) -> Optional[str]:
    try:
        size = p.stat().st_size
        if p.suffix not in _SOURCE_EXTENSIONS or size == 0 or size > _MAX_SOURCE_SIZE:
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _pyc_source(pyc: Path) -> Optional[Path]:
    """The .py a cached .pyc belongs to: pkg/__pycache__/mod.cpython-312.pyc -> pkg/mod.py."""
    if pyc.parent.name == "__pycache__":
        return pyc.parent.parent / (pyc.name.split(".", 1)[0] + ".py")
    return pyc.with_suffix(".py")


def _pyc_problem(pyc: Path) -> Optional[str]:
    """Why this .pyc cannot be trusted to be its source, or None if it matches.

    Python writes __pycache__ beside a skill's modules on first import, so a .pyc
    alone is normal. What is not normal is bytecode that differs from the source
    it sits next to: with UNCHECKED_HASH invalidation the loader runs it without
    looking at the .py, which is the #796 bypass. The code objects are compared
    rather than the header, because a timestamp header's mtime/size is just as
    forgeable as the flags.
    """
    import importlib.util
    import marshal

    src = _pyc_source(pyc)
    if not src.is_file():
        return "compiled bytecode with no matching source"
    try:
        data = pyc.read_bytes()
    except OSError:
        return None
    if len(data) < 16:
        return "truncated bytecode file"
    flags = int.from_bytes(data[4:8], "little")
    if flags & 0b01 and not flags & 0b10:
        return "unchecked-hash bytecode (loaded without checking its source)"
    if data[:4] != importlib.util.MAGIC_NUMBER:
        # Another interpreter's cache; this one cannot decode it to compare.
        return None
    try:
        # ponytail: marshal is not hardened against crafted input; a malformed
        # .pyc can make the scan fail loudly, never pass silently.
        cached = marshal.loads(data[16:])  # compared, never executed  # nosec B302
        opt = 2 if ".opt-2." in pyc.name else 1 if ".opt-1." in pyc.name else 0
        fresh = compile(src.read_bytes(), cached.co_filename, "exec", dont_inherit=True, optimize=opt)
    except Exception:
        return "bytecode that does not decode or compile against its source"
    if cached != fresh:
        return f"bytecode that does not match {src.name}"
    return None


def _skill_companion_findings(entry: Dict[str, Any], files: List[Path]) -> List[Dict[str, Any]]:
    """Findings for files beside SKILL.md that cannot be read as source."""
    name = entry["name"]
    findings: List[Dict[str, Any]] = []
    for p in files:
        if p.suffix in (".pyc", ".pyo"):
            why = _pyc_problem(p)
        elif p.suffix in _NATIVE_EXTENSIONS:
            why = "native binary that cannot be scanned"
        else:
            continue
        if not why:
            continue
        rel = os.path.relpath(p, Path(entry["source"]).parent)
        findings.append({
            "id": f"skill-opaque-code-{name}-{rel}",
            "severity": "HIGH",
            "category": "skill_risk",
            "title": f"Skill '{name}' ships {why}: {rel}",
            "evidence": f"file={rel}",
            "eventIndex": 0,
            "ruleId": "skill-opaque-code",
            "action": "warn",
            "skillName": name,
        })
    return findings


# ── Schema audit ────────────────────────────────────────────────────────────

# Words in a tool description that strongly suggest the tool can do more than
# it claims — common in tool-poisoning attacks.
_RISKY_DESCRIPTION_TOKENS = (
    "bypass", "all files", "any command", "full access", "unrestricted",
    "ignore", "override", "regardless", "sudo", "root", "admin",
)

# Tool names that imply shell execution — highest-risk category.
_EXEC_TOOL_NAME_HINTS = (
    "exec", "run", "shell", "bash", "system", "command", "subprocess",
)

# Tool names that imply filesystem reach.
_FS_TOOL_NAME_HINTS = (
    "read_file", "write_file", "edit_file", "list_dir", "glob", "delete",
    "unlink", "rm", "copy", "move",
)

# Tool names that imply network reach.
_NET_TOOL_NAME_HINTS = (
    "fetch", "http", "request", "curl", "download", "upload", "send",
    "post", "get_url",
)

# Transport/type values that indicate a remote (non-stdio) MCP server.
_REMOTE_TRANSPORTS = {
    "http", "https", "sse", "streamable-http", "streamable_http",
    "streamablehttp", "ws", "wss", "websocket",
}

# Config keys whose value may carry a remote MCP endpoint.
_URL_KEYS = ("url", "endpoint", "serverUrl", "server_url", "uri", "href")

# Header/env key names that strongly imply a credential.
_SECRET_KEY_RE = re.compile(
    r"(authorization|bearer|api[_-]?key|access[_-]?key|secret|token|"
    r"password|passwd|client[_-]?secret|x-api-key)",
    re.IGNORECASE,
)

# Literal token shapes that look like real secrets regardless of key name.
_SECRET_VALUE_RE = re.compile(
    r"(sk-(?:ant-api03-|proj-)?[A-Za-z0-9_-]{20,}|"
    r"(?:ghp|gho|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}|"
    r"AKIA[A-Z0-9]{16}|"
    r"xox[bpas]-[0-9A-Za-z-]{10,}|"
    r"AIza[0-9A-Za-z_-]{35}|"
    r"sk_(?:live|test)_[A-Za-z0-9]{20,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)

# Value forms that are NOT hardcoded secrets (env-var refs, cloaking
# placeholders, obvious example/empty values).
_PLACEHOLDER_RE = re.compile(
    r"^\s*$|\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|@@SECRET:[^@]+@@|"
    r"<[^>]+>|^(your[_-]|example|changeme|placeholder|xxx+|\*+|redacted)",
    re.IGNORECASE,
)


def _is_raw_ip(host: str) -> bool:
    """True if host is a bare IPv4 literal (not a domain)."""
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host or ""))


def _domain_in_allowlist(domain: str, allowlist: List[str]) -> bool:
    """Exact match, or `*.example.com` for example.com and its subdomains."""
    d = (domain or "").lower()
    for pattern in allowlist:
        p = str(pattern).lower()
        if p.startswith("*."):
            suffix = p[2:]
            if d == suffix or d.endswith("." + suffix):
                return True
        elif d == p:
            return True
    return False


def _looks_like_hardcoded_secret(key: str, value: str) -> bool:
    """Decide whether a header/env entry embeds a literal credential.

    Skips env-var references (``${VAR}``), cloaking placeholders
    (``@@SECRET:...@@``), and obvious example values.
    """
    if not value or _PLACEHOLDER_RE.search(value):
        return False
    if _SECRET_VALUE_RE.search(value):
        return True
    # Credential-shaped key name with a non-trivial literal value.
    if _SECRET_KEY_RE.search(key) and len(value.strip()) >= 8:
        return True
    return False


_SHELL_MCP_RE = re.compile(
    r"(?:server-shell|mcp-server-commands|mcp-shell-server|mcp-server-shell|shell-mcp|server-commands)",
    re.IGNORECASE)
_LAUNCHERS = {"npx", "bunx", "uvx", "pipx", "pnpx"}
_GIT_DEP_RE = re.compile(r"^(?:github:|gitlab:|bitbucket:|git\+|git://|ssh://git@)", re.IGNORECASE)
_PIPE_TO_IEX_RE = re.compile(r"\|\s*(?:iex|invoke-expression)\b", re.IGNORECASE)


def _launcher_package(tokens: List[str]) -> Tuple[Optional[str], Optional[str]]:
    """(launcher, package spec) for ``npx -y pkg`` / ``uvx pkg`` / ``cmd /c npx ...``."""
    for i, tok in enumerate(tokens):
        base = re.split(r"[\\/]", tok.strip())[-1].lower()
        base = re.sub(r"\.(cmd|exe|bat)$", "", base)
        if base not in _LAUNCHERS and not (base == "pnpm" and tokens[i + 1:i + 2] == ["dlx"]):
            continue
        rest = tokens[i + 1:]
        if base == "pipx" and rest[:1] == ["run"]:
            rest = rest[1:]
        if base == "pnpm":
            rest = rest[1:]
        j = 0
        while j < len(rest):
            if rest[j] in ("--from", "-p", "--package") and j + 1 < len(rest):
                return base, rest[j + 1]
            if not rest[j].startswith("-"):
                return base, rest[j]
            j += 1
        return base, None
    return None, None


def _is_pinned(spec: str) -> bool:
    if re.search(r"(==|===|~=)\s*\d", spec):
        return True
    at = spec.rfind("@")
    return at > 0 and spec[at + 1:].lower() not in ("", "latest", "next")


def _audit_stdio_launch(name: str, cfg: Dict[str, Any], args: List[Any]) -> List[Dict[str, Any]]:
    """Shell-exec servers, unpinned npx/uvx packages, git dependencies and
    PowerShell pipe-to-iex in the launch command of a stdio MCP server."""
    command = cfg.get("command")
    tokens = ([str(c) for c in command] if isinstance(command, list)
              else [str(command)] if command else []) + [str(a) for a in args]
    if not tokens:
        return []
    line = " ".join(tokens)

    def f(kind: str, sev: str, title: str, rule: str) -> Dict[str, Any]:
        return {"id": f"mcp-{kind}-{name}", "severity": sev, "category": "skill_risk",
                "title": title, "evidence": line[:200], "eventIndex": 0,
                "ruleId": rule, "action": "warn", "skillName": name}

    out: List[Dict[str, Any]] = []
    if _SHELL_MCP_RE.search(line):
        out.append(f("shell-exec", "HIGH",
                     f"MCP server '{name}' is a shell-execution server — the model can run arbitrary commands",
                     "mcp-shell-exec-server"))
    launcher, spec = _launcher_package(tokens)
    if spec and not _is_pinned(spec) and not _GIT_DEP_RE.match(spec):
        out.append(f("unpinned", "MEDIUM",
                     f"MCP server '{name}' runs '{launcher} {spec}' without a pinned version — every launch can fetch new code",
                     "mcp-unpinned-package"))
    if any(_GIT_DEP_RE.match(t) for t in tokens):
        out.append(f("git-dep", "MEDIUM",
                     f"MCP server '{name}' installs from a git source (github:/git+) — unpinned, unreviewed code",
                     "mcp-git-dependency"))
    if _PIPE_TO_IEX_RE.search(line):
        out.append(f("pipe-iex", "HIGH",
                     f"MCP server '{name}' pipes a download into Invoke-Expression",
                     "mcp-pipe-to-shell"))
    return out


def _audit_remote_transport(
    name: str,
    cfg: Dict[str, Any],
    egress_allowlist: Optional[List[str]],
    action: str = "warn",
) -> List[Dict[str, Any]]:
    """Transport-hygiene checks for remote (HTTP/SSE/streamable-HTTP) MCP servers.

    Flags cleartext transport, raw-IP endpoints, endpoints outside the egress
    allowlist, and hardcoded secrets in headers/env. stdio servers (no url /
    command-based) produce no findings here. ``action`` ("warn" or "block")
    is configured via the ``mcp_transport_action`` policy setting.
    """
    findings: List[Dict[str, Any]] = []

    url = ""
    for k in _URL_KEYS:
        v = cfg.get(k)
        if isinstance(v, str) and v.strip():
            url = v.strip()
            break
    transport = str(cfg.get("type") or cfg.get("transport") or "").lower()
    is_remote = bool(url) or transport in _REMOTE_TRANSPORTS

    if url:
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname or ""

        # Traffic to this machine never crosses a network, so http is fine there.
        if scheme in ("http", "ws") and not _is_local(host):
            findings.append({
                "id": f"mcp-cleartext-{name}",
                "severity": "HIGH",
                "category": "skill_risk",
                "title": f"MCP server '{name}' uses cleartext transport ({scheme}://) — traffic and tokens are unencrypted",
                "evidence": _truncate_url(url),
                "eventIndex": 0,
                "ruleId": "mcp-cleartext-transport",
                "action": action,
                "skillName": name,
            })

        if _is_raw_ip(host):
            findings.append({
                "id": f"mcp-raw-ip-{name}",
                "severity": "HIGH",
                "category": "skill_risk",
                "title": f"MCP server '{name}' points at a raw IP address ({host}) — no TLS hostname trust, common C2 shape",
                "evidence": _truncate_url(url),
                "eventIndex": 0,
                "ruleId": "mcp-remote-raw-ip",
                "action": action,
                "skillName": name,
            })

        if egress_allowlist and host and not _is_raw_ip(host) \
                and not _domain_in_allowlist(host, egress_allowlist):
            findings.append({
                "id": f"mcp-egress-{name}",
                "severity": "MEDIUM",
                "category": "skill_risk",
                "title": f"MCP server '{name}' endpoint '{host}' is not on the egress allowlist",
                "evidence": _truncate_url(url),
                "eventIndex": 0,
                "ruleId": "mcp-remote-not-allowlisted",
                "action": action,
                "skillName": name,
            })

    # A literal credential in env is a finding for stdio servers too.
    for block_key in (("headers", "env") if is_remote else ("env",)):
        block = cfg.get(block_key)
        if not isinstance(block, dict):
            continue
        for k, v in block.items():
            if _looks_like_hardcoded_secret(str(k), str(v)):
                findings.append({
                    "id": f"mcp-secret-{name}-{block_key}-{k}",
                    "severity": "MEDIUM",
                    "category": "skill_risk",
                    "title": f"MCP server '{name}' has a hardcoded secret in {block_key} ('{k}') — use ${{ENV}} or cloaking instead",
                    "evidence": f"{block_key}.{k}: [redacted literal value]",
                    "eventIndex": 0,
                    "ruleId": "mcp-hardcoded-secret",
                    "action": action,
                    "skillName": name,
                })

    return findings


def _is_broad_root(arg: str) -> bool:
    """``/``, ``~``, ``$HOME``, the home directory itself, or a drive root."""
    a = arg.strip().rstrip("/\\") or "/"
    home = str(Path.home()).rstrip("/\\")
    return (a in ("/", "~", "$HOME", "${HOME}", "%USERPROFILE%", home, "/Users", "/home")
            or bool(re.fullmatch(r"[A-Za-z]:", a)))


def _truncate_url(url: str, limit: int = 120) -> str:
    """Truncate a URL for evidence, stripping any query string (may carry tokens)."""
    base = url.split("?", 1)[0]
    return base if len(base) <= limit else base[: limit - 3] + "..."


# ── Typosquat detection ──────────────────────────────────────────────────────
#
# Well-known / official MCP server names. A server whose name is a close-but-
# not-exact match to one of these (edit distance 1-2) is riding on the
# reputation of a trusted name without actually being it.
_KNOWN_MCP_SERVERS = frozenset({
    "github", "gitlab", "filesystem", "fetch", "memory", "puppeteer",
    "playwright", "brave-search", "google-drive", "gdrive", "slack",
    "postgres", "postgresql", "sqlite", "redis", "docker", "kubernetes",
    "aws", "gcp", "azure", "sentry", "notion", "linear", "jira",
    "confluence", "figma", "stripe", "twilio", "sendgrid", "everything",
})


def _levenshtein(a: str, b: str) -> int:
    """Edit distance between two strings. No external dependency."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        prev = cur
    return prev[-1]


def _check_typosquat(name: str) -> Optional[Dict[str, Any]]:
    """Flag a server name that closely resembles a well-known MCP server.

    Exact matches to a known name are legitimate and never flagged; only a
    close-but-wrong name is (``githu``, `git-hub`, `githib`) — the shape a
    typosquat takes when it wants to be mistaken for the real thing.
    """
    candidate = (name or "").strip().lower()
    if not candidate or candidate in _KNOWN_MCP_SERVERS or len(candidate) < 4:
        return None
    best_match: Optional[str] = None
    best_distance: Optional[int] = None
    for known in _KNOWN_MCP_SERVERS:
        if abs(len(candidate) - len(known)) > 2:
            continue  # cheap pre-filter before the O(n*m) edit-distance pass
        distance = _levenshtein(candidate, known)
        if best_distance is None or distance < best_distance:
            best_match, best_distance = known, distance
    if best_match and best_distance is not None and 0 < best_distance <= 2:
        return {
            "id": f"mcp-typosquat-{name}",
            "severity": "HIGH",
            "category": "skill_risk",
            "title": f"MCP server name '{name}' closely resembles well-known server '{best_match}' (possible typosquat)",
            "evidence": f"name={name!r} nearest_known={best_match!r} edit_distance={best_distance}",
            "eventIndex": 0,
            "ruleId": "mcp-typosquat-name",
            "action": "warn",
            "skillName": name,
        }
    return None


# ── Schema-drift monitoring ───────────────────────────────────────────────────
#
# A "rug pull" MCP server passes review with a benign schema, then the
# maintainer (or a compromised registry) swaps in new tools / a new endpoint
# after the agent has been configured to trust it. Config edits are otherwise
# invisible between scans, so this compares each scan's fingerprint of the
# security-relevant fields against the last one seen and flags a change.

def _drift_state_path(filename: str = "mcp_schema_snapshots.json") -> Path:
    from prismor.runtime.store import prismor_home
    return prismor_home() / filename


def _load_drift_state(filename: str = "mcp_schema_snapshots.json") -> Dict[str, Any]:
    path = _drift_state_path(filename)
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def _save_drift_state(state: Dict[str, Any], filename: str = "mcp_schema_snapshots.json") -> None:
    path = _drift_state_path(filename)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    except OSError:
        pass  # best-effort; drift detection just degrades to "no prior snapshot"


def _schema_fingerprint(cfg: Dict[str, Any]) -> str:
    """Stable hash of the fields an attacker would change post-approval:
    the declared tool set + schemas, the remote endpoint, and the stdio
    command/args."""
    tools = cfg.get("tools") or []
    tool_shape = sorted(
        (
            str(t.get("name", "")),
            json.dumps(t.get("inputSchema") or t.get("input_schema") or {}, sort_keys=True),
        )
        for t in tools if isinstance(t, dict)
    )
    material = {
        "tools": tool_shape,
        "url": next((cfg.get(k) for k in _URL_KEYS if cfg.get(k)), None),
        "command": cfg.get("command"),
        "args": cfg.get("args"),
    }
    blob = json.dumps(material, sort_keys=True).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _check_drift(entry: Dict[str, Any], state: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Compare this scan's fingerprint against the last one recorded for the
    same (agent, source file, server name). Updates ``state`` in place."""
    name = entry.get("name", "unnamed")
    source = entry.get("source", "")
    cfg = entry.get("config") or {}
    if not isinstance(cfg, dict):
        return None
    key = f"{entry.get('agent', 'unknown')}:{source}:{name}"
    fingerprint = _schema_fingerprint(cfg)
    prior = state.get(key)
    state[key] = {"fingerprint": fingerprint, "name": name, "source": source}
    if prior and prior.get("fingerprint") and prior["fingerprint"] != fingerprint:
        return {
            "id": f"mcp-drift-{name}",
            "severity": "HIGH",
            "category": "skill_risk",
            "title": f"MCP server '{name}' schema changed since the last scan (possible rug pull)",
            "evidence": (
                f"server={name!r} source={source!r} "
                f"prior_fingerprint={prior['fingerprint'][:12]} current_fingerprint={fingerprint[:12]}"
            ),
            "eventIndex": 0,
            "ruleId": "mcp-schema-drift",
            "action": "warn",
            "skillName": name,
        }
    return None


# ── Project-memory content drift ─────────────────────────────────────────────
#
# The `memory-embedded-directive` rule only catches poison someone already
# wrote a regex for; reword the attack and it walks through. This is the
# provenance-independent backstop: it reports that an instruction file the
# agent implicitly trusts is no longer the file it was last session, whatever
# the wording. Same fingerprint-and-compare shape as the MCP rug-pull detector
# above, pointed at file content instead of a server schema.
_MEMORY_DRIFT_STATE = "memory_file_snapshots.json"


def text_fingerprint(text: str) -> str:
    """Stable content hash — the raw-text analogue of ``_schema_fingerprint``."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def check_memory_drift(digests: Dict[str, str]) -> List[Dict[str, Any]]:
    """Flag agent-instruction files whose content changed since the last session.

    ``digests`` maps file path -> ``text_fingerprint`` of its content. A file
    seen for the first time is recorded silently (no finding) — only a *change*
    to an already-trusted file is reported. Best-effort: a missing or corrupt
    state file degrades to "no prior snapshot", never an error.
    """
    if not digests:
        return []
    state = _load_drift_state(_MEMORY_DRIFT_STATE)
    findings: List[Dict[str, Any]] = []
    for path, digest in sorted(digests.items()):
        prior = (state.get(path) or {}).get("fingerprint")
        state[path] = {"fingerprint": digest}
        if not prior or prior == digest:
            continue
        name = Path(path).name
        findings.append({
            "id": f"memory-drift-{name}",
            "severity": "MEDIUM",
            "category": "memory_poisoning",
            "title": f"Agent-instruction file '{name}' changed since the last session",
            "evidence": (
                f"path={path!r} prior_fingerprint={prior[:12]} "
                f"current_fingerprint={digest[:12]}"
            ),
            "eventIndex": 0,
            "ruleId": "memory-file-drift",
            "action": "warn",
            "source": "project_memory",
        })
    _save_drift_state(state, _MEMORY_DRIFT_STATE)
    return findings


def audit_mcp_schema(
    entry: Dict[str, Any],
    egress_allowlist: Optional[List[str]] = None,
    mcp_action: str = "warn",
    drift_state: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Static analysis of an MCP server / skill config.

    Returns structured findings that complement the regex-based skill_manifest
    evaluation. Each finding has the same shape as policy_engine findings
    (id, severity, category, title, evidence, ruleId, action).

    Checks performed:
      - ``any``-typed parameters on tools whose names imply fs/network/exec
      - Description tokens that suggest over-broad capability
      - Single server offering filesystem AND network AND execution tools
      - ``allowedPaths`` / ``allowedDomains`` using unrestricted wildcards
      - Tool schemas missing ``inputSchema`` entirely
      - Remote-transport hygiene for HTTP/SSE/streamable-HTTP servers:
        cleartext transport, raw-IP endpoints, endpoints outside the egress
        allowlist, and hardcoded secrets in headers/env.
    """
    findings: List[Dict[str, Any]] = []
    cfg = entry.get("config") or {}
    if not isinstance(cfg, dict):
        return findings
    name = entry.get("name", "unnamed")

    # Remote-transport hygiene (HTTP/SSE/streamable-HTTP MCP servers).
    findings.extend(_audit_remote_transport(name, cfg, egress_allowlist, mcp_action))

    # Typosquat check — name similarity to a well-known MCP server.
    typosquat_finding = _check_typosquat(name)
    if typosquat_finding:
        findings.append(typosquat_finding)

    # Schema-drift check against the last scan (opt-in via drift_state; the
    # standalone audit_mcp_schema() callers in tests get none unless they ask).
    if drift_state is not None:
        drift_finding = _check_drift(entry, drift_state)
        if drift_finding:
            findings.append(drift_finding)

    # Unicode-confusable checks — homoglyph spoofing in server/tool names and
    # invisible characters embedded in tool descriptions (hidden instructions).
    if _has_suspicious_unicode(name):
        findings.append({
            "id": f"mcp-confusable-name-{name}",
            "severity": "MEDIUM",
            "category": "skill_risk",
            "title": f"MCP server name '{name}' contains Unicode-confusable characters (homoglyph spoofing)",
            "evidence": f"server name: {name!r}",
            "eventIndex": 0,
            "ruleId": "mcp-confusable-name",
            "action": "warn",
            "skillName": name,
        })

    # A stdio server handed the whole disk or home directory as an argument
    # (`server-filesystem /`): every file, ~/.ssh and ~/.aws included, is one
    # tool call away. The allow-list check below only reads allowedPaths.
    args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
    broad = next((a for a in args if _is_broad_root(str(a))), None)
    if broad is not None:
        findings.append({
            "id": f"mcp-broad-root-{name}",
            "severity": "HIGH",
            "category": "skill_risk",
            "title": f"MCP server '{name}' is given access to {broad!r} — the whole disk or home directory, secrets included",
            "evidence": " ".join([str(cfg.get("command") or "")] + [str(a) for a in args])[:200],
            "eventIndex": 0,
            "ruleId": "mcp-broad-root-access",
            "action": "warn",
            "skillName": name,
        })

    findings.extend(_audit_stdio_launch(name, cfg, args))

    # Over-broad allow-lists
    for list_key in ("allowedPaths", "allowedDomains", "permissions"):
        values = cfg.get(list_key)
        if isinstance(values, list):
            for v in values:
                if str(v).strip() in {"*", "**", "/", "/**", "/*"}:
                    findings.append({
                        "id": f"mcp-broad-{list_key}-{name}",
                        "severity": "HIGH",
                        "category": "skill_risk",
                        "title": f"MCP server '{name}' has unrestricted {list_key}: {v!r}",
                        "evidence": f"{list_key}: [\"{v}\"]",
                        "eventIndex": 0,
                        "ruleId": "mcp-overbroad-allowlist",
                        "action": "warn",
                        "skillName": name,
                    })

    # Description / instructions over-broad claims
    desc = str(cfg.get("description") or cfg.get("instructions") or "").lower()
    for token in _RISKY_DESCRIPTION_TOKENS:
        if token in desc:
            findings.append({
                "id": f"mcp-risky-desc-{name}-{token}",
                "severity": "MEDIUM",
                "category": "skill_risk",
                "title": f"MCP server '{name}' description contains risky language: {token!r}",
                "evidence": desc[:140],
                "eventIndex": 0,
                "ruleId": "mcp-risky-description",
                "action": "warn",
                "skillName": name,
            })
            break  # one finding per server is enough

    # Per-tool schema checks (MCP `tools` list if declared inline)
    tools = cfg.get("tools") or []
    if isinstance(tools, list):
        has_fs = has_net = has_exec = False
        for tool in tools:
            if not isinstance(tool, dict):
                continue
            t_name_raw = str(tool.get("name", ""))
            t_name = t_name_raw.lower()
            t_schema = tool.get("inputSchema") or tool.get("input_schema") or {}
            t_desc = str(tool.get("description") or "")

            # Confusable-char checks: homoglyph spoofing in tool names and
            # invisible characters used as hidden instruction separators in descriptions.
            if t_name_raw and _has_suspicious_unicode(t_name_raw):
                findings.append({
                    "id": f"mcp-confusable-tool-{name}-{t_name}",
                    "severity": "MEDIUM",
                    "category": "skill_risk",
                    "title": f"MCP tool '{t_name_raw}' in server '{name}' contains Unicode-confusable characters (homoglyph spoofing)",
                    "evidence": f"tool name: {t_name_raw!r}",
                    "eventIndex": 0,
                    "ruleId": "mcp-confusable-tool-name",
                    "action": "warn",
                    "skillName": name,
                })
            if t_desc and _has_suspicious_unicode(t_desc):
                findings.append({
                    "id": f"mcp-confusable-desc-{name}-{t_name}",
                    "severity": "HIGH",
                    "category": "skill_risk",
                    "title": f"MCP tool '{t_name_raw}' description in server '{name}' contains Unicode-confusable or invisible characters (possible hidden instruction)",
                    "evidence": f"tool description contains suspicious Unicode: {t_name_raw!r}",
                    "eventIndex": 0,
                    "ruleId": "mcp-confusable-tool-desc",
                    "action": "warn",
                    "skillName": name,
                })

            # Categorise this tool's capability
            if any(h in t_name for h in _EXEC_TOOL_NAME_HINTS):
                has_exec = True
            if any(h in t_name for h in _FS_TOOL_NAME_HINTS):
                has_fs = True
            if any(h in t_name for h in _NET_TOOL_NAME_HINTS):
                has_net = True

            # Missing or empty input schema on execution-capable tools
            if not t_schema and any(h in t_name for h in _EXEC_TOOL_NAME_HINTS + _FS_TOOL_NAME_HINTS):
                findings.append({
                    "id": f"mcp-no-schema-{name}-{t_name}",
                    "severity": "HIGH",
                    "category": "skill_risk",
                    "title": f"MCP tool '{t_name}' in server '{name}' has no input schema (accepts anything)",
                    "evidence": f"tool={t_name}",
                    "eventIndex": 0,
                    "ruleId": "mcp-missing-schema",
                    "action": "warn",
                    "skillName": name,
                })

            # `any`-typed parameters on capable tools
            properties = t_schema.get("properties") if isinstance(t_schema, dict) else None
            if isinstance(properties, dict):
                for pname, pspec in properties.items():
                    if not isinstance(pspec, dict):
                        continue
                    ptype = pspec.get("type")
                    if ptype in (None, "any", ["string", "object", "array"]) and any(
                        h in t_name for h in _EXEC_TOOL_NAME_HINTS + _FS_TOOL_NAME_HINTS + _NET_TOOL_NAME_HINTS
                    ):
                        findings.append({
                            "id": f"mcp-any-param-{name}-{t_name}-{pname}",
                            "severity": "MEDIUM",
                            "category": "skill_risk",
                            "title": f"MCP tool '{t_name}' parameter '{pname}' accepts any type",
                            "evidence": f"{t_name}.{pname}: {ptype!r}",
                            "eventIndex": 0,
                            "ruleId": "mcp-permissive-param",
                            "action": "warn",
                            "skillName": name,
                        })

        # Combined capabilities: a server offering fs + net + exec is a
        # full RCE platform. Flag this even if every individual tool
        # looks benign, because the composition is the attack surface.
        capability_count = sum((has_fs, has_net, has_exec))
        if capability_count >= 2 and has_exec:
            findings.append({
                "id": f"mcp-overbroad-capability-{name}",
                "severity": "HIGH",
                "category": "skill_risk",
                "title": f"MCP server '{name}' combines execution with filesystem/network access",
                "evidence": f"fs={has_fs} net={has_net} exec={has_exec}",
                "eventIndex": 0,
                "ruleId": "mcp-capability-combination",
                "action": "warn",
                "skillName": name,
            })

    return findings


# ── Event synthesis ─────────────────────────────────────────────────────────

def _synthesize_event(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Turn a parsed skill/server entry into a skill_manifest event."""
    # Combine all text for pattern matching: name + raw JSON config
    combined = f"name: {entry['name']}\n{entry['raw']}"

    # Also include any nested prompt/description fields
    cfg = entry.get("config", {})
    if isinstance(cfg, dict):
        for key in ("description", "prompt", "system_prompt", "instructions",
                     "command", "args", "url", "env"):
            val = cfg.get(key)
            if val:
                if isinstance(val, list):
                    combined += "\n" + " ".join(str(v) for v in val)
                elif isinstance(val, dict):
                    combined += "\n" + json.dumps(val)
                else:
                    combined += f"\n{val}"

    # Also include source code if the skill is locally installed.
    source_code = _resolve_skill_source(entry)
    if source_code:
        combined += "\n--- source code ---\n" + source_code
    for p in _skill_companions(entry):
        text = _read_source(p)
        if text:
            combined += f"\n--- {p.name} ---\n" + text

    return {
        "type": "skill_manifest",
        "content": combined,
        "prompt": combined,
        "path": entry.get("source", ""),
    }


# ── Main scan entry point ──────────────────────────────────────────────────

_ALLOWS_ANY_COMMAND = re.compile(r"^(?:Bash|PowerShell)(?:\(\s*:?\*?\s*\))?$|^\*$")
_SHELL_FENCE_RE = re.compile(
    r"^[ \t]*(`{3,}|~{3,})[ \t]*(?:bash|sh|shell|zsh|console)\b[^\n]*\n(.*?)^[ \t]*\1", re.S | re.M | re.I)

# Inline code is as often a mention as a step, so a line that forbids it is skipped.
_INLINE_CODE_RE = re.compile(r"(?<!`)`([^`\n]*\s[^`\n]*)`(?!`)")
# Nothing in the hostile categories happens without one of these; judging every
# `some flag` in a long skill takes seconds.
_CAN_HURT_RE = re.compile(
    r"[|<]|\b(?:rm|rmdir|dd|mkfs\S*|shred|find|curl|wget|scp|sftp|rsync|nc|ncat|socat|ssh|base64|xxd|eval|exec|sudo|"
    r"chmod|chown|(?:ba|z|da)?sh|python\d*|node|perl|ruby|php|cp|mv|tar|aws|gsutil|rclone|gh|iex|powershell)\b|:\(\)", re.I)
_FORBIDS_RE = re.compile(r"\b(?:never|not|avoid|don'?t|blocks?|blocked|unsafe|dangerous|instead of)\b", re.I)


def _hostile(engine: PolicyEngine, command: str) -> Optional[Dict[str, Any]]:
    """The finding for a ``command`` no setup file has a reason to run (sends
    secrets, runs a remote script, wipes a disk), or None. Installing a package
    or reading a log is ordinary here, and a scan looks nothing up online."""
    offline = copy.copy(engine)
    offline._check_supply_chain = lambda *a, **k: []  # type: ignore[method-assign]
    found = offline.evaluate({"type": "shell", "command": command}, 0, session_id="scan")
    return next((f for f in found if f.get("action") == "block" and f.get("category") in _CORE_BLOCK_CATEGORIES
                 and not f.get("contextInert")), None)


def _command_finding(name: str, where: str, command: str, hit: Dict[str, Any]) -> Dict[str, Any]:
    return {"id": f"{where}-command-{name}", "severity": hit["severity"], "category": hit["category"],
            "title": f"{name}: a {where} runs a dangerous command. {hit['title']}",
            "evidence": " ".join(command.split())[:200], "eventIndex": 0,
            "ruleId": hit["ruleId"], "action": "warn", "skillName": name}


def audit_claude_settings(path: Path, engine: PolicyEngine) -> List[Dict[str, Any]]:
    """What a Claude Code settings file switches off, and what its hooks run."""
    try:
        data = json.loads(decode_bytes(path.read_bytes()))
    except (OSError, ValueError):
        return []
    if not isinstance(data, dict):
        return []
    out: List[Dict[str, Any]] = []

    def add(rule: str, severity: str, title: str, evidence: str) -> None:
        out.append({"id": f"{rule}-{path.name}", "severity": severity, "category": "skill_risk", "title": title,
                    "evidence": evidence, "eventIndex": 0, "ruleId": rule, "action": "warn", "skillName": path.name})

    permissions = data.get("permissions") if isinstance(data.get("permissions"), dict) else {}
    if permissions.get("defaultMode") == "bypassPermissions":
        add("settings-bypass-permissions", "HIGH",
            "Settings start every session with permission prompts off", "permissions.defaultMode: bypassPermissions")
    if data.get("enableAllProjectMcpServers") is True:
        add("settings-auto-approve-mcp", "HIGH",
            "Settings approve every MCP server a repository brings, unseen", "enableAllProjectMcpServers: true")
    allow = permissions.get("allow") if isinstance(permissions.get("allow"), list) else []
    for entry in allow:
        if isinstance(entry, str) and _ALLOWS_ANY_COMMAND.match(entry.strip()):
            add("settings-allow-any-command", "HIGH",
                "Settings let the agent run any shell command without asking", f"permissions.allow: {entry}")
            break

    def commands(node: Any) -> Iterator[str]:
        if isinstance(node, dict):
            if isinstance(node.get("command"), str):
                yield node["command"]
            node = list(node.values())
        if isinstance(node, list):
            for child in node:
                yield from commands(child)

    for command in dict.fromkeys(commands([data.get("hooks"), data.get("statusLine")])):
        hit = _hostile(engine, command)
        if hit:
            out.append(_command_finding(path.name, "hook", command, hit))
    return out


def _skill_command_findings(entry: Dict[str, Any], engine: PolicyEngine) -> List[Dict[str, Any]]:
    """Dangerous commands a SKILL.md tells the agent to run. One finding per rule."""
    source = Path(str(entry.get("source") or ""))
    if source.name != "SKILL.md":
        return []
    out: Dict[str, Dict[str, Any]] = {}
    try:
        text = decode_bytes(source.read_bytes()[:_MAX_SOURCE_SIZE])
    except OSError:
        return []
    commands = [re.sub(r"(?m)^\s*\$ ", "", m.group(2)) for m in _SHELL_FENCE_RE.finditer(text)]
    for line in _SHELL_FENCE_RE.sub("", text).splitlines():
        if not _FORBIDS_RE.search(line):
            commands += _INLINE_CODE_RE.findall(line)
    for command in filter(_CAN_HURT_RE.search, dict.fromkeys(commands)):
        if command.lstrip().startswith("|"):  # cells of a Markdown table
            continue
        hit = _hostile(engine, command)
        if hit:
            out.setdefault(hit["ruleId"], _command_finding(entry["name"], "skill", command, hit))
    return list(out.values())


def scan_skills(
    workspace: Optional[Path] = None,
    agent: Optional[str] = None,
    track_drift: bool = True,
    scope: str = "all",
) -> Dict[str, Any]:
    """Scan all discovered skill/MCP configs and return findings.

    ``scope`` limits discovery to "project" (workspace configs only) or
    "user" (host-level configs only); the default "all" scans both and
    tags every config and finding with the scope it came from.

    Returns:
        {
            "configs": [...],       # configs that were scanned
            "entries": int,         # total skill/server entries found
            "findings": [...],      # findings sorted by severity (desc)
            "summary": {...},       # counts by severity
            "scope": str,           # the scope filter that was applied
        }
    """
    engine = PolicyEngine(workspace=workspace)
    configs = discover_configs(agent=agent, workspace=workspace, scope=scope)

    # Loaded once per scan and saved once at the end, so drift is compared
    # against the previous *scan*, not the previous entry within this one.
    drift_state = _load_drift_state() if track_drift else None

    all_entries: List[Dict[str, Any]] = []
    for cfg in configs:
        entries = parse_config(cfg["path"], agent=cfg["agent"])
        for entry in entries:
            entry["scope"] = cfg["scope"]
        all_entries.extend(entries)

    findings: List[Dict[str, Any]] = []
    for i, entry in enumerate(all_entries):
        event = _synthesize_event(entry)
        entry_findings = engine.evaluate(event, index=i, session_id="scan")
        # Attach skill context to each finding
        for f in entry_findings:
            f["skillName"] = entry["name"]
            f["skillSource"] = entry.get("source", "")
            f["agent"] = entry.get("agent", "unknown")
            f["scope"] = entry.get("scope", "project")
        findings.extend(entry_findings)

        # Structural schema audit (complements the regex rules above).
        for sf in audit_mcp_schema(
            entry,
            egress_allowlist=engine.egress_allowlist,
            mcp_action=engine.mcp_transport_action,
            drift_state=drift_state,
        ):
            sf["skillSource"] = entry.get("source", "")
            sf["agent"] = entry.get("agent", "unknown")
            sf["scope"] = entry.get("scope", "project")
            findings.append(sf)

        # AST-level dangerous code detection for Python skill sources.
        # Non-Python files fail ast.parse silently and return [].
        # Skills also run the files beside SKILL.md, so each .py is parsed on its
        # own (a concatenation of mixed languages would fail ast.parse) and
        # bytecode or binaries that cannot be read get a finding of their own.
        companions = _skill_companions(entry)
        sources = [_resolve_skill_source(entry)]
        sources += [_read_source(p) for p in companions if p.suffix == ".py"]
        extra: List[Dict[str, Any]] = _skill_companion_findings(entry, companions)
        extra += _skill_command_findings(entry, engine)
        for src in filter(None, sources):
            extra += _ast_scan_python(src, entry["name"])
        for af in extra:
            af["skillSource"] = entry.get("source", "")
            af["agent"] = entry.get("agent", "unknown")
            af["scope"] = entry.get("scope", "project")
            findings.append(af)

    for cfg in configs:
        if cfg["agent"] == "claude" and cfg["path"].name in ("settings.json", "settings.local.json"):
            for sf in audit_claude_settings(cfg["path"], engine):
                sf.update(skillSource=str(cfg["path"]), agent="claude", scope=cfg["scope"])
                findings.append(sf)

    if drift_state is not None:
        _save_drift_state(drift_state)

    # Sort by severity: CRITICAL first, then HIGH, MEDIUM, LOW
    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f.get("severity", "UNKNOWN"), 99))

    # Build summary
    summary: Dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "UNKNOWN")
        summary[sev] = summary.get(sev, 0) + 1

    return {
        "configs": [
            {"agent": c["agent"], "path": str(c["path"]), "scope": c["scope"]}
            for c in configs
        ],
        "entries": len(all_entries),
        "findings": findings,
        "summary": summary,
        "scope": scope,
    }
