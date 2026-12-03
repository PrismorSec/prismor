"""AI browser extensions in Chromium-family profiles (Chrome, Edge, Brave, Arc, Chromium).

An extension is reported when its id is in ``catalog/browser_extensions.yaml``,
or when its manifest reaches a known AI chat site through ``host_permissions``,
``permissions`` or a content script. The second path is a heuristic and the
record says so (``confidence: heuristic``, ``unknown_publisher: true``).

Only the manifest is read, plus the default-locale messages file to resolve a
``__MSG_name__`` title. No page, cookie, history or extension storage is opened.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from prismor.runtime.inventory import catalog
from prismor.runtime.inventory.collectors import mcp_files
from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.homes import Home, local_homes
from prismor.runtime.inventory.schema import Governance, InventoryRecord, Location, diagnostic

SURFACE = "endpoint.browser"
REQUIRES = {"os": ["windows", "darwin", "linux"], "auth": None, "extras": []}

#: (home-relative user-data directory, browser id). All three OS layouts are
#: listed so a fixture or a WSL home needs no OS switch.
_BROWSERS: Tuple[Tuple[str, str], ...] = (
    ("Library/Application Support/Google/Chrome", "chrome"),
    ("Library/Application Support/Microsoft Edge", "edge"),
    ("Library/Application Support/BraveSoftware/Brave-Browser", "brave"),
    ("Library/Application Support/Arc/User Data", "arc"),
    ("Library/Application Support/Chromium", "chromium"),
    (".config/google-chrome", "chrome"),
    (".config/microsoft-edge", "edge"),
    (".config/BraveSoftware/Brave-Browser", "brave"),
    (".config/chromium", "chromium"),
    ("AppData/Local/Google/Chrome/User Data", "chrome"),
    ("AppData/Local/Microsoft/Edge/User Data", "edge"),
    ("AppData/Local/BraveSoftware/Brave-Browser/User Data", "brave"),
)

#: Hosts that mark an extension as an AI assistant when its manifest reaches them.
AI_SITES = (
    "chatgpt.com", "chat.openai.com", "openai.com", "claude.ai", "anthropic.com",
    "gemini.google.com", "perplexity.ai", "copilot.microsoft.com", "grok.com",
    "deepseek.com", "poe.com",
)
#: Match patterns that mean "every site".
_EVERYWHERE = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}
#: Permissions worth recording; none of them is a finding by itself.
_NOTABLE = ("debugger", "nativeMessaging", "cookies", "webRequest", "scripting",
            "tabs", "history", "downloads", "clipboardRead", "management")

_MAX_MANIFEST = 2 * 1024 * 1024


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        if not path.is_file() or path.stat().st_size > _MAX_MANIFEST:
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _title(manifest: Dict[str, Any], version_dir: Path, fallback: str) -> str:
    name = str(manifest.get("name") or "")
    if not name.startswith("__MSG_"):
        return name or fallback
    key = name[len("__MSG_"):].rstrip("_")
    locale = str(manifest.get("default_locale") or "en")
    messages = _read_json(version_dir / "_locales" / locale / "messages.json") or {}
    for candidate in (key, key.lower()):
        entry = messages.get(candidate)
        if isinstance(entry, dict) and entry.get("message"):
            return str(entry["message"])[:80]
    return fallback


def _reach(manifest: Dict[str, Any]) -> List[str]:
    """Every match pattern the manifest asks page access to."""
    patterns: List[str] = []
    for key in ("host_permissions", "optional_host_permissions"):
        value = manifest.get(key)
        if isinstance(value, list):
            patterns += [p for p in value if isinstance(p, str)]
    for key in ("permissions", "optional_permissions"):
        value = manifest.get(key)
        if isinstance(value, list):
            patterns += [p for p in value if isinstance(p, str) and "://" in p or p == "<all_urls>"]
    for script in manifest.get("content_scripts") or []:
        if isinstance(script, dict) and isinstance(script.get("matches"), list):
            patterns += [p for p in script["matches"] if isinstance(p, str)]
    return patterns


def _connectable(manifest: Dict[str, Any]) -> List[str]:
    """Sites allowed to message the extension. A hint of what it is for, but no
    access to those pages, so it never counts towards ``all_urls``."""
    external = manifest.get("externally_connectable")
    matches = external.get("matches") if isinstance(external, dict) else None
    return [p for p in matches if isinstance(p, str)] if isinstance(matches, list) else []


def _names_site(pattern: str, site: str) -> bool:
    """Does a match pattern name this site or a subdomain? (``ngrok.com`` is not ``grok.com``.)"""
    host = pattern.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    return host == site or host.endswith("." + site)


def _version_key(path: Path) -> List[int]:
    """``1.0.109_0`` sorts after ``1.0.9_0``."""
    return [int(n) for n in re.findall(r"\d+", path.name)]


def _latest_version_dir(ext_dir: Path) -> Optional[Path]:
    try:
        versions = sorted((p for p in ext_dir.iterdir() if p.is_dir()), key=_version_key)
    except OSError:
        return None
    return versions[-1] if versions else None


def _profiles(root: Path) -> List[Path]:
    try:
        return sorted(p for p in root.iterdir()
                      if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile ")))
    except OSError:
        return []


def scan_home(ctx: ScanContext, home: Home, *, source: str = SURFACE) -> Iterable[InventoryRecord]:
    if ctx.dry_run:
        yield diagnostic(source, error_code="dry_run", hint="would read browser extension manifests",
                         surface="endpoint", name=home.username)
        return
    for relative, browser in _BROWSERS:
        root = home.path.joinpath(*relative.split("/"))
        try:
            if not root.is_dir():
                continue
        except OSError:
            continue
        for profile in _profiles(root):
            extensions = profile / "Extensions"
            try:
                ext_dirs = sorted(p for p in extensions.iterdir() if p.is_dir()) if extensions.is_dir() else []
            except OSError:
                yield diagnostic(source, error_code="permission", hint="browser profile not readable",
                                 surface="endpoint", name=browser)
                continue
            for ext_dir in ext_dirs[:2000]:
                version_dir = _latest_version_dir(ext_dir)
                manifest = _read_json(version_dir / "manifest.json") if version_dir else None
                if not manifest or version_dir is None:
                    continue
                ext_id = ext_dir.name
                entry = catalog.match_browser_extension(ext_id)
                patterns = _reach(manifest)
                ai_hosts = sorted({site for site in AI_SITES
                                   for p in patterns + _connectable(manifest) if _names_site(p, site)})
                if entry is None and not ai_hosts:
                    continue
                everywhere = any(p in _EVERYWHERE for p in patterns)
                perms = [p for p in (manifest.get("permissions") or []) if isinstance(p, str)]
                title = str((entry or {}).get("name") or _title(manifest, version_dir, ext_id))
                attrs: Dict[str, Any] = {
                    "browser": browser,
                    "profile": profile.name,
                    "extension_id": ext_id,
                    "ai_capability": (entry or {}).get("ai_capability") or "heuristic",
                    "confidence": catalog.confidence_of(entry),
                    "unknown_publisher": entry is None,
                    "ai_sites": ai_hosts,
                    "all_urls": everywhere,
                    "notable_permissions": [p for p in _NOTABLE if p in perms],
                    "permission_count": len(perms),
                }
                manifest_path = mcp_files.home_relative(version_dir / "manifest.json", home.path)
                yield InventoryRecord(
                    kind="browser_extension",
                    surface="endpoint",
                    source=source,
                    product=str((entry or {}).get("id") or ext_id),
                    vendor=str((entry or {}).get("vendor") or ""),
                    name=title,
                    version=str(manifest.get("version") or "") or None,
                    entity_key=f"ext:browser:{ext_id}",
                    username=home.username,
                    location=Location(path=manifest_path, os=home.os_name, scope="user"),
                    governance=Governance(managed=False, governed_by="none", coverable=False),
                    attributes=attrs,
                    evidence=[{"type": "file", "ref": manifest_path}],
                )


def collect(ctx: ScanContext) -> Iterable[InventoryRecord]:
    try:
        homes = local_homes(ctx)
    except OSError:
        yield diagnostic(SURFACE, error_code="permission", hint="could not list user profiles", surface="endpoint")
        return
    for home in homes:
        try:
            yield from scan_home(ctx, home)
        except OSError:
            yield diagnostic(SURFACE, error_code="permission", hint="browser profile not readable",
                             surface="endpoint", name=home.username)
