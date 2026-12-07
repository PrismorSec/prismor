"""Desktop AI applications installed on the machine (ChatGPT, Claude, Cursor, ...).

Matched by install path against ``catalog/desktop_apps.yaml``. Presence only: no
app is launched and no app data is read, apart from the version in a macOS
bundle's Info.plist.

``/Applications`` is host-wide, so it is read only on a live scan of this
machine. A fixture or fleet scan (``profiles_root`` set) reads each profile's own
install directories and never the scanner's ``/Applications``.
"""
from __future__ import annotations

import plistlib
from pathlib import Path
from typing import Iterable, Optional

from prismor.runtime.inventory import catalog
from prismor.runtime.inventory.collectors import mcp_files
from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.homes import Home, local_homes
from prismor.runtime.inventory.schema import Governance, InventoryRecord, Location, diagnostic

SURFACE = "endpoint.apps"
REQUIRES = {"os": ["windows", "darwin", "linux"], "auth": None, "extras": []}

_PLATFORMS = ("darwin", "windows")


def _bundle_version(app: Path) -> Optional[str]:
    plist = app / "Contents" / "Info.plist"
    try:
        if not plist.is_file() or plist.stat().st_size > 1024 * 1024:
            return None
        info = plistlib.loads(plist.read_bytes())
    except (OSError, ValueError, plistlib.InvalidFileException):
        return None
    version = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion")
    return str(version) if version else None


def _candidates(entry: dict, home: Home, system: bool):
    """(platform, path) pairs to test for one catalog entry."""
    for platform in _PLATFORMS:
        for raw in (entry.get("paths") or {}).get(platform) or []:
            if raw.startswith("/"):
                if system:
                    yield platform, Path(raw)
                # The same app bundle can sit in the user's own ~/Applications.
                yield platform, home.path / "Applications" / Path(raw).name
            else:
                yield platform, home.path.joinpath(*raw.split("/"))


def scan_home(ctx: ScanContext, home: Home, *, system: bool, source: str = SURFACE) -> Iterable[InventoryRecord]:
    if ctx.dry_run:
        yield diagnostic(source, error_code="dry_run", hint="would look for desktop AI app install paths",
                         surface="endpoint", name=home.username)
        return
    for entry in catalog.desktop_apps():
        seen = set()
        for platform, path in _candidates(entry, home, system):
            try:
                if not path.exists() or path in seen:
                    continue
            except OSError:
                continue
            seen.add(path)
            verified = platform in (entry.get("verified_on") or [])
            attrs = {
                "install_kind": "desktop",
                "platform": platform,
                "ai_capability": entry.get("ai_capability") or "",
                "path_verified": verified,
                "confidence": "catalog",
            }
            if entry.get("agent_id"):
                attrs["agent_id"] = entry["agent_id"]
            location_path = (mcp_files.home_relative(path, home.path)
                             if home.path in path.parents else str(path))
            yield InventoryRecord(
                kind="desktop_app",
                surface="endpoint",
                source=source,
                product=str(entry.get("id") or ""),
                vendor=str(entry.get("vendor") or ""),
                name=str(entry.get("name") or entry.get("id") or ""),
                version=_bundle_version(path) if platform == "darwin" else None,
                entity_key=f"app:{entry.get('id')}",
                username=home.username,
                location=Location(path=location_path, os=home.os_name, scope="machine" if str(path).startswith("/Applications") else "user"),
                # Whether a coding agent app is hooked is on its agent record.
                governance=Governance(managed=False, governed_by="none", coverable=False),
                attributes=attrs,
                evidence=[{"type": "file", "ref": location_path}],
            )


def collect(ctx: ScanContext) -> Iterable[InventoryRecord]:
    try:
        homes = local_homes(ctx)
    except OSError:
        yield diagnostic(SURFACE, error_code="permission", hint="could not list user profiles", surface="endpoint")
        return
    live = ctx.profiles_root is None
    for index, home in enumerate(homes):
        try:
            # The host's /Applications once, not once per profile.
            yield from scan_home(ctx, home, system=live and index == 0)
        except OSError:
            yield diagnostic(SURFACE, error_code="permission", hint="app install directory not readable",
                             surface="endpoint", name=home.username)
