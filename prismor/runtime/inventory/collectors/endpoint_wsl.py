"""WSL homes. Only running distros are listed, and only their files are read.

``wsl.exe`` refuses to run as LocalSystem, and the fleet scan runs from the
SYSTEM sync task, so there WSL is reported from what each user's
``prismor wsl-sync`` task last recorded (``~/.prismor/wsl.json``)."""
from __future__ import annotations

import json
from typing import Iterable

from prismor.runtime.inventory.collectors import endpoint_core, endpoint_jetbrains, ide_extensions
from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.homes import wsl_homes
from prismor.runtime.inventory.schema import InventoryRecord, diagnostic

SURFACE = "endpoint.wsl"

# wsl-sync statuses that need no attention.
_OK = ("healthy", "installed", "skipped")


def _recorded_coverage() -> Iterable[InventoryRecord]:
    """SYSTEM's view: each user's last ``wsl-sync`` pass."""
    from prismor.runtime import system_install
    try:
        homes = system_install.user_prismor_homes()
    except OSError:
        homes = []
    seen = False
    for home in homes:
        try:
            report = json.loads((home / "wsl.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        seen = True
        for d in report.get("distros") or []:
            status = str(d.get("status") or "unknown")
            if d.get("unhooked"):
                yield diagnostic(SURFACE, error_code="wsl_unhooked", surface="endpoint",
                                 name=str(d.get("distro") or ""),
                                 hint="no Prismor machine-wide hook in this WSL distro for: "
                                      + ", ".join(str(a) for a in d["unhooked"]))
            if status in _OK:
                continue
            yield diagnostic(SURFACE, error_code="wsl_" + status, surface="endpoint",
                             name=str(d.get("distro") or ""),
                             hint=str(d.get("detail") or "WSL distro not covered by Prismor"))
    if not seen:
        yield diagnostic(SURFACE, error_code="wsl_not_reported", surface="endpoint",
                         hint="wsl.exe does not run as LocalSystem, and no user's "
                              "`prismor wsl-sync` has recorded its WSL distros yet")


def collect(ctx: ScanContext) -> Iterable[InventoryRecord]:
    if ctx.os_name != "windows" and ctx.wsl_root is None:
        return []
    from prismor.runtime.wsl import ListingRefused
    try:
        homes = wsl_homes(ctx)
    except ListingRefused:
        yield from _recorded_coverage()
        return
    except OSError:
        yield diagnostic(SURFACE, error_code="permission", hint="could not list WSL distros", surface="endpoint")
        return
    if ctx.dry_run:
        yield diagnostic(SURFACE, error_code="dry_run",
                         hint="would list running WSL distros and read their home directories",
                         surface="endpoint")
        return
    for home in homes:
        try:
            yield from endpoint_jetbrains.scan_home(ctx, home, source=SURFACE)
            yield from ide_extensions.scan_home(ctx, home, source=SURFACE)
            yield from endpoint_core.mcp_on_home(ctx, home, source=SURFACE, include_workspace=False)
            yield from endpoint_core.credentials_on_home(ctx, home, include_process=False)
        except OSError:
            yield diagnostic(SURFACE, error_code="permission", hint="WSL home not readable",
                             surface="endpoint", name=home.wsl_distro or home.username)
