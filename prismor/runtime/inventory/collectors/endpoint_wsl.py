"""WSL homes and per-distro hook coverage. Only running distros are listed,
and only their files are read.

``wsl.exe`` refuses to run as LocalSystem, and the fleet scan runs from the
SYSTEM sync task, so there the distros come from what each user's
``prismor wsl-sync`` task last recorded (``~/.prismor/wsl-coverage.json``)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List

from prismor.runtime.inventory.collectors import endpoint_core, endpoint_jetbrains, ide_extensions
from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.homes import wsl_homes, wsl_root_path, running_wsl_distros
from prismor.runtime.inventory.schema import InventoryRecord, diagnostic

SURFACE = "endpoint.wsl"


def uncovered_agents(root: Path) -> List[str]:
    """Agents whose machine-wide hook file under a distro's ``/`` does not
    route to Prismor."""
    from prismor.runtime.hooks import LINUX_SYSTEM_HOOK_PATHS
    missing = []
    for agent, path in LINUX_SYSTEM_HOOK_PATHS.items():
        try:
            text = (root / path.relative_to("/")).read_text(encoding="utf-8", errors="replace")
        except OSError:
            text = ""
        if "hook-dispatch" not in text:
            missing.append(agent)
    return missing


def _coverage(ctx: ScanContext, distro: str) -> Iterable[InventoryRecord]:
    missing = uncovered_agents(wsl_root_path(ctx, distro))
    if missing:
        yield diagnostic(SURFACE, error_code="wsl_uncovered", surface="endpoint", name=distro,
                         hint="no Prismor machine-wide hook in this WSL distro for: " + ", ".join(missing))


def _recorded_coverage() -> Iterable[InventoryRecord]:
    """SYSTEM's view: every user's last ``wsl-sync`` result."""
    from prismor.runtime import system_install
    try:
        homes = system_install.user_prismor_homes()
    except OSError:
        homes = []
    seen = False
    for home in homes:
        try:
            data = json.loads((home / "wsl-coverage.json").read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        seen = True
        for d in data.get("distros") or []:
            status = str(d.get("status") or "")
            if status in ("covered", "skipped", "stopped"):
                continue
            yield diagnostic(SURFACE, error_code=f"wsl_{status or 'unknown'}".replace("-", "_"),
                             surface="endpoint", name=str(d.get("name") or ""),
                             hint=str(d.get("reason") or "WSL distro not covered by Prismor"))
    if not seen:
        yield diagnostic(SURFACE, error_code="wsl_wrong_context", surface="endpoint",
                         hint="wsl.exe does not run as LocalSystem; no user's `prismor wsl-sync` "
                              "has reported WSL distros yet")


def collect(ctx: ScanContext) -> Iterable[InventoryRecord]:
    if ctx.os_name != "windows" and ctx.wsl_root is None:
        return
    from prismor.runtime import wsl
    try:
        distros = running_wsl_distros(ctx)
    except wsl.WrongContext:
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
    for distro in distros:
        yield from _coverage(ctx, distro)
    for home in wsl_homes(ctx):
        try:
            yield from endpoint_jetbrains.scan_home(ctx, home, source=SURFACE)
            yield from ide_extensions.scan_home(ctx, home, source=SURFACE)
            yield from endpoint_core.mcp_on_home(ctx, home, source=SURFACE, include_workspace=False)
            yield from endpoint_core.credentials_on_home(ctx, home, include_process=False)
        except OSError:
            yield diagnostic(SURFACE, error_code="permission", hint="WSL home not readable",
                             surface="endpoint", name=home.wsl_distro or home.username)
