"""The Microsoft 365 agent catalog, through Microsoft Graph.

Read-only and opt-in. Calls ``GET https://graph.microsoft.com/v1.0/copilot/
admin/catalog/packages``: the agents the Microsoft 365 admin center lists,
Copilot Studio ones included. Needs ``CopilotPackages.Read.All`` (delegated or
application) and a Microsoft Agent 365 licence in the tenant. Microsoft offers
it in the global cloud only. Without a filter Graph returns only packages that
contain an agent. Configured in ``inventory.yaml``; the token stays in the
environment::

    cloud:
      m365:
        token_env: PRISMOR_GRAPH_TOKEN   # name of the env var, never the token
        tenant_id: 00000000-0000-0000-0000-000000000000   # optional

Written from Microsoft's reference (2026-11-13 revision). Run against one real
tenant without an Agent 365 licence (403), so no real record has been read.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Optional

from prismor.runtime.inventory.collectors.cloud_entra import read_graph
from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.schema import Governance, InventoryRecord, Location

SURFACE = "lowcode.m365"
REQUIRES = {"os": ["windows", "darwin", "linux"], "auth": "entra-token", "extras": []}

#: ``$top`` is not documented for this list, so the server picks the page size.
_FIRST = "https://graph.microsoft.com/v1.0/copilot/admin/catalog/packages"
_MAX_PAGES = 200


def collect(ctx: ScanContext) -> Iterable[InventoryRecord]:
    return read_graph(
        ctx, section="m365", source=SURFACE, surface="lowcode", first=_FIRST,
        what="Microsoft 365 agents", record=_record, max_pages=_MAX_PAGES,
        needs="CopilotPackages.Read.All, and the tenant a Microsoft Agent 365 licence",
    )


def _strings(value: Any) -> list:
    return [str(v) for v in value] if isinstance(value, list) else []


def _record(tenant: Optional[str], ctx: ScanContext, item: Dict[str, Any]) -> InventoryRecord:
    ident = str(item["id"])
    package_type = str(item.get("type") or "")
    # An agent built inside the tenant can name a person as its publisher, so the
    # publisher is kept only for Microsoft and store packages. Owners never are.
    publisher = str(item.get("publisher") or "") if package_type in ("microsoft", "external") else ""
    attrs = {
        "platform": str(item.get("platform") or ""),
        "resource_id": ident,
        "package_type": package_type,
        "element_types": _strings(item.get("elementTypes")),
        "supported_hosts": _strings(item.get("supportedHosts")),
        "is_blocked": item.get("isBlocked"),
        "available_to": str(item.get("availableTo") or ""),
        "deployed_to": str(item.get("deployedTo") or ""),
        "version": str(item.get("version") or ""),
        "modified_at": str(item.get("lastModifiedDateTime") or ""),
        "entra_app_id": str(item.get("appId") or ""),
        "entra_agent_id": str(item.get("agentIdentityId") or ""),
    }
    return InventoryRecord(
        kind="lowcode_agent",
        surface="lowcode",
        source=SURFACE,
        product="microsoft-365-agent",
        vendor=publisher[:120],
        name=str(item.get("displayName") or ident)[:120],
        entity_key=f"cloud:m365:{tenant or '-'}:{ident}",
        username="",
        location=Location(tenant_id=tenant, os=ctx.os_name, scope="cloud"),
        governance=Governance(managed=False, governed_by="none", coverable=False),
        attributes=attrs,
        evidence=[{"type": "api", "ref": "graph v1.0 copilot/admin/catalog/packages"}],
    )
