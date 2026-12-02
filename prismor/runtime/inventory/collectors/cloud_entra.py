"""Microsoft Entra agent identities, through Microsoft Graph.

Read-only and opt-in. Calls ``GET https://graph.microsoft.com/beta/
servicePrincipals/microsoft.graph.agentIdentity`` (beta only at the time of
writing; permission ``AgentIdentity.Read.All``). Configured in
``inventory.yaml``; the token itself stays in the environment::

    cloud:
      entra:
        token_env: PRISMOR_ENTRA_TOKEN   # name of the env var, never the token
        tenant_id: 00000000-0000-0000-0000-000000000000   # optional

Prismor does not acquire the token. A 401 or 403 becomes one ``auth`` diagnostic.
Only ``graph.microsoft.com`` is followed when paging.
"""
from __future__ import annotations

import base64
import json
import os
from typing import Any, Dict, Iterable, Optional
from urllib.parse import urlsplit

from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.schema import Governance, InventoryRecord, Location, diagnostic

SURFACE = "identity.entra"
REQUIRES = {"os": ["windows", "darwin", "linux"], "auth": "entra-token", "extras": []}

_FIRST = "https://graph.microsoft.com/beta/servicePrincipals/microsoft.graph.agentIdentity?$top=100"
_MAX_PAGES = 20


def _tenant_from_token(token: str) -> Optional[str]:
    """The ``tid`` claim, unverified. Used only to label records, never to authorize."""
    try:
        payload = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (IndexError, ValueError):
        return None
    tid = claims.get("tid") if isinstance(claims, dict) else None
    return str(tid) if tid else None


def collect(ctx: ScanContext) -> Iterable[InventoryRecord]:
    settings = ((ctx.settings or {}).get("cloud") or {}).get("entra") or {}
    token_env = str(settings.get("token_env") or "")
    if not token_env:
        yield diagnostic(SURFACE, error_code="not_configured", surface="identity",
                         hint="set cloud.entra.token_env in inventory.yaml to read Entra agent identities")
        return
    if ctx.dry_run:
        yield diagnostic(SURFACE, error_code="dry_run", surface="identity",
                         hint="would list Entra agent identities through Microsoft Graph")
        return
    token = os.environ.get(token_env, "")
    if not token:
        yield diagnostic(SURFACE, error_code="auth", surface="identity",
                         hint=f"environment variable {token_env} is empty")
        return
    tenant = str(settings.get("tenant_id") or "") or _tenant_from_token(token)
    url: Optional[str] = _FIRST
    for _ in range(_MAX_PAGES):
        try:
            response = ctx.http("GET", url, headers={"Authorization": f"Bearer {token}",
                                                      "Accept": "application/json"},
                                timeout=ctx.request_timeout)
        except Exception:
            yield diagnostic(SURFACE, error_code="unavailable", surface="identity",
                             hint="Microsoft Graph did not answer")
            return
        if response.status in (401, 403):
            yield diagnostic(SURFACE, error_code="auth", surface="identity",
                             hint="Graph refused the token; it needs AgentIdentity.Read.All")
            return
        if response.status != 200:
            yield diagnostic(SURFACE, error_code="unavailable", surface="identity",
                             hint=f"Microsoft Graph answered {response.status}")
            return
        try:
            body = response.json()
        except ValueError:
            yield diagnostic(SURFACE, error_code="malformed", surface="identity",
                             hint="Graph response was not JSON")
            return
        for item in body.get("value") or []:
            if isinstance(item, dict) and item.get("id"):
                yield _record(ctx, tenant, item)
        url = body.get("@odata.nextLink")
        if not url:
            return
        if urlsplit(str(url)).hostname != "graph.microsoft.com":
            break
    yield diagnostic(SURFACE, error_code="truncated", surface="identity",
                     hint="more agent identities exist than were listed "
                          f"(stopped after {_MAX_PAGES} pages or at a link outside Microsoft Graph)")


def _record(ctx: ScanContext, tenant: Optional[str], item: Dict[str, Any]) -> InventoryRecord:
    ident = str(item["id"])
    attrs = {
        "platform": "entra",
        "resource_id": ident,
        "blueprint_id": str(item.get("agentIdentityBlueprintId") or ""),
        "instance_mode": str(item.get("instanceMode") or ""),
        "account_enabled": item.get("accountEnabled"),
        "created_by_app_id": str(item.get("createdByAppId") or ""),
        "created_at": str(item.get("createdDateTime") or ""),
        "lifecycle_state": str(item.get("lifecyclePolicyComplianceState") or ""),
    }
    return InventoryRecord(
        kind="agent_identity",
        surface="identity",
        source=SURFACE,
        product="entra-agent-id",
        vendor="Microsoft",
        name=str(item.get("displayName") or ident)[:120],
        entity_key=f"cloud:entra:{tenant or '-'}:{ident}",
        username="",
        location=Location(tenant_id=tenant, os=ctx.os_name, scope="cloud"),
        governance=Governance(managed=False, governed_by="none", coverable=False),
        attributes=attrs,
        evidence=[{"type": "api", "ref": "graph beta servicePrincipals/microsoft.graph.agentIdentity"}],
    )
