"""Microsoft Entra agent identities, through Microsoft Graph.

Read-only and opt-in. Calls ``GET https://graph.microsoft.com/v1.0/
servicePrincipals/microsoft.graph.agentIdentity`` (permission
``AgentIdentity.Read.All``). Only agents with an Entra identity are listed; the
Microsoft 365 agent catalog is ``cloud_m365``. Configured in ``inventory.yaml``; the token itself stays in the environment::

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
from typing import Any, Callable, Dict, Iterable, Optional
from urllib.parse import urlsplit

from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.schema import Governance, InventoryRecord, Location, diagnostic

SURFACE = "identity.entra"
REQUIRES = {"os": ["windows", "darwin", "linux"], "auth": "entra-token", "extras": []}

_FIRST = "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$top=100"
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
    return read_graph(
        ctx, section="entra", source=SURFACE, surface="identity", first=_FIRST,
        what="Entra agent identities", needs="AgentIdentity.Read.All", record=_record, max_pages=_MAX_PAGES,
    )


def read_graph(
    ctx: ScanContext, *, section: str, source: str, surface: str, first: str,
    what: str, needs: str, record: Callable[[Optional[str], ScanContext, Dict[str, Any]], InventoryRecord],
    max_pages: int,
) -> Iterable[InventoryRecord]:
    """One paged Microsoft Graph list, with the token named by ``cloud.<section>.token_env``.

    Every failure is a single diagnostic that never carries the token or the
    response body.
    """
    def problem(error_code: str, hint: str) -> InventoryRecord:
        return diagnostic(source, error_code=error_code, surface=surface, hint=hint)

    settings = ((ctx.settings or {}).get("cloud") or {}).get(section) or {}
    token_env = str(settings.get("token_env") or "")
    if not token_env:
        yield problem("not_configured", f"set cloud.{section}.token_env in inventory.yaml to read {what}")
        return
    if ctx.dry_run:
        yield problem("dry_run", f"would list {what} through Microsoft Graph")
        return
    token = os.environ.get(token_env, "")
    if not token:
        yield problem("auth", f"environment variable {token_env} is empty")
        return
    tenant = str(settings.get("tenant_id") or "") or _tenant_from_token(token)
    url: str = first
    for _ in range(max_pages):
        try:
            response = ctx.http("GET", url, headers={"Authorization": f"Bearer {token}",
                                                      "Accept": "application/json"},
                                timeout=ctx.request_timeout)
        except Exception:
            yield problem("unavailable", "Microsoft Graph did not answer")
            return
        if response.status in (401, 403):
            yield problem("auth", f"Graph refused the token; it needs {needs}")
            return
        if response.status != 200:
            yield problem("unavailable", f"Microsoft Graph answered {response.status}")
            return
        try:
            body = response.json()
        except ValueError:
            body = None
        if not isinstance(body, dict):
            yield problem("malformed", "Graph response was not a JSON object")
            return
        for item in body.get("value") or []:
            if isinstance(item, dict) and item.get("id"):
                yield record(tenant, ctx, item)
        url = str(body.get("@odata.nextLink") or "")
        if not url:
            return
        link = urlsplit(url)
        if (link.scheme, link.hostname) != ("https", "graph.microsoft.com"):
            break
    yield problem("truncated", f"more {what} exist than were listed "
                  f"(stopped after {max_pages} pages or at a link outside Microsoft Graph)")


def _record(tenant: Optional[str], ctx: ScanContext, item: Dict[str, Any]) -> InventoryRecord:
    ident = str(item["id"])
    attrs = {
        "platform": "entra",
        "resource_id": ident,
        "id": ident,  # what correlate matches an agent's Entra identity on
        "blueprint_id": str(item.get("agentIdentityBlueprintId") or ""),
        "account_enabled": item.get("accountEnabled"),
        "created_by_app_id": str(item.get("createdByAppId") or ""),
        "created_at": str(item.get("createdDateTime") or ""),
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
        evidence=[{"type": "api", "ref": "graph v1.0 servicePrincipals/microsoft.graph.agentIdentity"}],
    )
