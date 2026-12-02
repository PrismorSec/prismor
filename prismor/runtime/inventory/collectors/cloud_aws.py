"""Agents hosted in AWS: Bedrock Agents and Bedrock AgentCore runtimes.

Read-only and opt-in. It runs the AWS CLI with whatever credentials the caller
already has, so Prismor stores and sees no AWS secret. It is configured in
``inventory.yaml``::

    cloud:
      aws:
        regions: [us-east-1, eu-west-1]

Only the listed regions are read, and nothing runs when the section is absent.
Calls: ``bedrock-agent list-agents`` and ``bedrock-agentcore-control
list-agent-runtimes`` (response keys checked against the botocore service
models: ``agentSummaries`` and ``agentRuntimes``). The AWS CLI v2 pages
list calls itself.
"""
from __future__ import annotations

import json
from typing import Any, Dict, Iterable, List, Optional

from prismor.runtime.inventory.context import ScanContext
from prismor.runtime.inventory.schema import Governance, InventoryRecord, Location, diagnostic

SURFACE = "cloud.aws"
REQUIRES = {"os": ["windows", "darwin", "linux"], "auth": "aws-cli", "extras": []}

#: Records kept per service and region.
_MAX_ITEMS = 2000

#: Lowercase fragments of AWS CLI errors that mean the login or its permissions,
#: including a role that wants an MFA code and a profile that does not exist.
_AUTH_HINTS = ("accessdenied", "unauthorized", "unrecognizedclient", "expiredtoken", "invalidclienttokenid",
               "security token", "credentials", "mfa code", "config profile", "sso session", "sso token")


def _aws(ctx: ScanContext, *args: str) -> "tuple[Optional[Dict[str, Any]], str]":
    """(parsed JSON, "") on success, (None, error_code) otherwise. Never the CLI's stderr."""
    try:
        done = ctx.run(["aws", *args, "--output", "json"], timeout=ctx.request_timeout)
    except FileNotFoundError:
        return None, "unavailable"
    except Exception:
        return None, "unavailable"
    if done.returncode != 0:
        err = (done.stderr or b"").decode("utf-8", "replace").lower()
        return None, "auth" if any(h in err for h in _AUTH_HINTS) else "unavailable"
    try:
        data = json.loads((done.stdout or b"").decode("utf-8", "replace") or "{}")
    except ValueError:
        return None, "malformed"
    return (data, "") if isinstance(data, dict) else (None, "malformed")


def _account(ctx: ScanContext) -> Optional[str]:
    data, _ = _aws(ctx, "sts", "get-caller-identity")
    account = (data or {}).get("Account")
    return str(account) if account else None


def collect(ctx: ScanContext) -> Iterable[InventoryRecord]:
    settings = ((ctx.settings or {}).get("cloud") or {}).get("aws") or {}
    regions: List[str] = [r for r in (settings.get("regions") or []) if isinstance(r, str) and r]
    if not regions:
        yield diagnostic(SURFACE, error_code="not_configured", surface="cloud",
                         hint="set cloud.aws.regions in inventory.yaml to read AWS-hosted agents")
        return
    if ctx.dry_run:
        yield diagnostic(SURFACE, error_code="dry_run", surface="cloud",
                         hint="would list Bedrock agents and AgentCore runtimes in " + ", ".join(regions))
        return
    account = _account(ctx)
    for region in regions:
        for service, operation, key, kind, permission in (
            ("bedrock-agent", "list-agents", "agentSummaries", "bedrock-agent", "bedrock:ListAgents"),
            ("bedrock-agentcore-control", "list-agent-runtimes", "agentRuntimes", "agentcore-runtime",
             "bedrock-agentcore:ListAgentRuntimes"),
        ):
            data, error = _aws(ctx, service, operation, "--region", region)
            if data is None:
                yield diagnostic(SURFACE, error_code=error, surface="cloud", name=f"{kind}:{region}",
                                 hint=(f"AWS refused the login; it must be valid and allow {permission}"
                                       if error == "auth" else f"could not list {kind} in {region}; AWS may not offer it there"))
                continue
            items = data.get(key) or []
            for item in items[:_MAX_ITEMS]:
                if isinstance(item, dict):
                    yield _record(ctx, kind, region, account, item)
            if len(items) > _MAX_ITEMS:
                yield diagnostic(SURFACE, error_code="truncated", surface="cloud", name=f"{kind}:{region}",
                                 hint=f"{len(items)} {kind} in {region}; only the first {_MAX_ITEMS} are listed")


def _record(ctx: ScanContext, kind: str, region: str, account: Optional[str], item: Dict[str, Any]) -> InventoryRecord:
    runtime = kind == "agentcore-runtime"
    ident = str(item.get("agentRuntimeId") if runtime else item.get("agentId") or "")
    name = str(item.get("agentRuntimeName") if runtime else item.get("agentName") or ident)
    attrs: Dict[str, Any] = {
        "platform": "aws",
        "service": kind,
        "region": region,
        "status": str(item.get("status") if runtime else item.get("agentStatus") or ""),
        "resource_id": ident,
        "description": str(item.get("description") or "")[:200],
    }
    if runtime:
        attrs["arn"] = str(item.get("agentRuntimeArn") or "")
        attrs["version"] = str(item.get("agentRuntimeVersion") or "")
    else:
        # A Bedrock agent with no guardrail attached has nothing filtering its input or output.
        attrs["no_guardrail"] = not item.get("guardrailConfiguration")
    return InventoryRecord(
        kind="cloud_agent",
        surface="cloud",
        source=SURFACE,
        product=kind,
        vendor="AWS",
        name=name,
        version=attrs.get("version") or None,
        entity_key=f"cloud:aws:{account or '-'}:{region}:{kind}:{ident}",
        username="",
        location=Location(account=account, region=region, os=ctx.os_name, scope="cloud"),
        # Prismor hooks cannot be installed into a managed cloud agent.
        governance=Governance(managed=False, governed_by="none", coverable=False),
        attributes=attrs,
        evidence=[{"type": "api", "ref": f"aws {'bedrock-agentcore-control list-agent-runtimes' if runtime else 'bedrock-agent list-agents'} --region {region}"}],
    )
