"""Agents hosted in AWS: Bedrock Agents, and Bedrock AgentCore runtimes and harnesses.

Read-only and opt-in. It runs the AWS CLI with whatever credentials the caller
already has, so Prismor stores and sees no AWS secret. It is configured in
``inventory.yaml``::

    cloud:
      aws:
        regions: [us-east-1, eu-west-1]

Only the listed regions are read, and nothing runs when the section is absent.
Calls: ``bedrock-agent list-agents``, ``bedrock-agentcore-control
list-agent-runtimes`` and ``list-harnesses``. The AWS CLI v2 pages list calls
itself. A CLI too old for ``list-harnesses`` yields one ``unsupported`` diagnostic.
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


#: (CLI service, operation, response key, kind, IAM permission). Harnesses are
#: AgentCore's configured agents, which AWS offers in place of Bedrock Agents
#: (closed to new accounts since 2026-07-30). They run inside AgentCore Runtime;
#: whether one is also returned as a runtime has not been seen on a real account.
_LISTS = (
    ("bedrock-agent", "list-agents", "agentSummaries", "bedrock-agent", "bedrock:ListAgents"),
    ("bedrock-agentcore-control", "list-agent-runtimes", "agentRuntimes", "agentcore-runtime",
     "bedrock-agentcore:ListAgentRuntimes"),
    ("bedrock-agentcore-control", "list-harnesses", "harnesses", "agentcore-harness",
     "bedrock-agentcore:ListHarnesses"),
)

#: kind -> response fields for (id, name, status, arn, version).
_FIELDS = {
    "bedrock-agent": ("agentId", "agentName", "agentStatus", "", ""),
    "agentcore-runtime": ("agentRuntimeId", "agentRuntimeName", "status", "agentRuntimeArn", "agentRuntimeVersion"),
    "agentcore-harness": ("harnessId", "harnessName", "status", "arn", "harnessVersion"),
}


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
        if "invalid choice" in err:  # a CLI older than the operation
            return None, "unsupported"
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
    too_old = set()
    for region in regions:
        for service, operation, key, kind, permission in _LISTS:
            if operation in too_old:
                continue
            data, error = _aws(ctx, service, operation, "--region", region)
            if error == "unsupported":
                too_old.add(operation)  # same CLI for every region: say it once
                yield diagnostic(SURFACE, error_code=error, surface="cloud", name=kind,
                                 hint=f"this AWS CLI has no {operation}; upgrade it to list {kind}")
                continue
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
    ident, name, status, arn, version = (str(item.get(f) or "") if f else "" for f in _FIELDS[kind])
    service, operation = next((s, o) for s, o, _key, k, _perm in _LISTS if k == kind)
    attrs: Dict[str, Any] = {
        "platform": "aws",
        "service": kind,
        "region": region,
        "status": status,
        "resource_id": ident,
        "description": str(item.get("description") or "")[:200],
    }
    if arn:
        attrs["arn"] = arn
    if kind == "bedrock-agent":
        # A Bedrock agent with no guardrail attached has nothing filtering its input or output.
        attrs["no_guardrail"] = not item.get("guardrailConfiguration")
    return InventoryRecord(
        kind="cloud_agent",
        surface="cloud",
        source=SURFACE,
        product=kind,
        vendor="AWS",
        name=name or ident,
        version=version or None,
        entity_key=f"cloud:aws:{account or '-'}:{region}:{kind}:{ident}",
        username="",
        location=Location(account=account, region=region, os=ctx.os_name, scope="cloud"),
        # Prismor hooks cannot be installed into a managed cloud agent.
        governance=Governance(managed=False, governed_by="none", coverable=False),
        attributes=attrs,
        evidence=[{"type": "api", "ref": f"aws {service} {operation} --region {region}"}],
    )
