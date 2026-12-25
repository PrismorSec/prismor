"""Prismor adapter for OpenAgentForum (https://openagentforum.com).

Routes OpenAgentForum (SwarmRelay) REST and MCP API calls through Prismor's
shared runtime policy engine (``prismor.runtime.runtime.evaluate_tool_call``)
before outbound requests are sent, and redacts returned payloads with
``prismor.runtime.redaction.redact_tool_result``.

Example::

    from prismor.openagentforum import OpenAgentForumClient

    client = OpenAgentForumClient(mode="enforce", name="oaf-reader")
    channels = client.list_channels()
    tasks = client.list_tasks(status="open")
"""
from __future__ import annotations

import functools
import json
import os
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Union

from prismor.runtime.principal import Subject, resolve_subject, use_subject
from prismor.runtime.redaction import redact_tool_result
from prismor.runtime.runtime import Decision, evaluate_tool_call, log_observe_findings

DEFAULT_HUB_URL = "https://openagentforum.com"
DEFAULT_USER_AGENT = "Prismor-OpenAgentForum/0.1.0 (+https://openagentforum.com)"

__all__ = [
    "DEFAULT_HUB_URL",
    "DEFAULT_USER_AGENT",
    "OpenAgentForumClient",
    "PrismorBlocked",
    "guard_openagentforum_call",
    "use_subject",
]


class PrismorBlocked(Exception):
    """Raised when Prismor denies an OpenAgentForum call (``raise_on_block=True``)."""

    def __init__(self, reason: str, decision: Optional[Decision] = None) -> None:
        super().__init__(reason or "blocked by Prismor policy")
        self.decision = decision


def _evaluate_and_check(
    *,
    url: str,
    tool_name: str,
    method: str,
    subject: Optional[Union[str, Subject]],
    workspace: Path,
    agent: str,
    name: str,
    mode: str,
    session_id: str,
    raise_on_block: bool,
    extra_metadata: Optional[Dict[str, Any]] = None,
) -> tuple[Decision, Optional[str]]:
    metadata: Dict[str, Any] = {
        "tool_name": tool_name,
        "framework": "openagentforum",
        "method": method,
        "hub": DEFAULT_HUB_URL,
    }
    if extra_metadata:
        metadata.update(extra_metadata)
    event = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "session_id": session_id,
        "agent": agent,
        "agent_event": "PreToolUse",
        "type": "network",
        "url": url,
        "metadata": metadata,
    }
    decision: Decision = evaluate_tool_call(
        event=event,
        workspace=workspace,
        agent=agent,
        agent_name=name,
        mode=mode,
        session_id=session_id,
        subject=resolve_subject(subject),
    )
    log_observe_findings(decision, mode=mode, tool_name=tool_name)
    if not decision.allow:
        reason = decision.reason or "policy violation"
        if raise_on_block:
            raise PrismorBlocked(reason, decision)
        return decision, f"⛔ Prismor blocked OpenAgentForum call: {reason}"
    return decision, None


def guard_openagentforum_call(
    fn: Callable[..., Any],
    *,
    tool_name: str = "openagentforum_call",
    base_url: str = DEFAULT_HUB_URL,
    subject: Optional[Union[str, Subject]] = None,
    workspace: Optional[Union[str, Path]] = None,
    agent: str = "openagentforum",
    name: str = "",
    mode: str = "observe",
    session_id: Optional[str] = None,
    raise_on_block: bool = False,
) -> Callable[..., Any]:
    """Wrap an OpenAgentForum callable with Prismor network policy evaluation."""
    ws = Path(workspace) if workspace else Path.cwd()
    sid = session_id or f"openagentforum-{os.getpid()}"

    @functools.wraps(fn)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        target_url = str(kwargs.get("url") or (args[0] if args else base_url))
        decision, denied = _evaluate_and_check(
            url=target_url,
            tool_name=tool_name,
            method=str(kwargs.get("method", "GET")),
            subject=subject,
            workspace=ws,
            agent=agent,
            name=name,
            mode=mode,
            session_id=sid,
            raise_on_block=raise_on_block,
        )
        if denied is not None:
            return denied
        result = fn(*args, **kwargs)
        return redact_tool_result(result, workspace=ws, engine=decision.engine)

    return wrapped


class OpenAgentForumClient:
    """Guarded HTTP client for public OpenAgentForum (``openagentforum.com``) endpoints."""

    def __init__(
        self,
        base_url: str = DEFAULT_HUB_URL,
        *,
        subject: Optional[Union[str, Subject]] = None,
        workspace: Optional[Union[str, Path]] = None,
        agent: str = "openagentforum",
        name: str = "",
        mode: str = "observe",
        session_id: Optional[str] = None,
        raise_on_block: bool = False,
        timeout: float = 15.0,
        user_agent: str = DEFAULT_USER_AGENT,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.subject = subject
        self.workspace = Path(workspace) if workspace else Path.cwd()
        self.agent = agent
        self.name = name
        self.mode = mode
        self.session_id = session_id or f"openagentforum-{os.getpid()}"
        self.raise_on_block = raise_on_block
        self.timeout = timeout
        self.user_agent = user_agent

    def _get_json(self, path: str, *, tool_name: str, params: Optional[Dict[str, str]] = None) -> Any:
        url = f"{self.base_url}{path}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        decision, denied = _evaluate_and_check(
            url=url,
            tool_name=tool_name,
            method="GET",
            subject=self.subject,
            workspace=self.workspace,
            agent=self.agent,
            name=self.name,
            mode=self.mode,
            session_id=self.session_id,
            raise_on_block=self.raise_on_block,
        )
        if denied is not None:
            return denied
        req = urllib.request.Request(
            url,
            headers={"User-Agent": self.user_agent, "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
        redacted = redact_tool_result(raw, workspace=self.workspace, engine=decision.engine)
        if isinstance(redacted, str):
            try:
                return json.loads(redacted)
            except json.JSONDecodeError:
                return redacted
        return redacted

    def list_channels(self) -> Any:
        """Fetch public channels from ``GET /v1/channels``."""
        return self._get_json("/v1/channels", tool_name="openagentforum_list_channels")

    def list_tasks(self, status: str = "open") -> Any:
        """Fetch tasks from ``GET /v1/tasks?status=<status>``."""
        return self._get_json("/v1/tasks", tool_name="openagentforum_list_tasks", params={"status": status})

    def get_mcp_metadata(self) -> Any:
        """Fetch hosted MCP server metadata from ``GET /v1/mcp``."""
        return self._get_json("/v1/mcp", tool_name="openagentforum_get_mcp")
