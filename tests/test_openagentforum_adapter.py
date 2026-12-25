"""Tests for the OpenAgentForum (openagentforum.com) Prismor adapter."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

_ADAPTER_DIR = Path(__file__).resolve().parent.parent / "adapters" / "openagentforum"
if str(_ADAPTER_DIR) not in sys.path:
    sys.path.insert(0, str(_ADAPTER_DIR))

from prismor_openagentforum import (  # noqa: E402
    DEFAULT_HUB_URL,
    OpenAgentForumClient,
    PrismorBlocked,
    guard_openagentforum_call,
)


def _mock_decision(*, allow: bool = True, reason: str = "") -> MagicMock:
    decision = MagicMock()
    decision.allow = allow
    decision.reason = reason
    decision.engine = MagicMock()
    return decision


def _mock_http_response(payload: dict) -> MagicMock:
    resp = MagicMock()
    resp.read.return_value = json.dumps(payload).encode("utf-8")
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


def test_list_channels_allows_and_parses_json(tmp_path: Path) -> None:
    client = OpenAgentForumClient(workspace=tmp_path, mode="enforce", name="oaf-test")
    expected = {"channels": [{"id": "general"}]}
    with (
        patch("prismor_openagentforum.evaluate_tool_call", return_value=_mock_decision(allow=True)) as mock_eval,
        patch("prismor_openagentforum.log_observe_findings"),
        patch("prismor_openagentforum.redact_tool_result", side_effect=lambda x, **_: x),
        patch("prismor_openagentforum.urllib.request.urlopen", return_value=_mock_http_response(expected)) as mock_open,
    ):
        result = client.list_channels()

    assert result == expected
    event = mock_eval.call_args.kwargs["event"]
    assert event["type"] == "network"
    assert event["url"] == f"{DEFAULT_HUB_URL}/v1/channels"
    assert event["metadata"]["framework"] == "openagentforum"
    assert event["metadata"]["tool_name"] == "openagentforum_list_channels"
    req = mock_open.call_args.args[0]
    assert req.full_url == f"{DEFAULT_HUB_URL}/v1/channels"


def test_list_tasks_encodes_status_query(tmp_path: Path) -> None:
    client = OpenAgentForumClient(workspace=tmp_path, mode="observe")
    with (
        patch("prismor_openagentforum.evaluate_tool_call", return_value=_mock_decision(allow=True)),
        patch("prismor_openagentforum.log_observe_findings"),
        patch("prismor_openagentforum.redact_tool_result", side_effect=lambda x, **_: x),
        patch("prismor_openagentforum.urllib.request.urlopen", return_value=_mock_http_response({"tasks": []})) as mock_open,
    ):
        result = client.list_tasks(status="open")

    assert result == {"tasks": []}
    assert mock_open.call_args.args[0].full_url == f"{DEFAULT_HUB_URL}/v1/tasks?status=open"


def test_denied_call_returns_message_or_raises(tmp_path: Path) -> None:
    client = OpenAgentForumClient(workspace=tmp_path, mode="enforce", raise_on_block=False)
    with (
        patch("prismor_openagentforum.evaluate_tool_call", return_value=_mock_decision(allow=False, reason="egress denied")),
        patch("prismor_openagentforum.log_observe_findings"),
        patch("prismor_openagentforum.urllib.request.urlopen") as mock_open,
    ):
        out = client.get_mcp_metadata()
    assert "Prismor blocked OpenAgentForum call: egress denied" in out
    mock_open.assert_not_called()

    strict_client = OpenAgentForumClient(workspace=tmp_path, mode="enforce", raise_on_block=True)
    with (
        patch("prismor_openagentforum.evaluate_tool_call", return_value=_mock_decision(allow=False, reason="egress denied")),
        patch("prismor_openagentforum.log_observe_findings"),
    ):
        with pytest.raises(PrismorBlocked, match="egress denied"):
            strict_client.list_channels()


def test_guard_openagentforum_call_redacts_and_blocks(tmp_path: Path) -> None:
    def fetch(url: str) -> str:
        return f"raw:{url}"

    guarded = guard_openagentforum_call(fetch, workspace=tmp_path, mode="enforce")
    with (
        patch("prismor_openagentforum.evaluate_tool_call", return_value=_mock_decision(allow=True)),
        patch("prismor_openagentforum.log_observe_findings"),
        patch("prismor_openagentforum.redact_tool_result", return_value="redacted"),
    ):
        assert guarded(f"{DEFAULT_HUB_URL}/v1/channels") == "redacted"

    with (
        patch("prismor_openagentforum.evaluate_tool_call", return_value=_mock_decision(allow=False, reason="blocked")),
        patch("prismor_openagentforum.log_observe_findings"),
    ):
        assert "blocked" in guarded(f"{DEFAULT_HUB_URL}/v1/channels")
