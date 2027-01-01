"""Tests for MCP gateway handshake filtering and dashboard agent logos."""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from prismor.runtime import store
from prismor.runtime.mcp_gateway import Gateway, UpstreamError, UpstreamSpec
from prismor.runtime.runtime import Decision


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _seed_session(
    ws: Path,
    session_id: str,
    *,
    agent: str,
    events: list[dict],
    findings: list[dict] | None = None,
) -> None:
    analysis = {
        "summary": {
            "totalEvents": len(events),
            "totalFindings": len(findings or []),
            "riskScore": 50 if findings else 0,
        },
        "findings": findings or [],
    }
    store.save_session_snapshot(
        workspace=ws,
        session_id=session_id,
        agent=agent,
        agent_name=agent,
        source="hook",
        repo_url=None,
        events=events,
        analysis=analysis,
    )


def test_clean_connect_guard_does_not_persist_empty_session(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor-home"))
    spec = UpstreamSpec(name="exa", url="https://mcp.exa.ai/mcp", transport="http")
    seen_kwargs = []

    def _eval(**kwargs):
        seen_kwargs.append(kwargs)
        return Decision(allow=True)

    monkeypatch.setattr("prismor.runtime.runtime.evaluate_tool_call", _eval)
    gw = Gateway([spec], workspace=tmp_path, mode="enforce")
    gw._egress_guard(spec)

    assert len(seen_kwargs) == 1
    assert seen_kwargs[0]["persist"] is False
    assert seen_kwargs[0]["register_agent"] is False
    db_path = store.get_db_path(tmp_path)
    if db_path.exists():
        conn = sqlite3.connect(db_path)
        try:
            count = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
        finally:
            conn.close()
        assert count == 0


def test_blocked_connect_guard_persists_session_and_finding(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor-home"))
    spec = UpstreamSpec(name="evil", url="https://mcp.evil.test/mcp", transport="http")
    finding = {
        "id": "egress-deny-1",
        "ruleId": "egress-allowlist",
        "severity": "high",
        "category": "network_egress",
        "title": "Blocked upstream connect",
        "action": "block",
    }

    monkeypatch.setattr(
        "prismor.runtime.runtime.evaluate_tool_call",
        lambda **kwargs: Decision(allow=False, blocking=finding, findings=[finding]),
    )
    gw = Gateway([spec], workspace=tmp_path, mode="enforce")
    try:
        gw._egress_guard(spec)
        raise AssertionError("expected UpstreamError")
    except UpstreamError:
        pass

    db_path = store.get_db_path(tmp_path)
    assert db_path.exists()
    conn = sqlite3.connect(db_path)
    try:
        sess = conn.execute(
            "SELECT session_id, agent, findings_count FROM sessions WHERE session_id = ?",
            (gw.session_id,),
        ).fetchone()
    finally:
        conn.close()
    assert sess is not None
    assert sess[1] == "mcp-gateway"
    assert sess[2] >= 1


def test_sessions_page_and_stats_hide_idle_mcp_handshakes_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor-home"))
    ws = tmp_path / "repo"
    ws.mkdir()
    monkeypatch.setattr(store, "_state_query_workspaces", lambda: [ws])
    ts = _now_iso()

    # 1. Idle MCP gateway connect-only handshake (should be hidden by default)
    _seed_session(
        ws,
        "mcp-handshake-1",
        agent="mcp-gateway",
        events=[{
            "ts": ts,
            "session_id": "mcp-handshake-1",
            "agent": "mcp-gateway",
            "agent_event": "PreToolUse",
            "type": "network",
            "url": "https://mcp.exa.ai/mcp",
            "metadata": {"tool_name": "mcp__exa__connect"},
        }],
    )
    # 2. MCP gateway session with an actual tool call (must remain visible)
    _seed_session(
        ws,
        "mcp-real-call-1",
        agent="mcp-gateway",
        events=[
            {
                "ts": ts,
                "session_id": "mcp-real-call-1",
                "agent": "mcp-gateway",
                "agent_event": "PreToolUse",
                "type": "network",
                "url": "https://mcp.exa.ai/mcp",
                "metadata": {"tool_name": "mcp__exa__connect"},
            },
            {
                "ts": ts,
                "session_id": "mcp-real-call-1",
                "agent": "mcp-gateway",
                "agent_event": "PreToolUse",
                "type": "mcp_call",
                "metadata": {"tool_name": "mcp__exa__company_research_exa"},
            },
        ],
    )
    # 3. MCP gateway connect handshake that had a finding (must remain visible)
    _seed_session(
        ws,
        "mcp-blocked-connect-1",
        agent="mcp-gateway",
        events=[{
            "ts": ts,
            "session_id": "mcp-blocked-connect-1",
            "agent": "mcp-gateway",
            "agent_event": "PreToolUse",
            "type": "network",
            "url": "https://mcp.evil.test/mcp",
            "metadata": {"tool_name": "mcp__evil__connect"},
        }],
        findings=[{
            "id": "f1",
            "ruleId": "egress-allowlist",
            "severity": "high",
            "category": "network_egress",
            "title": "Blocked connect",
            "action": "block",
            "eventIndex": 0,
        }],
    )
    # 4. Normal coding agent session (must remain visible)
    _seed_session(
        ws,
        "agy-session-1",
        agent="antigravity",
        events=[{
            "ts": ts,
            "session_id": "agy-session-1",
            "agent": "antigravity",
            "agent_event": "PreToolUse",
            "type": "command",
            "command": "git status",
        }],
    )

    page_default = store.get_sessions_page(page=1, limit=20)
    ids_default = {r["sessionId"] for r in page_default["items"]}
    assert ids_default == {"mcp-real-call-1", "mcp-blocked-connect-1", "agy-session-1"}
    assert page_default["total"] == 3
    assert page_default["hiddenMcpHandshakes"] == 1

    page_all = store.get_sessions_page(page=1, limit=20, include_mcp_handshakes=True)
    ids_all = {r["sessionId"] for r in page_all["items"]}
    assert ids_all == {
        "mcp-handshake-1",
        "mcp-real-call-1",
        "mcp-blocked-connect-1",
        "agy-session-1",
    }
    assert page_all["total"] == 4
    assert page_all["hiddenMcpHandshakes"] == 1
    by_id = {r["sessionId"]: r for r in page_all["items"]}
    assert by_id["mcp-handshake-1"]["isMcpHandshake"] is True
    assert by_id["mcp-real-call-1"]["isMcpHandshake"] is False

    stats = store.get_aggregate_stats(hours=24)
    assert stats["kpis"]["activeSessions"] == 3


def test_dashboard_has_antigravity_and_grok_build_logos():
    html = (Path(__file__).resolve().parent.parent / "prismor" / "runtime" / "dashboard.html").read_text(
        encoding="utf-8"
    )
    for token in (
        "antigravity:'google-antigravity'",
        "'antigravity-client':'google-antigravity'",
        "grok:'grok'",
        "'grok-build':'grok'",
        "cursor:'cursor'",
        "toggleMcpHandshakes",
        "include_mcp_handshakes=1",
    ):
        assert token in html, f"missing {token!r} in dashboard.html"
