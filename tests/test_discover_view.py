"""The Discovery page's data: shape, escaping of untrusted names, and caching."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from prismor.runtime import discover, discover_view


@pytest.fixture()
def scan(monkeypatch, tmp_path):
    calls = {"build": 0}
    report = {
        "context": {"enrolled": False},
        "summary": {"coverage": 50, "agents_shadow": 1, "mcp_shadow": 0, "credentials_shadow": 0,
                    "sessions_on_disk": 10, "sessions_ungoverned": 2},
        "agents": [{"name": "Gemini CLI", "managed": False, "coverable": True, "mode": ""}],
        "mcp": [{"name": "gh", "agent": "cursor", "managed": False, "risk": "low", "is_gateway": False},
                {"name": "prismor", "agent": "x", "managed": True, "is_gateway": True}],
        "credentials": [{"provider": "openai", "location": "env", "managed": False}],
    }

    def build(ws, **kw):
        calls["build"] += 1
        assert kw.get("blind_spots") is True
        return report

    monkeypatch.setattr(discover, "build_report", build)
    monkeypatch.setattr(discover, "live_agents", lambda ws: [
        discover.LiveAgentRecord(id="gemini", name="Gemini CLI", processes=2, managed=False)])
    monkeypatch.setattr(discover, "container_agents", lambda: [
        discover.ContainerAgentRecord(container="dev", image="acme/aider", agent="aider")])
    monkeypatch.setattr(discover_view, "_surface_rows", lambda ws, name: [{"name": f"<{name}>"}])
    discover_view._cache.clear()
    return calls, tmp_path


def test_payload_carries_the_report_the_live_agents_and_the_inventory(scan):
    _, ws = scan
    p = discover_view.discovery_payload(ws, fresh=True, now=100.0)
    assert p["summary"]["sessions_ungoverned"] == 2
    assert [m["name"] for m in p["mcp"]] == ["gh"]                 # the gateway is not an inventory item
    assert p["live"] == [{"id": "gemini", "name": "Gemini CLI", "processes": 2,
                          "managed": False, "coverable": True, "shadow": True}]
    assert p["containers"] == [{"container": "dev", "image": "acme/aider", "agent": "aider"}]
    assert p["apps"] == [{"name": "<apps>"}] and p["extensions"] == [{"name": "<browser>"}]
    assert "value" not in str(p["credentials"])                    # provider and place only


def test_a_scan_is_reused_briefly_and_fresh_forces_a_new_one(scan):
    calls, ws = scan
    discover_view.discovery_payload(ws, now=100.0)
    discover_view.discovery_payload(ws, now=100.0 + discover_view.CACHE_SECONDS - 1)
    assert calls["build"] == 1
    discover_view.discovery_payload(ws, now=100.0 + discover_view.CACHE_SECONDS + 1)
    assert calls["build"] == 2
    discover_view.discovery_payload(ws, fresh=True, now=101.0)
    assert calls["build"] == 3


def test_a_failed_scan_is_not_an_empty_one(monkeypatch, tmp_path):
    from prismor.runtime.inventory import runner
    from prismor.runtime.inventory.schema import diagnostic
    monkeypatch.setattr(runner, "run", lambda names, ctx: [])
    assert discover_view._surface_rows(tmp_path, "apps") == []
    monkeypatch.setattr(runner, "run", lambda names, ctx: [diagnostic("x", error_code="permission", hint="h")])
    assert discover_view._surface_rows(tmp_path, "apps") is None
    def boom(names, ctx):
        raise RuntimeError
    monkeypatch.setattr(runner, "run", boom)
    assert discover_view._surface_rows(tmp_path, "apps") is None


def test_the_page_escapes_every_name_it_prints():
    """Extension and app names come from files an extension author controls."""
    from pathlib import Path
    html = (Path(discover_view.__file__).parent / "dashboard.html").read_text(encoding="utf-8")
    body = html[html.index("function renderDiscovery"):html.index("// ── Docs: browse")]
    for field in ("a.name", "m.name", "m.agent", "r.name", "r.version", "r.detail", "r.kind",
                  "c.agent", "c.container", "c.image"):
        assert f"safe({field}" in body or f"safe({field})" in body, field
    assert "innerHTML = " in body and "${" not in body            # no template-literal interpolation


def test_mode_is_what_happens_to_a_call_not_the_hooks_flag(scan, monkeypatch):
    """An enrolled computer blocks even with an observe hook."""
    from prismor.runtime.enterprise import identity

    _, ws = scan
    discover.build_report(ws, blind_spots=True)["agents"].append(
        {"id": "claude", "name": "Claude Code", "managed": True, "mode": "observe"})
    shown = lambda: {a["name"]: a["mode"] for a in discover_view.discovery_payload(ws, fresh=True)["agents"]}  # noqa: E731
    monkeypatch.setenv("PRISMOR_HOME", str(ws / "home"))
    monkeypatch.setattr(identity, "is_enrolled", lambda: False)
    assert shown() == {"Gemini CLI": "", "Claude Code": "observe"}
    monkeypatch.setattr(identity, "is_enrolled", lambda: True)
    assert shown() == {"Gemini CLI": "", "Claude Code": "enforce"}
