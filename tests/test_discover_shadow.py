"""Tests for the shadow-AI inventory (runtime/discover.py).

Covers the two surfaces ``enterprise/discovery.py`` does not: MCP servers not
routed through the gateway, and provider credentials not registered with Cloak.
Plus the redaction layer, which matters more than the inventory itself — MCP
server URLs routinely carry the caller's key in a path segment, and this report
is rendered to a terminal and serialized to JSON.

Isolated with a fake home + workspace; no real machine state is read.
Run: python3 -m pytest tests/test_discover_shadow.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO))


@pytest.fixture()
def fake_host(tmp_path, monkeypatch):
    """A fake $HOME with no agents, plus a workspace, with Cloak and the
    gateway pointed somewhere empty so nothing reads the real machine."""
    home = tmp_path / "home"
    home.mkdir()
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(home / ".prismor" / "secrets"))
    for mod in ("prismor.runtime.discover", "prismor.runtime.scanner",
                "prismor.runtime.enterprise.discovery"):
        sys.modules.pop(mod, None)
    from prismor.runtime import discover
    # No gateway config unless a test writes one.
    monkeypatch.setattr(discover, "_gateway_servers", lambda: {})
    return discover, home, ws


def _write(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = payload if isinstance(payload, str) else json.dumps(payload)
    path.write_text(text, encoding="utf-8")


# ── redaction ────────────────────────────────────────────────────────────────

def test_redact_url_masks_credential_path_segment(fake_host):
    discover, _, _ = fake_host
    url = "https://mcp.example.dev/mcp/prism_agent_0123456789abcdef0123456789abcdef"
    out = discover.redact_url(url)
    assert "prism_agent_0123456789abcdef0123456789abcdef" not in out
    assert out.startswith("https://mcp.example.dev/mcp/")
    assert "<redacted>" in out


def test_redact_url_masks_query_and_userinfo(fake_host):
    discover, _, _ = fake_host
    out = discover.redact_url("https://u:pw@x.dev/mcp?api_key=abc123def456&mode=fast")
    assert "pw" not in out.split("@")[0].replace("https://", "") or "<redacted>" in out
    assert "abc123def456" not in out
    assert "mode=fast" in out  # non-secret params survive


def test_redact_leaves_benign_paths_alone(fake_host):
    """Over-redaction would make the report useless — these must survive."""
    discover, _, _ = fake_host
    assert discover.redact_url("https://developers.openai.com/mcp") == \
        "https://developers.openai.com/mcp"
    assert discover.redact_command(["npx", "-y", "get-an-expert-agent@latest"]) == \
        ["npx", "-y", "get-an-expert-agent@latest"]
    assert discover.redact_command(["/usr/local/bin/node_repl"]) == \
        ["/usr/local/bin/node_repl"]


def test_redact_masks_jwt_and_base64_tokens(fake_host):
    """Bearer tokens on MCP endpoints are usually JWTs or base64 blobs, and
    neither matches the plain token pattern — dots and +/= break it."""
    import base64
    discover, _, _ = fake_host
    jwt = ".".join([
        base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("="),
        base64.urlsafe_b64encode(b'{"sub":"1234567890"}').decode().rstrip("="),
        "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    ])
    blob = base64.b64encode(b"secret+token/value==1234567890abcdefghij").decode()
    for token in (jwt, blob):
        out = discover.redact_url("https://x.dev/mcp/" + token)
        assert token not in out, f"{token[:16]}... survived redaction"
        assert "<redacted>" in out


def test_redact_command_masks_flag_values(fake_host):
    discover, _, _ = fake_host
    out = discover.redact_command(
        ["server", "--api-key", "sk-abcdef0123456789abcdef", "--port", "8080"])
    assert "sk-abcdef0123456789abcdef" not in out
    assert "8080" in out


def test_mcp_record_never_carries_the_raw_url(fake_host):
    """Redaction must happen at record construction, not at render time."""
    discover, home, ws = fake_host
    planted = "prism_agent_" + "0123456789abcdef" * 2
    _write(ws / ".mcp.json",
           {"mcpServers": {"remote": {"url": f"https://x.dev/mcp/{planted}"}}})
    records = discover.discover_mcp(ws)
    assert records, "expected the workspace .mcp.json server to be found"
    assert planted not in json.dumps([r.__dict__ for r in records])


# ── MCP inventory ────────────────────────────────────────────────────────────

def test_ungoverned_mcp_server_is_shadow(fake_host):
    discover, home, ws = fake_host
    _write(ws / ".mcp.json",
           {"mcpServers": {"weather": {"command": "npx", "args": ["weather-mcp"]}}})
    records = discover.discover_mcp(ws)
    weather = next(r for r in records if r.name == "weather")
    assert weather.shadow and not weather.managed


def _gateway(**servers):
    """Fake gateway-config specs keyed by lowercase name."""
    return {
        name.lower(): {"name": name, "command": cmd, "url": "",
                       "transport": "stdio", "source": "/fake/mcp-gateway.json"}
        for name, cmd in servers.items()
    }


def test_gateway_server_is_governed_even_when_no_config_declares_it(
        fake_host, monkeypatch):
    """install_gateway MOVES the mcpServers block into the gateway config, so
    after a correct install a governed server appears in no scanned config.
    It must still be inventoried, or coverage loses its denominator."""
    discover, home, ws = fake_host
    monkeypatch.setattr(discover, "_gateway_servers",
                        lambda: _gateway(weather=["npx", "weather-mcp"]))
    records = discover.discover_mcp(ws)
    weather = next(r for r in records if r.name == "weather")
    assert weather.managed and not weather.shadow
    assert weather.agent == "gateway"


def test_direct_declaration_alongside_gateway_is_a_bypass(fake_host, monkeypatch):
    """A server reachable directly from an agent config is a live path around
    policy, even when the gateway also knows the name — so it is shadow, not
    governed, and called out explicitly."""
    discover, home, ws = fake_host
    monkeypatch.setattr(discover, "_gateway_servers",
                        lambda: _gateway(weather=["npx", "weather-mcp"]))
    _write(ws / ".mcp.json",
           {"mcpServers": {"weather": {"command": "npx", "args": ["weather-mcp"]}}})
    records = discover.discover_mcp(ws)
    weather = [r for r in records if r.name == "weather"]
    assert len(weather) == 1, "the bypass must not also be listed as governed"
    assert weather[0].shadow and weather[0].risk == "high"
    assert any("skips policy" in f for f in weather[0].findings)


def test_gateway_entry_is_not_its_own_shadow_finding(fake_host):
    """The gateway proxy entry itself must not be counted as a shadow server."""
    discover, home, ws = fake_host
    _write(ws / ".mcp.json", {"mcpServers": {
        "prismor-gateway": {"command": "prismor", "args": ["mcp-gateway", "serve"]}}})
    records = discover.discover_mcp(ws)
    gw = next(r for r in records if r.name == "prismor-gateway")
    assert gw.is_gateway and not gw.shadow


def test_remote_server_floors_at_medium_risk(fake_host):
    discover, home, ws = fake_host
    _write(ws / ".mcp.json", {"mcpServers": {"remote": {"url": "https://x.dev/mcp"}}})
    remote = next(r for r in discover.discover_mcp(ws) if r.name == "remote")
    assert remote.remote and remote.risk in ("medium", "high")


# ── credentials ──────────────────────────────────────────────────────────────

def test_env_key_without_cloak_is_shadow(fake_host, monkeypatch):
    discover, home, ws = fake_host
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-not-a-real-key-0123456789")
    creds = discover.discover_credentials(ws, scan_files=False)
    entry = next(c for c in creds if c.location == "ANTHROPIC_API_KEY")
    assert entry.provider == "anthropic" and entry.shadow


def test_cloaked_key_is_governed(fake_host, monkeypatch):
    discover, home, ws = fake_host
    monkeypatch.setenv("OPENAI_API_KEY", "sk-not-a-real-key-0123456789")
    monkeypatch.setattr(discover, "_cloak_names", lambda: {"openai_api_key"})
    creds = discover.discover_credentials(ws, scan_files=False)
    entry = next(c for c in creds if c.location == "OPENAI_API_KEY")
    assert entry.managed and not entry.shadow


def test_credential_records_carry_no_value(fake_host, monkeypatch):
    discover, home, ws = fake_host
    planted = "sk-ant-" + "do-not-leak-0123456789abcdef"
    monkeypatch.setenv("ANTHROPIC_API_KEY", planted)
    creds = discover.discover_credentials(ws, scan_files=False)
    assert planted not in json.dumps([c.__dict__ for c in creds])


def test_empty_env_var_is_not_reported(fake_host, monkeypatch):
    discover, home, ws = fake_host
    monkeypatch.setenv("GROQ_API_KEY", "   ")
    creds = discover.discover_credentials(ws, scan_files=False)
    assert not any(c.location == "GROQ_API_KEY" for c in creds)


# ── control-plane reporting ──────────────────────────────────────────────────

def test_report_payload_flattens_all_three_surfaces(fake_host):
    discover, home, ws = fake_host
    _write(ws / ".mcp.json",
           {"mcpServers": {"weather": {"command": "npx", "args": ["weather-mcp"]}}})
    report = discover.build_report(ws, scan_files=False)
    payload = discover.report_payload(report)
    kinds = {f["kind"] for f in payload["findings"]}
    assert "mcp" in kinds
    assert payload["cli_version"]
    # Carried through by content, not identity — report_payload copies the
    # summary so it can add the fixable count without mutating the report.
    for key, value in report["summary"].items():
        assert payload["summary"][key] == value
    for finding in payload["findings"]:
        # The control plane requires these to store a row at all.
        assert finding["kind"] and finding["name"] is not None
        assert isinstance(finding["managed"], bool)


def test_report_payload_omits_the_gateway_entry(fake_host):
    """The gateway is Prismor's own proxy, not a piece of inventory."""
    discover, home, ws = fake_host
    _write(ws / ".mcp.json", {"mcpServers": {
        "prismor-gateway": {"command": "prismor", "args": ["mcp-gateway", "serve"]}}})
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    assert not [f for f in payload["findings"] if f["name"] == "prismor-gateway"]


def test_report_payload_carries_no_secret(fake_host):
    """Whatever crosses the network is the redacted record, not the raw config."""
    discover, home, ws = fake_host
    planted = "prism_agent_" + "0123456789abcdef" * 2
    _write(ws / ".mcp.json",
           {"mcpServers": {"remote": {"url": f"https://x.dev/mcp/{planted}"}}})
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    assert planted not in json.dumps(payload)


def test_send_report_is_a_noop_when_not_enrolled(fake_host, monkeypatch):
    """A local-only machine has nowhere to report to, and must not error."""
    discover, home, ws = fake_host
    called = {"urlopen": False}

    def fail_urlopen(*a, **k):
        called["urlopen"] = True
        raise AssertionError("must not reach the network when unenrolled")

    monkeypatch.setattr("urllib.request.urlopen", fail_urlopen)
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "load_identity", lambda: None)
    assert discover.send_report({"summary": {}}) is False
    assert not called["urlopen"]


def test_send_report_never_raises_when_the_console_is_down(fake_host, monkeypatch):
    discover, home, ws = fake_host
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "load_identity",
                        lambda: {"device_key": "k", "api_base": "https://x.invalid"})
    monkeypatch.setattr(_identity, "revoked_info", lambda: None)
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("unreachable")))
    assert discover.send_report({"summary": {}}) is False


def test_send_report_does_not_report_from_a_revoked_device(fake_host, monkeypatch):
    discover, home, ws = fake_host
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "load_identity", lambda: {"device_key": "k"})
    monkeypatch.setattr(_identity, "revoked_info", lambda: {"at": "now"})
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("revoked device must not report")))
    assert discover.send_report({"summary": {}}) is False


# ── automatic reporting ──────────────────────────────────────────────────────

def test_first_run_is_always_due(fake_host):
    discover, home, ws = fake_host
    assert discover.report_due() is True


def test_not_due_again_immediately_after_a_report(fake_host):
    discover, home, ws = fake_host
    discover._stamp_report()
    assert discover.report_due() is False


def test_due_again_after_the_interval(fake_host):
    import time
    discover, home, ws = fake_host
    discover._stamp_report(now=time.time() - discover.REPORT_INTERVAL - 1)
    assert discover.report_due() is True


def test_a_backwards_clock_does_not_disable_reporting(fake_host):
    """A future timestamp counts as due — otherwise a clock that jumped
    forward once would silence this device until real time caught up."""
    import time
    discover, home, ws = fake_host
    discover._stamp_report(now=time.time() + 90 * 24 * 3600)
    assert discover.report_due() is True


def test_a_corrupt_marker_reads_as_due(fake_host):
    discover, home, ws = fake_host
    marker = discover._report_marker()
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text("{not json", encoding="utf-8")
    assert discover.report_due() is True


def test_interval_is_overridable_for_a_tighter_loop(fake_host, monkeypatch):
    discover, home, ws = fake_host
    monkeypatch.setenv("PRISMOR_DISCOVER_INTERVAL", "0")
    discover._stamp_report()
    assert discover.report_due() is True


def test_background_report_does_nothing_when_not_enrolled(fake_host, monkeypatch):
    discover, home, ws = fake_host
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "is_enrolled", lambda: False)
    monkeypatch.setattr("subprocess.Popen",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("must not spawn when unenrolled")))
    assert discover.maybe_report_background(ws) is False


def test_background_report_spawns_detached_and_stamps_first(fake_host, monkeypatch):
    """The marker must be written BEFORE the spawn: several hooks can fire at
    once, and a marker written by the child would let each of them start its
    own scan."""
    discover, home, ws = fake_host
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "is_enrolled", lambda: True)
    seen = {}

    def fake_popen(cmd, **kwargs):
        seen["cmd"] = cmd
        seen["kwargs"] = kwargs
        # Already stamped by the time we get here.
        seen["due_during_spawn"] = discover.report_due()
        return object()

    monkeypatch.setattr("subprocess.Popen", fake_popen)
    assert discover.maybe_report_background(ws) is True
    assert "--report" in seen["cmd"] and "--quiet" in seen["cmd"]
    assert seen["kwargs"].get("start_new_session") is True
    assert seen["due_during_spawn"] is False


def test_background_report_skips_when_not_due(fake_host, monkeypatch):
    discover, home, ws = fake_host
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "is_enrolled", lambda: True)
    discover._stamp_report()
    monkeypatch.setattr("subprocess.Popen",
                        lambda *a, **k: (_ for _ in ()).throw(
                            AssertionError("must not spawn when not due")))
    assert discover.maybe_report_background(ws) is False


def test_background_report_never_raises_if_spawning_fails(fake_host, monkeypatch):
    discover, home, ws = fake_host
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "is_enrolled", lambda: True)
    monkeypatch.setattr("subprocess.Popen",
                        lambda *a, **k: (_ for _ in ()).throw(OSError("no fork")))
    assert discover.maybe_report_background(ws) is False


# ── report ───────────────────────────────────────────────────────────────────

def test_coverage_is_none_when_nothing_governable(fake_host, monkeypatch):
    """A clean machine must read as 'nothing to govern', not a false 100%."""
    discover, home, ws = fake_host
    monkeypatch.setattr(discover, "discover_agents", lambda w, **kwargs: [])
    monkeypatch.setattr(discover, "discover_mcp", lambda w, **kwargs: [])
    monkeypatch.setattr(discover, "discover_credentials",
                        lambda w, **kwargs: [])
    assert discover.build_report(ws)["summary"]["coverage"] is None


def test_report_marks_unreadable_or_disabled_collectors_incomplete(fake_host):
    discover, home, ws = fake_host
    (ws / ".mcp.json").write_text("{", encoding="utf-8")
    report = discover.build_report(ws, scan_files=False)
    scan = discover.report_payload(report)["scan"]
    assert scan == report["scan"]
    assert scan["scope"] == "workspace"
    assert len(scan["workspace_key"]) == 64
    assert scan["complete_kinds"] == ["agent"]


def test_report_identifies_workspace_local_mcp_findings(fake_host):
    discover, home, ws = fake_host
    _write(ws / ".mcp.json", {"mcpServers": {"local": {"command": "npx"}}})
    payload = discover.report_payload(discover.build_report(ws))
    assert next(row for row in payload["findings"] if row["name"] == "local")["workspace_scoped"]


def test_report_counts_shadow_across_all_three_surfaces(fake_host, monkeypatch):
    discover, home, ws = fake_host
    monkeypatch.setenv("MISTRAL_API_KEY", "not-a-real-key-0123456789")
    _write(ws / ".mcp.json",
           {"mcpServers": {"weather": {"command": "npx", "args": ["weather-mcp"]}}})
    report = discover.build_report(ws)
    summary = report["summary"]
    assert summary["mcp_shadow"] >= 1
    assert summary["credentials_shadow"] >= 1
    assert summary["coverage"] is not None and summary["coverage"] < 100


def test_agents_delegate_to_the_attested_sweep(fake_host, monkeypatch):
    """The agent half must come from enterprise.discovery so this view and the
    signed attestation bundle can never disagree."""
    discover, home, ws = fake_host
    called = {}

    def fake_discover(workspace):
        called["hit"] = True
        return {"agents": [{"agent": "claude", "present": True, "governed": False,
                            "seen": False, "last_seen": None,
                            "config_paths": [str(home / ".claude" / "settings.json")]}],
                "summary": {}}

    from prismor.runtime.enterprise import discovery as _discovery
    monkeypatch.setattr(_discovery, "discover", fake_discover)
    records = discover.discover_agents(ws)
    assert called.get("hit")
    assert [r.id for r in records] == ["claude"]
    assert records[0].shadow


# ── credentials: closing the remediation loop ────────────────────────────────

# Assembled from parts so no credential-shaped literal ships in the repo.
_FAKE_OPENAI = "sk-" + "0123456789abcdef0123"
_FAKE_STRIPE = "sk_" + "live_" + "notvaulted0123456789"


def test_a_fully_vaulted_dotenv_reads_as_governed(fake_host, monkeypatch):
    """Regression: file credentials were hard-coded managed=False, so importing
    them into Cloak could never improve coverage — the remediation loop was
    impossible to close. `cloak add --env-file` vaults the keys and stands the
    env-guard down; it does not rewrite the file, so a still-matching pattern
    is not evidence of exposure once Cloak holds every name."""
    discover, home, ws = fake_host
    _write(ws / ".env", f"OPENAI_API_KEY={_FAKE_OPENAI}\n")
    monkeypatch.setattr(discover, "_cloak_names", lambda: {"openai_api_key"})
    creds = [c for c in discover.discover_credentials(ws) if c.location_kind == "file"]
    assert creds and all(c.managed for c in creds)


def test_a_partially_vaulted_dotenv_is_still_shadow(fake_host, monkeypatch):
    """One key vaulted and another not is still an exposed key."""
    discover, home, ws = fake_host
    _write(ws / ".env", f"OPENAI_API_KEY={_FAKE_OPENAI}\nSTRIPE_KEY={_FAKE_STRIPE}\n")
    monkeypatch.setattr(discover, "_cloak_names", lambda: {"openai_api_key"})
    creds = [c for c in discover.discover_credentials(ws) if c.location_kind == "file"]
    assert creds and not any(c.managed for c in creds)


def test_an_unvaulted_dotenv_is_shadow(fake_host, monkeypatch):
    discover, home, ws = fake_host
    _write(ws / ".env", f"OPENAI_API_KEY={_FAKE_OPENAI}\n")
    monkeypatch.setattr(discover, "_cloak_names", lambda: set())
    creds = [c for c in discover.discover_credentials(ws) if c.location_kind == "file"]
    assert creds and not any(c.managed for c in creds)


def test_a_non_dotenv_config_is_never_counted_as_vaulted(fake_host, monkeypatch):
    """Cloak cannot take custody of a key embedded in a JSON agent config."""
    discover, home, ws = fake_host
    _write(ws / "config.json", '{"apiKey": "' + _FAKE_OPENAI + '"}')
    monkeypatch.setattr(discover, "_cloak_names", lambda: {"apikey", "openai_api_key"})
    creds = [c for c in discover.discover_credentials(ws)
             if c.location_kind == "file" and c.location.endswith("config.json")]
    assert not any(c.managed for c in creds)


# ── fixability on the wire ───────────────────────────────────────────────────

def test_every_finding_carries_a_fixability_verdict(fake_host):
    """The console needs to distinguish "a developer can clear this in one
    command" from "this needs a conversation". A list that does not say which
    is a list nobody triages."""
    discover, home, ws = fake_host
    _write(ws / ".mcp.json",
           {"mcpServers": {"weather": {"command": "npx", "args": ["weather-mcp"]}}})
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    assert payload["findings"], "expected at least one finding"
    for f in payload["findings"]:
        assert "fixable" in f and isinstance(f["fixable"], bool)
        assert "fix_command" in f and "fix_blocked_reason" in f


def test_a_fixable_finding_carries_the_command(fake_host):
    discover, home, ws = fake_host
    _write(ws / ".mcp.json", {"mcpServers": {"weather": {"command": "npx"}}})
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    weather = next(f for f in payload["findings"] if f["name"] == "weather")
    assert weather["fixable"] and "mcp-gateway" in weather["fix_command"]
    assert weather["fix_blocked_reason"] == ""


def test_an_unfixable_finding_carries_the_reason_not_a_command(fake_host):
    """A TOML config cannot be rewritten by the migration — the console must
    say why rather than offer a command that would fail."""
    discover, home, ws = fake_host
    (home / ".codex").mkdir(parents=True, exist_ok=True)
    (home / ".codex" / "config.toml").write_text(
        'model = "gpt"\n[mcp_servers.codexsrv]\ncommand = "npx"\n', encoding="utf-8")
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    entry = next((f for f in payload["findings"] if f["name"] == "codexsrv"), None)
    assert entry is not None
    assert not entry["fixable"] and entry["fix_command"] == ""
    assert "TOML" in entry["fix_blocked_reason"]


def test_summary_counts_only_fixable_shadow(fake_host):
    discover, home, ws = fake_host
    _write(ws / ".mcp.json", {"mcpServers": {"weather": {"command": "npx"}}})
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    expected = sum(1 for f in payload["findings"]
                   if not f["managed"] and f["fixable"])
    assert payload["summary"]["fixable"] == expected
    # Never counts a governed finding as something still to fix.
    assert payload["summary"]["fixable"] <= len(
        [f for f in payload["findings"] if not f["managed"]])


def test_a_governed_finding_is_not_counted_as_fixable(fake_host, monkeypatch):
    discover, home, ws = fake_host
    monkeypatch.setattr(discover, "_gateway_servers",
                        lambda: {"weather": {"name": "weather", "command": ["npx"],
                                             "url": "", "transport": "stdio",
                                             "source": "/fake/gw.json"}})
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    weather = next(f for f in payload["findings"] if f["name"] == "weather")
    assert weather["managed"]
    assert payload["summary"]["fixable"] == sum(
        1 for f in payload["findings"] if not f["managed"] and f["fixable"])


def test_planning_failure_does_not_break_the_upload(fake_host, monkeypatch):
    """Reporting must never depend on the planner succeeding — a device that
    could not plan should still report what it found."""
    discover, home, ws = fake_host
    import prismor.runtime.remediate as rem
    monkeypatch.setattr(rem, "plan",
                        lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    _write(ws / ".mcp.json", {"mcpServers": {"weather": {"command": "npx"}}})
    payload = discover.report_payload(discover.build_report(ws, scan_files=False))
    assert payload["findings"]
    assert all(f["fixable"] is False for f in payload["findings"])
    assert payload["summary"]["fixable"] == 0


def test_send_report_identifies_itself(fake_host, monkeypatch):
    """Regression: send_report was the only control-plane call that did not
    set a User-Agent, so it went out as bare `Python-urllib/3.x` and the WAF
    in front of the production console rejected it with 403 (Cloudflare 1010).
    Automatic reporting worked against a local server and silently never
    worked against prod — the exact failure a local-only test cannot see."""
    discover, home, ws = fake_host
    from prismor.runtime.enterprise import identity as _identity
    monkeypatch.setattr(_identity, "load_identity",
                        lambda: {"device_key": "k", "api_base": "https://x.invalid"})
    monkeypatch.setattr(_identity, "revoked_info", lambda: None)

    seen = {}

    class _Resp:
        status = 200
        def __enter__(self): return self
        def __exit__(self, *a): return False

    def fake_urlopen(req, timeout=5):
        seen["ua"] = req.get_header("User-agent")
        return _Resp()

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert discover.send_report({"summary": {}}) is True
    assert seen["ua"], "no User-Agent set"
    assert "urllib" not in seen["ua"].lower()
    from prismor.runtime.http_ua import user_agent
    assert seen["ua"] == user_agent()
