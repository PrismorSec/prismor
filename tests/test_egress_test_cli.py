"""What `prismor egress test` says about a host, above all one nobody listed."""
from types import SimpleNamespace

import pytest

from prismor.runtime import egress_cli
from prismor.runtime.egress import EgressPolicy
from prismor.runtime.policy_engine import PolicyEngine


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PRISMOR_EGRESS_RESOLVE", "0")
    monkeypatch.setattr(egress_cli, "_refresh_remote", lambda: None)

    def _run(raw, *targets, agent=""):
        engine = SimpleNamespace(egress=EgressPolicy.from_settings({"egress": raw}), egress_settings=raw,
                                 default_mode="observe", device_mode=None)
        monkeypatch.setattr(egress_cli, "_engine", lambda ws: engine)
        with pytest.raises(SystemExit) as stop:
            egress_cli.egress_test(tmp_path, list(targets), agent=agent)
        return stop.value.code, capsys.readouterr().out

    return _run


def _verdict(out, host):
    """The word printed in front of a host."""
    line = next(ln for ln in out.splitlines() if ln.startswith("  ") and host in ln and "→" not in ln)
    return line.split(host)[0].strip()


@pytest.mark.parametrize("raw", [None, {"enabled": False}, {"enabled": True}, {"enabled": True, "mode": "enforce"}])
def test_an_unknown_host_is_never_called_allowed(run, raw):
    code, out = run(raw, "new.example")
    assert _verdict(out, "new.example") == "not listed"
    assert "does not mean it is safe" in out
    assert code == 0


@pytest.mark.parametrize("enabled", [True, False])
def test_saved_lists_count_whether_or_not_screening_is_on(run, enabled):
    raw = {"enabled": enabled, "mode": "enforce", "allow": ["ok.example"], "deny": ["bad.example"]}
    code, out = run(raw, "ok.example", "bad.example", "localhost")
    assert _verdict(out, "ok.example") == "allow"
    assert _verdict(out, "bad.example") == "BLOCK"
    assert _verdict(out, "localhost") == "allow"
    assert "does not mean it is safe" not in out
    assert ("screening is off" in out) is (not enabled)
    assert code == 1


def test_every_host_in_a_command_gets_its_own_verdict(run):
    raw = {"enabled": True, "mode": "enforce", "default": "deny", "allow": ["ok.example"]}
    _, out = run(raw, "curl https://one.example; curl https://ok.example; curl https://two.example")
    assert [_verdict(out, h) for h in ("one.example", "ok.example", "two.example")] == ["BLOCK", "allow", "BLOCK"]


def test_a_host_only_printed_as_text_is_not_shown_as_blocked(run):
    raw = {"enabled": True, "mode": "enforce", "default": "deny", "allow": ["ok.example"]}
    code, out = run(raw, "echo 'see https://docs.example' && python3 build.py")
    assert _verdict(out, "docs.example") == "WARN"
    assert code == 0


def test_an_agents_own_list_decides_for_that_agent(run):
    raw = {"enabled": True, "agents": {"bot": {"allow": ["bot.example"]}}}
    assert _verdict(run(raw, "bot.example", agent="bot")[1], "bot.example") == "allow"
    assert _verdict(run(raw, "bot.example")[1], "bot.example") == "not listed"


def test_the_metadata_address_is_never_called_allowed(run, tmp_path):
    raw = PolicyEngine(workspace=tmp_path).egress_settings
    assert not raw["enabled"]
    assert _verdict(run(raw, "169.254.169.254")[1], "169.254.169.254") in ("WARN", "BLOCK")
    assert _verdict(run({"enabled": True}, "169.254.169.254")[1], "169.254.169.254") == "WARN"
