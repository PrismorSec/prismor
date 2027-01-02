"""Editing a project's egress settings keeps what a lower policy layer set.

The engine takes settings.egress whole from the last layer that defines it, so
the first edit in a project has to start from the settings already in force.
"""
from unittest import mock

import pytest

from prismor.runtime import egress_cli, store
from prismor.runtime.policy_engine import PolicyEngine

USER = """version: "1.0"
settings:
  egress:
    enabled: true
    mode: enforce
    default: deny
    allow_private: false
    allow: [api.github.com, {host: pypi.org, ports: [443]}]
    deny: [bad.example]
    agents:
      bot: {allow: [bot.example]}
"""


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "policy.yaml").write_text(USER, encoding="utf-8")
    (tmp_path / "ws").mkdir()
    with mock.patch("prismor.runtime.enterprise.workspace_scope.is_managed", return_value=False):
        yield tmp_path / "ws"


def _posture(ws):
    pol = PolicyEngine(workspace=ws).egress
    return {"enabled": pol.enabled, "mode": pol.mode, "default": pol.default, "private": pol.allow_private,
            "allow": sorted(e.host for e in pol.allow), "deny": sorted(e.host for e in pol.deny),
            "bot": sorted(e.host for e in pol.for_agent("bot").allow)}


@pytest.mark.parametrize("add", [
    lambda ws, kind: store.add_egress_host(ws, "new.example", kind),
    lambda ws, kind: getattr(egress_cli, f"egress_{kind}")(ws, ["new.example"]),
], ids=["dashboard", "cli"])
@pytest.mark.parametrize("kind", ["allow", "deny"])
def test_adding_a_host_changes_only_that_list(ws, add, kind):
    want = _posture(ws)
    want[kind] = sorted(want[kind] + ["new.example"])
    if kind == "allow":
        want["bot"] = sorted(want["bot"] + ["new.example"])
    add(ws, kind)
    assert _posture(ws) == want


@pytest.mark.parametrize("field,value,key", [("mode", "observe", "mode"), ("default", "allow", "default"),
                                             ("enabled", True, "enabled")])
def test_setting_one_option_keeps_the_others(ws, field, value, key):
    want = {**_posture(ws), key: value}
    assert store.set_egress_option(ws, field, value)["ok"]
    assert _posture(ws) == want


def test_off_and_on_again_restores_the_same_policy(ws):
    want = _posture(ws)
    store.set_egress_option(ws, "enabled", False)
    assert not PolicyEngine(workspace=ws).egress.enabled
    store.set_egress_option(ws, "enabled", True)
    assert _posture(ws) == want


def test_remove_works_on_a_host_from_the_user_policy(ws):
    want = _posture(ws)
    want["allow"] = ["pypi.org"]
    want["bot"] = ["bot.example", "pypi.org"]
    result = store.remove_egress_host(ws, "api.github.com")
    assert result["ok"] and result["removed"] == ["allow:api.github.com"]
    assert _posture(ws) == want
    # Only this project changed.
    assert "api.github.com" in (ws.parent / "home" / "policy.yaml").read_text(encoding="utf-8")


def test_a_miss_writes_nothing(ws):
    assert not store.remove_egress_host(ws, "nope.example")["ok"]
    assert not (ws / ".prismor" / "policy.yaml").exists()


@pytest.mark.parametrize("where", ["user", "project"])
def test_the_deprecated_allowlist_carries_over(ws, where):
    path = ws.parent / "home" / "policy.yaml"
    text = 'version: "1.0"\nsettings:\n  egress_allowlist: [old.example]\n'
    path.write_text(text if where == "user" else 'version: "1.0"\n', encoding="utf-8")
    if where == "project":
        (ws / ".prismor").mkdir()
        (ws / ".prismor" / "policy.yaml").write_text(text, encoding="utf-8")
    want = _posture(ws)
    assert want["default"] == "deny" and want["allow"] == ["old.example"]
    store.add_egress_host(ws, "bad.example", "deny")
    assert _posture(ws) == {**want, "deny": ["bad.example"]}


def test_an_unreadable_policy_is_not_edited_over(ws):
    (ws.parent / "home" / "policy.yaml").write_text("settings: [unclosed", encoding="utf-8")
    with pytest.raises(ValueError, match="is invalid"):
        store.add_egress_host(ws, "new.example")
    with pytest.raises(SystemExit):
        egress_cli.egress_allow(ws, ["new.example"])
    assert not (ws / ".prismor" / "policy.yaml").exists()


def test_a_user_policy_with_egress_off_is_not_turned_on(ws):
    path = ws.parent / "home" / "policy.yaml"
    path.write_text(USER.replace("enabled: true", "enabled: false"), encoding="utf-8")
    store.add_egress_host(ws, "new.example")
    got = _posture(ws)
    assert (got["mode"], got["default"], got["allow"]) == ("observe", "allow", ["new.example"])


def test_the_cli_leaves_an_unreadable_project_policy_alone(ws):
    (ws / ".prismor").mkdir()
    path = ws / ".prismor" / "policy.yaml"
    path.write_text("rules: [unclosed", encoding="utf-8")
    with pytest.raises(SystemExit):
        egress_cli.egress_allow(ws, ["new.example"])
    assert path.read_text(encoding="utf-8") == "rules: [unclosed"
