"""The Agents page: a change covers every project on this computer, and the page
shows what really applies, the organization's controls included."""
import pytest
import yaml

from prismor.runtime import agents
from prismor.runtime import server as srv
from prismor.runtime.policy_engine import PolicyEngine
from tests.test_dashboard_approvals import _serve


@pytest.fixture
def api(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home" / ".prismor"))
    ws = tmp_path / "repo"
    ws.mkdir()
    monkeypatch.setattr(srv, "_SERVER_WORKSPACE", ws)
    # An agent the recorded sessions know and no agents.yaml names.
    monkeypatch.setattr(srv, "get_agents_overview", lambda days=0: [{"name": "claude", "total_calls": 3}])
    monkeypatch.setattr(srv.PrismorRequestHandler, "_person_refused", lambda self, body: False)
    agents._CONFIG_CACHE.clear()
    httpd, call = _serve()
    yield ws, call
    httpd.shutdown(); httpd.server_close()


def _org(monkeypatch, controls):
    real = PolicyEngine.__init__

    def init(self, *a, **k):
        real(self, *a, **k)
        self.agent_controls = controls
    monkeypatch.setattr(PolicyEngine, "__init__", init)


def _listed(call):
    return next(a for a in call("GET", "/api/agents")[1]["agents"] if a["name"] == "claude")


def test_a_device_wide_stop_covers_other_projects_and_is_shown(api, tmp_path):
    ws, call = api
    assert _listed(call)["enabled"] is True
    status, data = call("POST", "/api/agents/claude", {"enabled": False, "scope": "device"})
    assert status == 200 and data["enabled"] is False and data["disabled_by"] == "local"
    assert not agents.resolve_agent_control("claude", tmp_path / "another").enabled
    assert _listed(call)["enabled"] is False
    assert call("POST", "/api/agents/claude", {"enabled": True, "scope": "device"})[1]["enabled"] is True
    assert agents.resolve_agent_control("claude", ws).enabled


def test_the_organizations_controls_are_shown(api, monkeypatch):
    _, call = api
    _org(monkeypatch, {"claude": {"enabled": False, "mode": "enforce"}})
    row = _listed(call)
    assert (row["enabled"], row["disabled_by"], row["org_mode"]) == (False, "org", "enforce")
    # Switching it on here does not lift the organization's stop, and the reply says so.
    _, data = call("POST", "/api/agents/claude", {"enabled": True, "scope": "device"})
    assert (data["enabled"], data["disabled_by"], data["org_mode"]) == (False, "org", "enforce")


def test_a_control_for_every_agent_reaches_one_only_sessions_know(api, monkeypatch):
    _, call = api
    _org(monkeypatch, {agents.WILDCARD: {"enabled": False}})
    assert _listed(call)["enabled"] is False


def test_a_change_from_the_home_folder_is_kept(tmp_path, monkeypatch):
    """There the project's agents.yaml and the device-wide one are one file."""
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    agents._CONFIG_CACHE.clear()
    assert not agents.set_agent_everywhere("claude", tmp_path, enabled=False).enabled
    saved = yaml.safe_load((tmp_path / ".prismor" / "agents.yaml").read_text(encoding="utf-8"))
    assert saved["agents"]["claude"]["enabled"] is False
