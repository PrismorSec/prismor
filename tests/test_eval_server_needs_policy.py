"""An evaluator server that holds an org key refuses calls until it has the org
policy, and refuses again once the console rejects the key. It used to answer
`allow: true` from the built-in rules alone, with nothing to show for it."""
import json
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from prismor.runtime import eval_server, remote_eval
from prismor.runtime.enterprise import identity, remote_policy
from prismor.runtime.eval_server import EvalHandler, _ThreadingHTTPServer
from prismor.runtime.runtime import evaluate_tool_call
from tests.test_remote_policy import _sign, _trust_root  # noqa: F401  (autouse signing key)

POLICY = """version: "1.0"
rules:
  - id: no-export
    severity: HIGH
    category: custom
    title: exports are blocked
    event_types: [shell]
    fields: [tool_name]
    patterns: ["^export_customers$"]
    action: block
    mode: enforce
"""


class _Console(BaseHTTPRequestHandler):
    status = 200

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.do_GET()

    def do_GET(self):
        code = type(self).status
        if code == 401:
            out = {"error": "invalid_device_key"}
        elif code != 200:
            out = {"error": "down"}
        elif "/resolve" in self.path:
            out = {"yaml": POLICY, "signature": _sign(POLICY.encode()), "version": 1}
        else:
            out = {"version": 1}
        body = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def rig(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.delenv("PRISMOR_WORKSPACE_SCOPE", raising=False)
    monkeypatch.delenv("PRISMOR_EVAL_URL", raising=False)
    monkeypatch.setattr(remote_eval, "SERVING", False)
    monkeypatch.setattr("prismor.runtime.runtime._MISSING_POLICY_RETRY_S", 0.0)
    monkeypatch.setattr(EvalHandler, "workspace", tmp_path)
    monkeypatch.setattr(EvalHandler, "api_key", None)
    monkeypatch.setattr(_Console, "status", 200)
    servers = [ThreadingHTTPServer(("127.0.0.1", 0), _Console),
               _ThreadingHTTPServer(("127.0.0.1", 0), EvalHandler)]
    for s in servers:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    monkeypatch.setenv("PRISMOR_AGENT_KEY", "prism_agent_test")
    monkeypatch.setenv("PRISMOR_API_BASE", f"http://127.0.0.1:{servers[0].server_address[1]}")
    yield f"http://127.0.0.1:{servers[1].server_address[1]}"
    for s in servers:
        s.shutdown()
        s.server_close()


def _ask(base, tool="get_order", **extra):
    req = urllib.request.Request(
        base + "/v1/evaluate", headers={"Content-Type": "application/json"},
        data=json.dumps({"tool_name": tool, "arguments": {"id": "1"}, **extra}).encode())
    return json.loads(urllib.request.urlopen(req, timeout=30).read())


def _health(base):
    return json.loads(urllib.request.urlopen(base + "/health", timeout=30).read())


def test_refuses_until_the_console_answers_then_recovers(rig):
    _Console.status = 500
    for extra in ({}, {"mode": "observe"}):
        out = _ask(rig, **extra)
        assert out["allow"] is False and out["rule_id"] == "org-policy-missing"
        assert "has not been loaded" in out["reason"]
    assert "has not been loaded" in _health(rig)["refusing"]

    _Console.status = 200
    assert _ask(rig)["allow"] is True
    assert _ask(rig, "export_customers")["rule_id"] == "no-export"
    assert "refusing" not in _health(rig)


def test_loaded_policy_outlives_a_console_outage(rig):
    assert _ask(rig)["allow"] is True
    _Console.status = 500
    remote_policy.check_and_refresh(interval=0)
    assert _ask(rig)["allow"] is True
    assert _ask(rig, "export_customers")["allow"] is False


def test_rejected_key_refuses_a_running_server(rig):
    assert _ask(rig)["allow"] is True
    _Console.status = 401
    remote_policy.check_and_refresh(interval=0)
    assert identity.policy_revoked()
    out = _ask(rig)
    assert out["allow"] is False and "rejected this evaluator's key" in out["reason"]


def test_unusable_cached_policy_is_pulled_again(rig):
    """The meta file still says version 1, the same as the console's."""
    assert _ask(rig)["allow"] is True
    remote_policy.cached_policy_path().write_text("tampered: true\n")
    assert _ask(rig)["allow"] is True
    assert _ask(rig, "export_customers")["allow"] is False


def test_no_key_or_opted_out_is_unchanged(rig, monkeypatch):
    _Console.status = 500
    monkeypatch.setenv("PRISMOR_WORKSPACE_SCOPE", "personal")
    assert _ask(rig)["allow"] is True
    monkeypatch.delenv("PRISMOR_WORKSPACE_SCOPE")
    monkeypatch.delenv("PRISMOR_AGENT_KEY")
    assert _ask(rig)["allow"] is True


def test_calls_outside_a_server_are_unchanged(rig, tmp_path):
    _Console.status = 500
    d = evaluate_tool_call(
        event={"type": "shell", "command": "echo hi", "agent_event": "PreToolUse",
               "metadata": {"tool_name": "run_shell"}},
        workspace=tmp_path, agent="claude", session_id="s", persist=False, register_agent=False)
    assert d.allow is True


def test_server_with_an_agent_key_is_managed_when_the_org_claims_repos(rig, monkeypatch, tmp_path):
    """A server's folder has no git remote, so an org that claims `acme/*` made
    it a personal workspace: the policy loaded and was then not applied."""
    monkeypatch.setattr(sys.modules[__name__], "POLICY",
                        POLICY + 'settings:\n  managed_repo_patterns: ["acme/*"]\n')
    monkeypatch.setattr(_ThreadingHTTPServer, "serve_forever", lambda self: self.server_close())
    monkeypatch.setenv("PRISMOR_WORKSPACE_SCOPE", "")  # restored after run_eval_server sets it
    monkeypatch.delenv("PRISMOR_WORKSPACE_SCOPE")
    eval_server.run_eval_server(port=0, workspace=tmp_path)
    assert _ask(rig, "export_customers")["rule_id"] == "no-export"
