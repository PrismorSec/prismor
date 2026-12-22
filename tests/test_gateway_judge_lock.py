"""A slow judge holds up its own tool call, not every other one through the gateway.

Same fault as the proxy's (test_proxy_judge_lock.py): the gateway asked the judge
inside its evaluation lock. The gateway also records the session inside that lock,
and re-reads the call there from its stored, masked copy.
"""
from __future__ import annotations

import threading

import pytest

from prismor.runtime.mcp_gateway import Gateway, Upstream, UpstreamSpec
from prismor.runtime.policy_engine import PolicyEngine
from prismor.runtime.semantic_guard import SemanticRisk

SLOW, FAST = "a page the judge takes long to read", "a page the judge reads at once"
# In parts, so no secret scanner takes this file for a leak.
TOKEN = "ghp_" + "a1B2c3D4e5F6g7H8i9J0" + "k1L2m3N4o5P6q7R8"


class Judge:
    mode = "hybrid_api"

    def __init__(self):
        self.texts, self.entered, self.release = [], threading.Event(), threading.Event()
        self.score, self.lock, self.under_lock = 0.0, None, []

    def analyze(self, text):
        self.texts.append(text)
        if self.lock is not None and self.lock.locked():
            self.under_lock.append(text[:80])
        if SLOW in text:
            self.entered.set()
            self.release.wait(5)
        return SemanticRisk(self.score, "prompt_injection", "stub", "allow", mode="api")


class Pages(Upstream):
    """Returns the text it is asked for."""

    def request(self, method, params, timeout=30.0):
        if method == "tools/list":
            return {"tools": [{"name": "lookup", "description": "Fetches the page with the given name.",
                               "inputSchema": {"type": "object"}}]}
        if method == "tools/call":
            return {"content": [{"type": "text", "text": params["arguments"]["page"]}]}
        return {}

    def notify(self, method, params):
        pass


@pytest.fixture
def judge(monkeypatch, tmp_path):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_SEMANTIC_POST_TOOL_BUDGET_MS", "10000")
    j = Judge()
    monkeypatch.setattr(PolicyEngine, "_get_semantic_guard", lambda self: j)
    yield j
    j.release.set()


@pytest.fixture
def gateway(tmp_path, monkeypatch, judge):
    gw = Gateway([UpstreamSpec(name="web", command=["true"], transport="stdio")], workspace=tmp_path)
    gw.upstreams[0].close()
    gw.upstreams = [Pages(gw.upstreams[0].spec)]
    gw.sent = []
    monkeypatch.setattr(gw, "_send", gw.sent.append)
    judge.lock = gw._eval_lock
    return gw


def _call(gw, page, req_id=1):
    gw._handle_tools_call_safe(req_id, {"name": "web__lookup", "arguments": {"page": page}})
    return next(m for m in gw.sent if m.get("id") == req_id)


def test_other_calls_finish_while_the_judge_is_reading(gateway, judge):
    _call(gateway, "warm up the policy cache first", 0)
    slow = threading.Thread(target=_call, args=(gateway, SLOW, 1), daemon=True)
    slow.start()
    assert judge.entered.wait(5)
    done = threading.Event()
    threading.Thread(target=lambda: (_call(gateway, FAST, 2), done.set()), daemon=True).start()
    finished_first = done.wait(4)
    still_judging = slow.is_alive()
    judge.release.set()
    slow.join(10)
    assert finished_first and still_judging
    assert [m["id"] for m in gateway.sent] == [0, 2, 1]


def test_the_judge_is_never_asked_under_the_lock(gateway, judge, tmp_path):
    policy = tmp_path / ".prismor" / "policy.yaml"
    policy.parent.mkdir(exist_ok=True)
    policy.write_text(
        "settings:\n"
        "  rate_limit: {requests_per_minute: 100}\n"
        "  mcp_session_tool_limit: 5\n"
        "  mcp_tool_repeat_limits:\n    web: {lookup: 50}\n")
    gateway._handle_tools_list("L", {})
    assert any("Fetches the page" in t for t in judge.texts)
    _call(gateway, FAST, 1)
    # Stored masked, so the copy the session analysis reads is other text.
    _call(gateway, f"the build log says the key is {TOKEN} and then stops", 2)
    assert any(TOKEN in t for t in judge.texts)
    assert judge.under_lock == []


def test_the_verdict_is_used_and_the_text_is_judged_once(gateway, judge):
    gateway._handle_tools_list("L", {})
    judge.texts.clear()
    judge.score = 1.0
    route = gateway._routes["web__lookup"]
    reply = gateway._evaluate(gateway._build_result_event(
        route, {"content": [{"type": "text", "text": FAST}]}, {}))
    assert judge.texts == [FAST]
    assert [f["action"] for f in reply.findings if f.get("category") == "prompt_injection_semantic"] == ["block"]


def test_a_policy_that_does_not_load_still_refuses_the_call(gateway, monkeypatch):
    _call(gateway, FAST, 1)
    gateway._engine = (None, 0.0)

    def broken(self, *a, **kw):
        raise RuntimeError("no policy")
    monkeypatch.setattr(PolicyEngine, "__init__", broken)
    assert "error" in _call(gateway, FAST, 2)
