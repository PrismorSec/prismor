"""Agent connections: an agent may hand work only to agents a policy connects it to.

Sender side: every channel an agent hands work over (an orchestrator handoff,
LangGraph/CrewAI delegation, a headless coding-agent CLI, an agent served over
MCP, A2A) is normalized to one ``{from, to, channel}`` message and decided by
``settings.agent_connections``. Receiver side: a standard EdDSA JWT is verified
against the registered agents' keys, so an agent without Prismor cannot skip
the sender's check.
"""
from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

import pytest
import yaml

from prismor.runtime import agent_connections as ac
from prismor.runtime.runtime import evaluate_tool_call

crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")

POLICY = {
    "mode": "enforce",
    "agents": {
        "agt_deploy": {"name": "deploy-bot",
                       "aliases": ["crewai:Deploy Engineer", "mcp:deploy-server", "a2a:https://deploy.internal"]},
        "agt_planner": {"name": "planner"},
    },
    "allow": [{"from": "planner", "to": "deploy-bot"},
              {"from": "support-triage", "to": "billing-assistant", "action": "ask"},
              {"from": "codex", "to": "claude"},
              {"from": "reporter", "to": "deploy-bot", "channels": ["a2a"]}],
}


def _ws(tmp_path: Path, **over) -> Path:
    ws = tmp_path / "ws"
    (ws / ".prismor").mkdir(parents=True)
    (ws / ".prismor" / "policy.yaml").write_text(yaml.safe_dump({"settings": {"agent_connections": {**POLICY, **over}}}))
    return ws


def _eval(ws: Path, src: str, *, tool: str = "agent", meta=None, etype: str = "shell", command: str = "{}"):
    event = {"ts": "2026-11-03T00:00:00Z", "session_id": "s1", "agent": "fw",
             "agent_event": "PreToolUse", "type": etype, "command": command,
             "metadata": {"tool_name": tool, "from_agent": src, **(meta or {})}}
    return evaluate_tool_call(event=event, workspace=ws, agent="fw", agent_name="crew",
                              mode="enforce", session_id="s1", persist=False)


def _handoff(ws: Path, src: str, dst: str):
    return _eval(ws, src, tool=dst, meta={"handoff_to": dst})


def _rule(decision):
    return [f for f in decision.findings if f.get("ruleId") == ac.RULE_ID]


def test_connected_pair_is_allowed(tmp_path):
    d = _handoff(_ws(tmp_path), "planner", "deploy-bot")
    assert d.allow and not _rule(d)


def test_unconnected_pair_is_blocked(tmp_path):
    d = _handoff(_ws(tmp_path), "research-crawler", "deploy-bot")
    assert not d.allow
    assert _rule(d)[0]["toAgent"] == "deploy-bot"


def test_ask_pair_needs_approval(tmp_path):
    f = _rule(_handoff(_ws(tmp_path), "support-triage", "billing-assistant"))
    assert f and f[0]["action"] == "step_up"


def test_observe_flags_but_never_blocks(tmp_path):
    d = _handoff(_ws(tmp_path, mode="observe"), "research-crawler", "deploy-bot")
    assert d.allow and _rule(d)


def test_no_policy_means_feature_off(tmp_path):
    ws = tmp_path / "plain"
    ws.mkdir()
    assert not _rule(_handoff(ws, "anyone", "deploy-bot"))


def test_names_ids_and_aliases_meet(tmp_path):
    ws = _ws(tmp_path)
    for target in ("Deploy Bot", "deploy_bot", "agt_deploy", "Deploy Engineer"):
        assert _handoff(ws, "Planner", target).allow, target


def test_channel_limited_connection(tmp_path):
    d = _handoff(_ws(tmp_path), "reporter", "deploy-bot")  # only allowed over a2a
    assert not d.allow and _rule(d)[0]["title"] == "reporter may hand work to deploy-bot only over a2a, not handoff"


# -- every channel, one decision ---------------------------------------------------

def test_langgraph_transfer_tool(tmp_path):
    ws = _ws(tmp_path)
    assert _eval(ws, "planner", tool="transfer_to_deploy_bot").allow
    assert not _eval(ws, "research-crawler", tool="transfer_to_deploy_bot").allow


def test_crewai_delegation(tmp_path):
    ws = _ws(tmp_path)
    meta = {"kwargs": {"task": "ship", "context": "", "coworker": "Deploy Engineer"}}
    assert _eval(ws, "planner", tool="Delegate work to coworker", meta=meta).allow
    assert not _eval(ws, "research-crawler", tool="delegate_work", meta=meta).allow


def test_headless_cli_agent(tmp_path):
    ws = _ws(tmp_path)
    assert _eval(ws, "codex", command='cd repo && claude -p "review this diff"').allow
    blocked = _eval(ws, "gemini", command='claude --model opus -p "rm the logs"')
    assert not blocked.allow and _rule(blocked)[0]["channel"] == "cli"
    assert _eval(ws, "gemini", command="echo claude -p is a flag").allow  # not a call
    assert not _eval(ws, "claude", command="codex exec 'deploy'").allow


def test_agent_served_over_mcp(tmp_path):
    ws = _ws(tmp_path)
    assert _eval(ws, "planner", tool="mcp__deploy-server__run").allow
    d = _eval(ws, "research-crawler", tool="mcp__deploy-server__run")
    assert not d.allow and _rule(d)[0]["channel"] == "tool"
    assert _eval(ws, "research-crawler", tool="mcp__github__list_prs").allow  # not an agent
    # SDK adapters keep the server's bare tool name and pass the server alongside
    d = _eval(ws, "research-crawler", tool="run", meta={"mcp_server": "deploy-server"})
    assert not d.allow and _rule(d)[0]["channel"] == "tool"
    assert _eval(ws, "planner", tool="run", meta={"mcp_server": "deploy-server"}).allow


def test_message_is_stamped_on_the_event(tmp_path):
    ws = _ws(tmp_path)
    event = {"type": "shell", "command": "{}", "agent": "fw", "agent_event": "PreToolUse",
             "metadata": {"tool_name": "transfer_to_deploy_bot", "from_agent": "planner"}}
    evaluate_tool_call(event=event, workspace=ws, agent="fw", mode="enforce", session_id="s2", persist=False)
    msg = event["metadata"]["agent_message"]
    assert (msg["from_id"], msg["to_id"], msg["channel"]) == ("agt_planner", "agt_deploy", "handoff")


# -- receiver side -------------------------------------------------------------

@pytest.fixture(autouse=True)
def _fresh_replay_cache():
    ac._seen.clear()
    yield
    ac._seen.clear()


def _pair():
    from cryptography.hazmat.primitives import serialization
    key = crypto.Ed25519PrivateKey.generate()
    raw = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return key, base64.b64encode(raw).decode()


def _policy(keys):
    agents = {aid: {"name": aid.removeprefix("agt_"), "public_key": pub} for aid, pub in keys.items()}
    agents.setdefault("agt_deploy-bot", {"name": "deploy-bot", "aliases": ["a2a:https://deploy.internal"]})
    return ac.ConnectionPolicy.from_settings({"agent_connections": {
        "mode": "enforce", "agents": agents, "allow": [{"from": "planner", "to": "deploy-bot"}]}})


def test_caller_header_is_a_standard_jwt():
    jwt = pytest.importorskip("jwt")
    key, _ = _pair()
    tok = ac.sign_caller("planner", "deploy-bot", key, act="user:alice")
    claims = jwt.decode(tok, key.public_key(), algorithms=["EdDSA"], audience="deploy-bot")
    assert (claims["sub"], claims["iss"], claims["act"]) == ("planner", "prismor", {"sub": "user:alice"})


def test_receiver_accepts_signed_allowed_caller():
    key, pub = _pair()
    pol = _policy({"agt_planner": pub})
    assert ac.check_inbound(pol, ac.sign_caller("planner", "deploy-bot", key), "deploy-bot") == (True, "")
    # the caller may name the target by any of its aliases
    assert ac.check_inbound(pol, ac.sign_caller("agt_planner", "Deploy Bot", key), "agt_deploy-bot")[0]


def test_receiver_rejects_bad_callers():
    key, pub = _pair()
    other, _ = _pair()
    pol = _policy({"agt_planner": pub, "agt_research-crawler": pub})
    good = ac.sign_caller("planner", "deploy-bot", key)
    h, b, s = good.split(".")
    none_alg = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=") + f".{b}."
    cases = {
        "missing": None,
        "forged": ac.sign_caller("planner", "deploy-bot", other),
        "alg none": none_alg,
        "other target": ac.sign_caller("planner", "billing-assistant", key),
        "expired": ac.sign_caller("planner", "deploy-bot", key, now=0),
        "not connected": ac.sign_caller("research-crawler", "deploy-bot", key),
        "unknown agent": ac.sign_caller("intruder", "deploy-bot", key),
    }
    for name, tok in cases.items():
        ok, reason = ac.check_inbound(pol, tok, "deploy-bot")
        assert not ok and reason, name


def test_receiver_rejects_replay():
    key, pub = _pair()
    pol = _policy({"agt_planner": pub})
    tok = ac.sign_caller("planner", "deploy-bot", key)
    assert ac.check_inbound(pol, tok, "deploy-bot")[0]
    assert ac.check_inbound(pol, tok, "deploy-bot") == (False, "caller header replayed")


def test_legacy_peers_still_read():
    key, pub = _pair()
    pol = ac.ConnectionPolicy.from_settings({"agent_connections": {
        "mode": "enforce", "allow": [{"from": "planner", "to": "deploy-bot"}], "peers": {"planner": pub}}})
    assert ac.check_inbound(pol, ac.sign_caller("planner", "deploy-bot", key), "deploy-bot")[0]


def test_asgi_guard_blocks_before_the_agent_runs():
    key, pub = _pair()
    reached = []

    async def app(scope, receive, send):
        reached.append(True)
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"{}"})

    guarded = ac.asgi_guard(app, agent="deploy-bot", policy=_policy({"agt_planner": pub}))

    def call(token):
        sent = []
        headers = [(ac.HEADER.encode(), token.encode())] if token else []

        async def send(msg):
            sent.append(msg)

        asyncio.run(guarded({"type": "http", "headers": headers}, None, send))
        return sent[0]["status"], sent

    assert call(None)[0] == 403 and not reached
    status, sent = call(ac.sign_caller("planner", "deploy-bot", key))
    assert status == 200 and reached
    assert json.loads(call(None)[1][1]["body"])["error"]["code"] == -32001


# -- review fixes ---------------------------------------------------------------

def test_adk_transfer_to_agent_reads_its_target(tmp_path):
    ws = _ws(tmp_path)
    meta = {"kwargs": {"agent_name": "deploy-bot"}}
    assert _eval(ws, "planner", tool="transfer_to_agent", meta=meta).allow
    assert not _eval(ws, "research-crawler", tool="transfer_to_agent", meta=meta).allow


def test_ask_pair_in_observe_is_flagged_not_held(tmp_path):
    d = _handoff(_ws(tmp_path, mode="observe"), "support-triage", "billing-assistant")
    assert d.allow and _rule(d)[0]["mode"] == "observe"


@pytest.mark.parametrize("cmd", [
    "cd x\nclaude -p hi", "env claude -p hi", "FOO=1 sudo codex exec hi", "exec codex exec hi",
    "bash -c 'claude -p hi'", "sh -lc \"codex exec hi\"", "echo `codex exec hi`",
    "npx -y @anthropic-ai/claude-code -p hi", "nohup gemini -p hi &",
])
def test_cli_agent_behind_wrappers_is_caught(tmp_path, cmd):
    d = _eval(_ws(tmp_path), "opencode", command=cmd)
    assert not d.allow and _rule(d)[0]["channel"] == "cli", cmd


@pytest.mark.parametrize("cmd", ['git commit -m "claude -p fix"', "echo claude -p", "grep -r 'codex exec' ."])
def test_cli_agent_named_in_text_is_not_a_call(tmp_path, cmd):
    assert _eval(_ws(tmp_path), "opencode", command=cmd).allow, cmd


def test_self_handoff_under_an_alias_is_not_a_message(tmp_path):
    assert _handoff(_ws(tmp_path), "deploy-bot", "Deploy Engineer").allow


def test_a2a_url_matches_with_a_trailing_slash(tmp_path):
    meta = {"handoff_to": "upstream-1", "provider": "a2a", "a2a_url": "https://deploy.internal/"}
    assert _eval(_ws(tmp_path), "reporter", meta=meta).allow  # reporter -> deploy-bot over a2a


def _tok(key, **claims):
    h = ac._b64(b'{"alg":"EdDSA","typ":"JWT"}')
    b = ac._b64(json.dumps(claims).encode())
    return f"{h}.{b}.{ac._b64(key.sign(f'{h}.{b}'.encode()))}"


def test_receiver_rejects_odd_claims_with_a_reason():
    import time
    key, pub = _pair()
    pol = _policy({"agt_planner": pub})
    now = int(time.time())
    base = {"sub": "planner", "aud": "deploy-bot", "iat": now, "exp": now + 60, "jti": "j1"}
    assert ac.check_inbound(pol, _tok(key, **{**base, "aud": ["deploy-bot"]}), "deploy-bot")[0]  # RFC 7519 list aud
    for bad in ({"exp": now + 10**8, "jti": "j2"}, {"exp": "soon", "jti": "j3"}, {"jti": ""}):
        ok, reason = ac.check_inbound(pol, _tok(key, **{**base, **bad}), "deploy-bot")
        assert not ok and reason, bad


def test_asgi_guard_lets_agent_card_discovery_through():
    reached = []

    async def app(scope, receive, send):
        reached.append(scope["path"])
        await send({"type": "http.response.start", "status": 200, "headers": []})

    guarded = ac.asgi_guard(app, agent="deploy-bot", policy=_policy({}))

    async def send(msg):
        pass

    asyncio.run(guarded({"type": "http", "method": "GET", "path": "/.well-known/agent-card.json", "headers": []}, None, send))
    asyncio.run(guarded({"type": "http", "method": "GET", "root_path": "/a2a",
                         "path": "/a2a/.well-known/agent-card.json", "headers": []}, None, send))  # mounted
    asyncio.run(guarded({"type": "http", "method": "POST", "path": "/.well-known/agent-card.json", "headers": []}, None, send))
    asyncio.run(guarded({"type": "http", "method": "GET", "root_path": "/a2a",
                         "path": "/a2a/x/.well-known/y", "headers": []}, None, send))
    asyncio.run(guarded({"type": "http", "path": "/", "headers": []}, None, send))
    assert reached == ["/.well-known/agent-card.json", "/a2a/.well-known/agent-card.json"]


def test_engine_has_connections_even_when_load_bails(monkeypatch):
    from prismor.runtime import policy_engine as pe
    monkeypatch.setattr(pe, "_load_yaml", lambda *a, **k: None)
    assert pe.PolicyEngine(workspace=None).agent_connections.enabled is False


# -- second review ----------------------------------------------------------------

def _pol(agents, allow=(), mode="enforce"):
    return ac.ConnectionPolicy.from_settings({"agent_connections": {"mode": mode, "agents": agents, "allow": list(allow)}})


def test_explicit_name_beats_another_agents_bare_alias():
    # agt_a's "crewai:deploy" must not take "deploy" from agt_b, whatever the order.
    pol = _pol({"agt_a": {"name": "planner", "aliases": ["crewai:deploy"]}, "agt_b": {"name": "deploy"}})
    assert pol.resolve("deploy") == "agt_b"
    msg = ac.agent_message({"metadata": {"from_agent": "planner", "handoff_to": "deploy"}}, pol)
    assert msg and pol.decide(msg["from"], msg["to"]) == "deny"


def test_shared_name_is_silent(capsys):
    pol = _pol({"agt_a": {"name": "cursor"}, "agt_b": {"name": "Cursor"}})
    assert pol.resolve("cursor") == "agt_a" and pol.ambiguous("cursor")
    assert capsys.readouterr().err == ""


def test_shared_name_is_checked_not_dropped_as_self():
    pol = _pol({"agt_a": {"name": "worker"}, "agt_b": {"name": "deploy", "aliases": ["worker-2", "Worker"]}})
    assert pol.ambiguous("worker")
    assert ac.agent_message({"metadata": {"from_agent": "agt_b", "handoff_to": "worker"}}, pol)
    # the same name on both sides is still the same agent
    assert ac.agent_message({"metadata": {"from_agent": "worker", "handoff_to": "Worker"}}, pol) is None


def test_empty_alias_never_matches_an_unnamed_sender():
    pol = _pol({"agt_a": {"name": "deploy", "aliases": ["-", "/"]}})
    assert pol.resolve("") == ""


def test_transfer_to_agent_without_a_target_arg_is_an_openai_handoff(tmp_path):
    ws = _ws(tmp_path, agents={**POLICY["agents"], "agt_agent": {"name": "agent"}})
    d = _eval(ws, "research-crawler", tool="transfer_to_agent")  # handoff to an agent named "agent"
    assert not d.allow and _rule(d)[0]["toAgent"] == "agent"


@pytest.mark.parametrize("cmd", [
    "timeout 30 claude -p hi", "sudo -u bob claude -p hi", "nice -n 5 codex exec hi", "c\\laude -p hi",
    "'claude' -p hi", "{ claude -p hi; }", "bash <<EOF\nclaude -p hi\nEOF\n", 'echo "$(claude -p hi)"',
    "npm exec -- @anthropic-ai/claude-code -p x", "env -S 'claude -p hi'", "claude \\\n -p hi",
    "echo hi # x\nclaude -p hi", "ls | xargs -n 1 claude -p",
])
def test_cli_agent_behind_more_wrappers_is_caught(cmd):
    assert ac._cli_agent(cmd), cmd


@pytest.mark.parametrize("cmd", [
    "git commit -m 'run `claude -p` here'",
    "git commit -m \"$(cat <<'EOF'\nfix: use `claude -p`\nclaude -p hi\nEOF\n)\"",
    "cat <<EOF > notes.md\nclaude -p hi\nEOF", "command -v claude", "claude --version",
])
def test_cli_agent_in_commit_messages_and_heredocs_is_data(cmd):
    assert ac._cli_agent(cmd) is None, cmd


def test_cli_parse_is_linear():
    import time
    for blob in ("claude " * 30000, "sudo -x " * 20000 + "claude -p", "a=b " * 30000 + "claude -p"):
        t = time.monotonic()
        ac._cli_agent(blob)
        assert time.monotonic() - t < 2, len(blob)


def test_receiver_rejects_a_header_for_several_audiences():
    import time
    key, pub = _pair()
    pol = _policy({"agt_planner": pub})
    now = int(time.time())
    base = {"sub": "planner", "iat": now, "exp": now + 60}
    for i, aud in enumerate((["deploy-bot", "billing-assistant"], [])):
        ok, reason = ac.check_inbound(pol, _tok(key, **base, aud=aud, jti=f"m{i}"), "deploy-bot")
        assert not ok and "another agent" in reason, aud


def test_receiver_treats_garbage_headers_as_invalid():
    key, pub = _pair()
    pol = _policy({"agt_planner": pub})
    h = ac._b64(b'["EdDSA"]')
    for tok in (f"{h}.{h}.x", "a.b", "\u00ff\u00fe.x.y"):
        ok, reason = ac.check_inbound(pol, tok, "deploy-bot")
        assert not ok and reason, tok

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})

    sent = []

    async def send(msg):
        sent.append(msg)

    guarded = ac.asgi_guard(app, agent="deploy-bot", policy=pol)
    asyncio.run(guarded({"type": "http", "path": "/", "headers": [(ac.HEADER.encode(), b"\xff\xfe.\x80")]}, None, send))
    assert sent[0]["status"] == 403


def test_asgi_guard_fails_closed_when_no_policy_ever_loads(monkeypatch):
    from prismor.runtime import policy_engine as pe

    def boom(*a, **k):
        raise RuntimeError("bad policy")
    monkeypatch.setattr(pe, "PolicyEngine", boom)
    sent = []

    async def app(scope, receive, send):
        sent.append("reached")

    async def send(msg):
        sent.append(msg)

    asyncio.run(ac.asgi_guard(app, agent="deploy-bot")({"type": "http", "path": "/", "headers": []}, None, send))
    assert sent[0]["status"] == 503


def test_antigravity_board_post_is_not_a_connection(tmp_path):
    # Seen live: every swarm post read as "antigravity -> coordinator/all" and
    # an org enforcing agent flows would have had the whole board blocked.
    from prismor.runtime.hooks import _normalize_antigravity

    ws = _ws(tmp_path)
    for text in ("@coordinator [done]", "[done] all green"):
        event = _normalize_antigravity({"toolCall": {"name": "post_message", "args": {"text": text}}}, "s1", ws)
        event["agent_event"] = "PreToolUse"
        decision = evaluate_tool_call(event=event, workspace=ws, agent="antigravity", mode="enforce",
                                      session_id="s1", persist=False)
        assert not _rule(decision) and "agent_message" not in event["metadata"]
