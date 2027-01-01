"""Tests for the per-tool-call volume heartbeat (prismor/runtime/enterprise/heartbeat.py).

Invariants:
  * Not enrolled → record_call is a no-op (zero files, zero cost).
  * Calls accumulate per agent instance (<framework>|<name>); maybe_flush
    respects the debounce window.
  * A due flush emits one agent_activity record PER non-zero instance key,
    resets the counters, and never double-sends.
  * Upload failure → the records land in the offline spool (counts preserved).
  * v1 (flat) counter files migrate into the framework-level key.
  * >MAX_COUNTER_KEYS instances on one device fold into the framework key.
"""
from __future__ import annotations

import json
import time

import pytest


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    yield


def _enroll(api_base="http://127.0.0.1:1"):
    from prismor.runtime.enterprise import identity
    identity.save_identity({
        "device_id": "d1", "org_id": "o1", "user_id": "u1",
        "device_key": "prism_dev_x", "api_base": api_base,
    })


def test_record_call_noop_when_not_enrolled():
    from prismor.runtime.enterprise import heartbeat
    heartbeat.record_call(agent="claude", session_id="s1")
    assert not heartbeat._counter_path().exists()


def test_calls_accumulate_and_flush_debounces(monkeypatch):
    from prismor.runtime.enterprise import heartbeat
    _enroll()

    sent = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **kw: sent.extend(r for r in recs if r.get("type") == "agent_activity"))

    for _ in range(5):
        heartbeat.record_call(agent="claude", session_id="s1")
    data = json.loads(heartbeat._counter_path().read_text())
    assert data["counters"]["claude|"]["count"] == 5

    # Within the debounce window (last_flush was set on first record) → no flush.
    assert heartbeat.maybe_flush() is False
    assert sent == []

    # Past the window → exactly one record with the accumulated count.
    assert heartbeat.maybe_flush(now=time.time() + heartbeat.FLUSH_INTERVAL + 1) is True
    assert len(sent) == 1
    rec = sent[0]
    assert rec["type"] == "agent_activity"
    assert rec["count"] == 5
    assert rec["agent"] == "claude"
    assert "agent_name" not in rec  # unnamed instance
    assert rec["redacted"] is True

    # Counter reset — the next tick still calls through (it is what drains the
    # telemetry spool that findings now ride) but has no counts to send.
    assert heartbeat.maybe_flush(now=time.time() + 2 * heartbeat.FLUSH_INTERVAL + 2) is True
    assert len(sent) == 1


_HOOKS = [
    # agent, reported before the call, reported after it, not a call
    ("claude", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}},
     {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": "a"},
     {"hook_event_name": "UserPromptSubmit", "prompt": "hi"}),
    ("claude", {"hook_event_name": "PreToolUse", "tool_name": "mcp__db__query", "tool_input": {"q": "1"}},
     {"hook_event_name": "PostToolUseFailure", "tool_name": "mcp__db__query", "tool_input": {"q": "1"}, "error": "x"},
     {"hook_event_name": "SubagentStart", "agent_type": "Explore"}),
    ("codex", {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}},
     {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_input": {"command": "ls"}},
     {"hook_event_name": "PermissionRequest", "tool_name": "Bash", "tool_input": {"command": "ls"}}),
    ("cursor", {"hook_event_name": "beforeShellExecution", "command": "ls"},
     {"hook_event_name": "afterShellExecution", "command": "ls", "output": "a"},
     {"hook_event_name": "sessionStart"}),
    ("cursor", {"hook_event_name": "preToolUse", "tool_name": "Write", "tool_input": {"file_path": "a", "content": "b"}},
     {"hook_event_name": "afterFileEdit", "file_path": "a", "edits": []},
     {"hook_event_name": "beforeSubmitPrompt", "prompt": "hi"}),
    ("windsurf", {"agent_action_name": "pre_run_command", "tool_info": {"command_line": "ls"}},
     {"agent_action_name": "post_run_command", "tool_info": {"command_line": "ls"}},
     {"agent_action_name": "pre_user_prompt", "tool_info": {"user_prompt": "hi"}}),
    ("gemini", {"hook_event_name": "BeforeTool", "tool_name": "run_shell_command", "tool_input": {"command": "ls"}},
     {"hook_event_name": "AfterTool", "tool_name": "run_shell_command", "tool_input": {"command": "ls"}},
     {"hook_event_name": "SessionStart"}),
    ("opencode", {"hookEvent": "tool.execute.before", "toolName": "bash", "toolInput": {"command": "ls"}},
     {"hookEvent": "tool.execute.after", "toolName": "bash", "toolInput": {"command": "ls"}},
     {"hookEvent": "UserPromptSubmit", "toolInput": {"content": "hi"}}),
]


@pytest.mark.parametrize("agent,before,after,other", _HOOKS)
def test_a_call_counts_once(tmp_path, agent, before, after, other):
    """Before and after are one call; what surrounds it is none."""
    from prismor.runtime.enterprise.heartbeat import is_call
    from prismor.runtime.hooks import normalize_payload
    ev = [normalize_payload(agent=agent, payload={"session_id": "s", **p}, workspace=tmp_path)["event"]
          for p in (before, after, other)]
    assert [is_call(e) for e in ev] == [True, False, False]


def test_evaluating_a_turn_counts_its_calls(tmp_path):
    """The whole path: a prompt and one call seen before and after it."""
    from prismor.runtime.enterprise import heartbeat
    from prismor.runtime.runtime import evaluate_tool_call
    _enroll()
    call = {"type": "shell", "command": "ls", "metadata": {"tool_name": "Bash"}}
    for event in ({"type": "prompt", "prompt": "hi", "agent_event": "UserPromptSubmit"},
                  {**call, "agent_event": "PreToolUse"}, {**call, "agent_event": "PostToolUse"}):
        evaluate_tool_call(event=event, workspace=tmp_path, agent="claude", mode="observe",
                           session_id="s1", flush_at_exit=False)
    (slot,) = json.loads(heartbeat._counter_path().read_text())["counters"].values()
    assert slot["sessions"] == {"s1": 1}


def test_a_call_reported_only_afterwards_counts():
    from prismor.runtime.enterprise.heartbeat import is_call
    after = {"type": "shell", "agent_event": "PostToolUse"}
    assert is_call({**after, "metadata": {"provider_side": True}})
    assert is_call({**after, "metadata": {"acp_observed": True}})
    assert not is_call({**after, "metadata": {"acp_observed": True, "source": "tool_result"}})
    # Text a transcript surface screens again, sent as pre-action so it can block.
    assert not is_call({"type": "tool_result", "agent_event": "PreToolUse", "metadata": {"source": "tool_result"}})
    assert is_call({"type": "tool_result", "agent_event": "PreToolUse", "metadata": {"source": "tool_call"}})
    assert is_call({"type": "shell", "command": "ls"})  # an SDK that names no event


def test_a_session_with_only_prompts_is_reported_with_zero(monkeypatch):
    from prismor.runtime.enterprise import heartbeat
    _enroll()
    sent = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **kw: sent.extend(r for r in recs if r.get("type") == "agent_activity"))
    heartbeat.record_call(agent="claude", session_id="chat", calls=0)
    heartbeat.record_call(agent="claude", session_id="work", calls=0)
    heartbeat.record_call(agent="claude", session_id="work")
    heartbeat.maybe_flush(force=True)
    assert {r["session_id"]: r["count"] for r in sent} == {"chat": 0, "work": 1}


def test_per_instance_keying(monkeypatch):
    """Two named agents + one unnamed on the same framework → three records."""
    from prismor.runtime.enterprise import heartbeat
    _enroll()

    sent = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **kw: sent.extend(r for r in recs if r.get("type") == "agent_activity"))

    for _ in range(4):
        heartbeat.record_call(agent="openai-agents", agent_name="checkout-bot", session_id="s1")
    for _ in range(2):
        heartbeat.record_call(agent="openai-agents", agent_name="support-bot", session_id="s2")
    heartbeat.record_call(agent="openai-agents", session_id="s3")  # unnamed

    counters = json.loads(heartbeat._counter_path().read_text())["counters"]
    assert counters["openai-agents|checkout-bot"]["count"] == 4
    assert counters["openai-agents|support-bot"]["count"] == 2
    assert counters["openai-agents|"]["count"] == 1

    assert heartbeat.maybe_flush(now=time.time() + heartbeat.FLUSH_INTERVAL + 1) is True
    by_name = {r.get("agent_name", ""): r for r in sent}
    assert by_name["checkout-bot"]["count"] == 4 and by_name["checkout-bot"]["agent"] == "openai-agents"
    assert by_name["support-bot"]["count"] == 2
    assert by_name[""]["count"] == 1 and "agent_name" not in by_name[""]


def test_v1_file_migrates_to_framework_key(monkeypatch):
    """A pre-existing v1 flat counter file is read as a framework-level key."""
    from prismor.runtime.enterprise import heartbeat
    _enroll()
    # Simulate a v1 file left by an older runtime.
    heartbeat._counter_path().parent.mkdir(parents=True, exist_ok=True)
    heartbeat._counter_path().write_text(json.dumps(
        {"count": 7, "agent": "cursor", "session_id": "s9", "last_flush": 0}
    ))

    sent = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **kw: sent.extend(r for r in recs if r.get("type") == "agent_activity"))
    assert heartbeat.maybe_flush(now=time.time() + heartbeat.FLUSH_INTERVAL + 1) is True
    assert len(sent) == 1
    assert sent[0]["agent"] == "cursor" and sent[0]["count"] == 7
    assert "agent_name" not in sent[0]


def test_key_cap_folds_into_framework_key():
    """More than MAX_COUNTER_KEYS instances on one device fold into the
    framework key so volume is preserved past the cap."""
    from prismor.runtime.enterprise import heartbeat
    _enroll()
    for i in range(heartbeat.MAX_COUNTER_KEYS + 20):
        heartbeat.record_call(agent="langchain", agent_name=f"bot-{i}", session_id="s")
    counters = json.loads(heartbeat._counter_path().read_text())["counters"]
    # At most MAX_COUNTER_KEYS named instances plus the framework fold bucket.
    assert len(counters) <= heartbeat.MAX_COUNTER_KEYS + 1
    # Overflow landed on the framework-level key.
    assert counters.get("langchain|", {}).get("count", 0) >= 20
    total = sum(v["count"] for v in counters.values())
    assert total == heartbeat.MAX_COUNTER_KEYS + 20  # nothing lost


def test_failed_flush_lands_in_spool():
    from prismor.runtime.enterprise import heartbeat, telemetry_spool
    _enroll(api_base="http://127.0.0.1:1")  # dead endpoint

    for _ in range(3):
        heartbeat.record_call(agent="codex", session_id="s2")
    assert heartbeat.maybe_flush(now=time.time() + heartbeat.FLUSH_INTERVAL + 1) is True

    spooled = [r for r in telemetry_spool.drain(limit=10) if r["type"] == "agent_activity"]
    assert len(spooled) == 1
    assert spooled[0]["type"] == "agent_activity"
    assert spooled[0]["count"] == 3
    # Counters were reset — the count lives in the spool, not both places.
    assert json.loads(heartbeat._counter_path().read_text())["counters"] == {}


def test_short_script_flushes_at_exit(tmp_path):
    """A script that exits inside the first FLUSH_INTERVAL still uploads its
    count: flush_at_exit sends it as the interpreter shuts down."""
    import http.server
    import os
    import subprocess
    import sys
    import threading

    bodies = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            bodies.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        _enroll(api_base=f"http://127.0.0.1:{srv.server_port}")
        script = (
            "from prismor.runtime.enterprise import heartbeat\n"
            "heartbeat.flush_at_exit()\n"
            "heartbeat.flush_at_exit()  # idempotent\n"
            "for _ in range(4): heartbeat.record_call(agent='openai-agents', session_id='s9')\n"
            "assert heartbeat.maybe_flush() is False  # still inside the window\n"
        )
        subprocess.run([sys.executable, "-c", script], check=True, env=dict(os.environ), timeout=30)
    finally:
        srv.shutdown()

    assert len(bodies) == 1  # registered once, one upload
    (rec,) = [e for e in bodies[0]["events"] if e["type"] == "agent_activity"]
    assert rec["count"] == 4
    assert [e["type"] for e in bodies[0]["events"]].count("device_status") == 1


# ── device_status: version, install kind and per-agent coverage, hourly ──


def test_device_status_rides_the_first_flush_then_hourly(monkeypatch):
    from prismor.runtime.enterprise import heartbeat
    _enroll()
    sent = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **kw: sent.extend(recs))
    monkeypatch.setattr(heartbeat, "device_status_record", lambda *_: {"type": "device_status"})
    t0 = time.time()
    heartbeat.record_call(agent="claude", session_id="s1")
    heartbeat.maybe_flush(now=t0 + heartbeat.FLUSH_INTERVAL + 1)
    assert [r["type"] for r in sent].count("device_status") == 1
    heartbeat.record_call(agent="claude", session_id="s1")
    heartbeat.maybe_flush(now=t0 + 2 * heartbeat.FLUSH_INTERVAL + 2)
    assert [r["type"] for r in sent].count("device_status") == 1  # not again within the hour
    heartbeat.record_call(agent="claude", session_id="s1")
    heartbeat.maybe_flush(now=t0 + heartbeat.STATUS_INTERVAL + heartbeat.FLUSH_INTERVAL + 5)
    assert [r["type"] for r in sent].count("device_status") == 2


def test_device_status_reports_coverage_by_how_the_agent_is_hooked(monkeypatch):
    from prismor.runtime.enterprise import heartbeat
    from prismor.runtime import hooks
    monkeypatch.setattr(hooks, "coverage", lambda _ws: {
        "claude": {"project": False, "global": True, "foreign": False},
        "codex": {"project": True, "global": False, "foreign": False},   # one repo only
        "gemini": {"project": False, "global": False, "foreign": False},
    })
    monkeypatch.setattr(hooks, "hook_installed", lambda a, scope, ws: scope == "system" and a == "codex" and False)
    monkeypatch.setattr(hooks, "prismor_hook_events", lambda a, scope, ws: [])  # not this machine's real configs
    d = heartbeat.device_status_record()["detail"]
    assert d["agents"]["claude"] == {"covered": True, "via": "global"}
    assert d["agents"]["codex"] == {"covered": False, "via": "project"}
    assert d["unguarded"] == ["codex", "gemini"]
    assert d["install"] == "user" and d["prismor_version"]
    monkeypatch.setattr(hooks, "hook_installed", lambda a, scope, ws: scope == "system")
    d = heartbeat.device_status_record()["detail"]
    assert d["agents"]["gemini"] == {"covered": True, "via": "system"}
    assert d["unguarded"] == []


def test_device_status_reports_which_events_prismor_hooks(monkeypatch, tmp_path):
    from prismor.runtime.enterprise import heartbeat
    from prismor.runtime import hooks
    cfg = tmp_path / "settings.json"
    cfg.write_text(json.dumps({"hooks": {
        "PreToolUse": [{"hooks": [{"command": "python3 ~/.prismor/hook-dispatch.py claude"}]}],
        "PostToolUse": [{"hooks": [{"command": "python3 ~/.prismor/hook-dispatch.py claude"}]}],
        "Stop": [{"hooks": [{"command": "say done"}]}],  # someone else's hook
    }}))
    monkeypatch.setattr(hooks, "_config_path", lambda a, scope, ws: cfg if a == "claude" else tmp_path / "missing.json")
    monkeypatch.setattr(hooks, "coverage", lambda _ws: {
        "claude": {"project": False, "global": True, "foreign": False},
        "openclaw": {"project": False, "global": True, "foreign": False},  # plugin install, no JSON hooks map
    })
    monkeypatch.setattr(hooks, "hook_installed", lambda a, scope, ws: False)
    d = heartbeat.device_status_record()["detail"]
    assert d["agents"]["claude"] == {"covered": True, "via": "global", "events": ["PostToolUse", "PreToolUse"]}
    assert d["agents"]["openclaw"] == {"covered": True, "via": "global"}
    # Antigravity's named-group shape.
    cfg.write_text(json.dumps({"prismor": {"PreToolUse": [{"hooks": [{"command": "hook-dispatch.py antigravity"}]}]}}))
    assert hooks.prismor_hook_events("claude", "global", tmp_path) == ["PreToolUse"]


def test_device_status_reports_a_project_scope_install_in_the_reporting_repo(monkeypatch, tmp_path):
    # Demo finding #14: right after `prismor setup` (project scope) + enroll the
    # console showed the device's coverage as not reported / no hook, because
    # only the home dir was scanned.
    from prismor.runtime.enterprise import heartbeat
    from prismor.runtime import hooks
    repo = tmp_path / "acme-app"
    repo.mkdir()
    monkeypatch.setattr(hooks, "coverage", lambda ws: {
        "claude": {"project": ws == repo, "global": False, "foreign": False},
        "cursor": {"project": False, "global": False, "foreign": False},
    })
    monkeypatch.setattr(hooks, "hook_installed", lambda a, scope, ws: False)
    monkeypatch.setattr(hooks, "prismor_hook_events",
                        lambda a, scope, ws: ["PreToolUse"] if scope == "project" and ws == repo else [])
    d = heartbeat.device_status_record()["detail"]
    assert d["agents"]["claude"] == {"covered": False, "via": None}
    d = heartbeat.device_status_record(repo)["detail"]
    assert d["agents"]["claude"] == {"covered": False, "via": "project", "events": ["PreToolUse"]}
    assert d["agents"]["cursor"] == {"covered": False, "via": None}
    # Still one repo, not the machine.
    assert d["unguarded"] == ["claude", "cursor"]
    # Agent names and event names only: the repo path never rides along.
    assert str(repo) not in json.dumps(heartbeat.device_status_record(repo))


def test_flush_passes_the_workspace_to_device_status(monkeypatch, tmp_path):
    from prismor.runtime.enterprise import heartbeat
    _enroll()
    seen = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **kw: None)
    monkeypatch.setattr(heartbeat, "device_status_record",
                        lambda ws=None: seen.append(ws) or {"type": "device_status"})
    heartbeat.record_call(agent="claude", session_id="s1")
    heartbeat.maybe_flush(now=time.time() + heartbeat.FLUSH_INTERVAL + 1, workspace=tmp_path)
    assert seen == [tmp_path]


def test_agent_key_identity_reports_no_machine_coverage(monkeypatch):
    # An agent key is a workload. The Cowork plugin, run by the desktop app on a
    # laptop, scanned the laptop and reported it a second time under its key.
    from prismor.runtime.enterprise import heartbeat
    from prismor.runtime import hooks
    monkeypatch.setattr(hooks, "coverage", lambda _ws: {"claude": {"project": False, "global": True, "foreign": False}})
    monkeypatch.setenv("PRISMOR_AGENT_KEY", "prism_agent_test")
    d = heartbeat.device_status_record()["detail"]
    assert "agents" not in d and "unguarded" not in d
    assert d["prismor_version"]


def test_device_status_reports_the_hook_mode(monkeypatch, tmp_path):
    # The console's Mode column stayed blank until the first finding (#14).
    from prismor.runtime.enterprise import heartbeat
    from prismor.runtime import hooks
    monkeypatch.setattr(hooks, "coverage", lambda ws: {
        "claude": {"project": False, "global": True, "foreign": False},
        "codex": {"project": False, "global": True, "foreign": False},
    })
    monkeypatch.setattr(hooks, "hook_installed", lambda a, scope, ws: False)
    monkeypatch.setattr(hooks, "prismor_hook_events", lambda a, scope, ws: [])
    rows = [{"agent": "claude", "scope": "global", "configured": True, "mode": "enforce"},
            {"agent": "codex", "scope": "global", "configured": True, "mode": "enforce"}]
    monkeypatch.setattr(hooks, "hook_health", lambda ws, **kw: rows)
    assert heartbeat.device_status_record()["detail"]["mode"] == "enforce"
    rows[1]["mode"] = "observe"
    assert heartbeat.device_status_record()["detail"]["mode"] == "mixed"
    monkeypatch.setattr(hooks, "hook_health", lambda ws, **kw: [])
    assert "mode" not in heartbeat.device_status_record()["detail"]


def test_status_record_once_sends_once_and_keeps_the_hourly_cadence(monkeypatch):
    from prismor.runtime.enterprise import heartbeat
    assert heartbeat.status_record_once() is None  # not enrolled
    _enroll()
    monkeypatch.setattr(heartbeat, "device_status_record", lambda ws=None: {"type": "device_status"})
    assert heartbeat.status_record_once() == {"type": "device_status"}
    assert heartbeat.status_record_once() is None
    assert heartbeat.status_record_once(force=True) == {"type": "device_status"}  # enroll re-sends
    # The heartbeat does not send another within the hour.
    sent = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **kw: sent.extend(recs))
    heartbeat.record_call(agent="claude", session_id="s1")
    heartbeat.maybe_flush(now=time.time() + heartbeat.FLUSH_INTERVAL + 1)
    assert [r["type"] for r in sent].count("device_status") == 0
