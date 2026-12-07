"""settings.second_check: a judge the owner runs on this machine may quiet a
pattern-rule block. It can never add a block, and every way it can fail leaves
the block where it was."""
from __future__ import annotations

import json
import os
import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path

import pytest
import yaml

from prismor.runtime import second_check
from prismor.runtime.policy_engine import PolicyEngine
from prismor.runtime.runtime import evaluate_tool_call

pytestmark = pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="needs unix sockets")

EVENT = {"agent_event": "PreToolUse", "type": "shell", "command": "x",
         "metadata": {"raw": {"tool_use_id": "t1", "transcript_path": "/s.jsonl", "tool_name": "Bash",
                              "tool_input": {"command": "x"}, "cwd": "/w", "secret_extra": "not sent"}}}
ON, FLOOR = {"floor": False, "source": "user"}, {"floor": True, "source": "user"}


def finding(rule="db-drop", category="db_modification", **over):
    return {"ruleId": rule, "category": category, "severity": "HIGH", "title": "t", "pattern": "x",
            "action": "block", "mode": "enforce", **over}


@pytest.fixture
def home(monkeypatch):
    d = tempfile.mkdtemp(dir="/tmp", prefix="psc")       # a unix socket path must stay short
    monkeypatch.setenv("PRISMOR_HOME", d)
    yield Path(d)
    shutil.rmtree(d, ignore_errors=True)


@pytest.fixture
def judge(home):
    """A judge on the socket. `judge.reply` is what it answers; `judge.asked` is every request it got."""
    srv = socket.socket(socket.AF_UNIX)
    old = os.umask(0o077)
    srv.bind(str(home / "second-check.sock"))
    os.umask(old)
    srv.listen(4)
    state = type("Judge", (), {"reply": b'{"quiet": true}\n', "asked": [], "delay": 0.0})()

    def loop():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            with conn:
                state.asked.append(json.loads(conn.makefile().readline()))
                time.sleep(state.delay)
                try:
                    conn.sendall(state.reply)
                except OSError:
                    pass
    threading.Thread(target=loop, daemon=True).start()
    yield state
    srv.close()


def quieted(findings):
    return [f.get("exempted") == "second-check" and f["mode"] == "observe" for f in findings]


def test_off_by_default_and_only_true_turns_it_on():
    assert second_check.config(None) is None and second_check.config({"enabled": "yes"}) is None
    assert second_check.config({"enabled": True}, "user") == ON
    assert second_check.config({"enabled": True, "floor": True}, "user") == FLOOR


def test_a_quiet_answer_downgrades_the_block_and_keeps_the_finding(judge):
    out = second_check.apply([finding(), finding("note", mode="observe")], EVENT, ON, agent="claude", session_id="s")
    assert quieted(out) == [True, False] and out[0]["decidedBy"] == "local second check"
    (req,) = judge.asked
    assert req["raw"] == {k: v for k, v in EVENT["metadata"]["raw"].items() if k != "secret_extra"}
    assert req["findings"] == [{"ruleId": "db-drop", "category": "db_modification", "severity": "HIGH", "title": "t"}]


@pytest.mark.parametrize("reply", [b'{"quiet": false}\n', b'{"quiet": "true"}\n', b'{"quiet": 1}\n', b'[true]\n',
                                   b'not json\n', b''])
def test_any_other_answer_leaves_the_block(judge, reply):
    judge.reply = reply
    assert quieted(second_check.apply([finding()], EVENT, ON)) == [False]
    assert len(judge.asked) == 1


def test_no_judge_or_a_slow_one_leaves_the_block(home, judge, monkeypatch):
    monkeypatch.setattr(second_check, "_TIMEOUT_S", 0.3)
    judge.delay = 1.0
    assert quieted(second_check.apply([finding()], EVENT, ON)) == [False]
    os.remove(home / "second-check.sock")
    assert quieted(second_check.apply([finding()], EVENT, ON)) == [False]


def test_no_time_left_in_the_hook_means_no_question(judge, monkeypatch):
    from prismor.runtime import hook_failclosed
    monkeypatch.setattr(hook_failclosed, "time_left", lambda: 1.6)
    assert quieted(second_check.apply([finding()], EVENT, ON)) == [False] and not judge.asked


@pytest.mark.parametrize("f", [
    finding("prismor-self-edit", "security_bypass"),                 # self-protection
    finding("audit-trail-tampering", "persistence"),                 # self-protection in a relaxable category
    finding("git-push-protected-branch", "change_control"),          # the owner's policy
    finding("claude-session-transcript-access", "secret_access"),    # the record the judge reads
    finding("x", "prompt_injection"),                                # a category outside the list
    finding(pattern=None),                                           # not a text pattern (install, taint, integrity)
    finding(ruleId=""),
    finding(authoritative=True),                                     # an org decision
    finding(decidedBy="org user deny"),                              # an explicit deny
    finding(action="step_up"),                                       # the owner asked to be asked
    finding(rateLimit={"limit": 1}),
    finding("destructive-command", "destructive_command"),           # safety floor, floor not turned on
    finding("x", "remote_execution"),
    finding("rce-canary", "rce_canary"),
])
def test_what_a_judge_is_never_asked_about(judge, f):
    assert quieted(second_check.apply([f], EVENT, ON)) == [False]
    assert quieted(second_check.apply([finding(), f], EVENT, ON)) == [False, False]     # one unquietable block: no question
    assert not judge.asked


def test_floor_rules_only_with_floor_true(judge):
    f = finding("destructive-command", "destructive_command")
    assert quieted(second_check.apply([f], EVENT, FLOOR)) == [True]
    # Self-protection stays out even then.
    assert quieted(second_check.apply([finding("prismor-self-edit", "security_bypass")], EVENT, FLOOR)) == [False]


def test_nothing_to_quiet_means_no_question(judge):
    post = {**EVENT, "agent_event": "PostToolUse"}
    assert second_check.apply([finding(mode="observe")], EVENT, ON)[0]["mode"] == "observe"
    assert quieted(second_check.apply([finding()], post, ON)) == [False]
    assert quieted(second_check.apply([finding(contextInert=True)], EVENT, ON)) == [False]
    assert not judge.asked


def test_a_subagent_call_is_not_asked(judge):
    sub = {**EVENT, "metadata": {"raw": {**EVENT["metadata"]["raw"], "agent_id": "a1"}}}
    assert quieted(second_check.apply([finding()], sub, ON)) == [False] and not judge.asked


def test_an_enrolled_device_needs_the_org_to_turn_it_on(judge, monkeypatch):
    from prismor.runtime.enterprise import identity
    monkeypatch.setattr(identity, "is_enrolled", lambda: True)
    assert quieted(second_check.apply([finding()], EVENT, ON)) == [False] and not judge.asked
    assert quieted(second_check.apply([finding()], EVENT, {"floor": False, "source": "remote"})) == [True]


@pytest.mark.parametrize("spoil", ["open to others", "a plain file"])
def test_a_socket_that_is_not_the_owners_is_ignored(home, judge, spoil):
    path = home / "second-check.sock"
    if spoil == "open to others":
        os.chmod(path, 0o666)
    else:
        os.remove(path)
        path.write_text("x")
    assert quieted(second_check.apply([finding()], EVENT, ON)) == [False] and not judge.asked


def _policy(path: Path, block):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump({"settings": {"second_check": block}}))


def test_a_repo_file_cannot_turn_it_on_but_the_users_file_can(home, tmp_path):
    ws = tmp_path / "ws"
    _policy(ws / ".prismor" / "policy.yaml", {"enabled": True, "floor": True})
    assert PolicyEngine(workspace=ws).second_check is None
    _policy(home / "policy.yaml", {"enabled": True})
    assert PolicyEngine(workspace=ws).second_check == ON


def test_through_the_hook_path_a_floor_block_is_quieted_only_when_the_judge_says_so(home, judge, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    command = "shutdown " + "-h now"
    event = {"ts": "2026-12-07T00:00:00Z", "session_id": "s1", "agent": "claude", "agent_event": "PreToolUse",
             "type": "shell", "command": command,
             "metadata": {"tool_name": "Bash", "cwd": str(ws),
                          "raw": {"tool_use_id": "t9", "tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(ws)}}}

    def run():
        return evaluate_tool_call(event=json.loads(json.dumps(event)), workspace=ws, agent="claude", mode="enforce",
                                  session_id="s1", persist=False)
    assert run().blocking["ruleId"] == "destructive-command" and not judge.asked      # setting off
    _policy(home / "policy.yaml", {"enabled": True})
    assert run().blocking is not None and not judge.asked                             # on, but it is a floor rule
    _policy(home / "policy.yaml", {"enabled": True, "floor": True})
    judge.reply = b'{"quiet": false}\n'
    assert run().blocking is not None and len(judge.asked) == 1
    judge.reply = b'{"quiet": true}\n'
    d = run()
    assert d.blocking is None and d.allow
    assert [f["exempted"] for f in d.findings if f.get("ruleId") == "destructive-command"] == ["second-check"]
