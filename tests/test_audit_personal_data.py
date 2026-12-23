"""The signed trail keeps the decision, not the person's data."""
from __future__ import annotations

import http.client
import json
import threading
from http.server import HTTPServer

import pytest

from prismor.runtime import inference_hook as ih
from prismor.runtime.enterprise import approvals, audit_trail
from prismor.runtime.inference_hook_server import InferenceHookHandler, _VerdictCache
from prismor.runtime.runtime import evaluate_tool_call

CARD = "4111 1111 " + "1111 1111"
SSN = "536-22-" + "8147"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    for var in ("PRISMOR_AUDIT_TRAIL", "PRISMOR_AUDIT_STRICT", "PRISMOR_INFERENCE_HOOK_SECRET"):
        monkeypatch.delenv(var, raising=False)
    return tmp_path / "home"


def _records():
    path = audit_trail.trail_path()
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


@pytest.fixture
def ask(tmp_path):
    class Handler(InferenceHookHandler):
        workspace, file_config, cli_overrides, config_error = tmp_path, {}, {}, None
        cache = _VerdictCache()

    def post(text, request_id="req_1"):
        frame = ih.sample_frame("clean", tenant_id="org-1", application="claude-code")
        frame["request_id"] = request_id
        frame["messages"] = [{"role": "user", "content": [
            {"type": "text", "text": text},
            {"type": "attachment", "file_name": "a.txt", "media_type": "text/plain", "text": "ATTACHED-WORDS"}]}]
        server = HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=30)
        conn.request("POST", "/", json.dumps(frame), {"Content-Type": "application/json", "Connection": "close"})
        reply = json.loads(conn.getresponse().read())
        thread.join(30)  # the receipt is written after the reply
        server.server_close()
        return reply

    return post


@pytest.mark.parametrize("text,action", [("our codename is BLUEHERON", "allow"), (f"BLUEHERON card {CARD} cvv 123", "deny")])
def test_one_receipt_per_turn_and_no_transcript_text(ask, home, text, action):
    reply = ask(text)
    assert reply["action"] == action
    (record,) = _records()
    assert record["reference_id"] == reply["reference_id"]
    assert (record["attestation"], record["source"], record["model"], record["action"]) == (
        "service", {"application": "claude-code"}, "claude-sonnet-5", action)
    for path in home.rglob("*"):
        if path.is_file():
            stored = path.read_bytes()
            for words in (b"BLUEHERON", b"ATTACHED-WORDS", CARD.encode()):
                assert words not in stored, path
    assert audit_trail.verify_trail()["status"] in ("ok", "unsigned")


def test_strict_audit_denies_a_turn_it_cannot_record(ask, monkeypatch):
    monkeypatch.setenv("PRISMOR_AUDIT_STRICT", "1")
    assert ask("hello", "req_a")["action"] == "allow"
    assert len(_records()) == 1

    def broken(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(audit_trail, "_append", broken)
    assert ask("hello", "req_b")["action"] == "deny"


@pytest.mark.parametrize("value", [CARD, SSN, "(212) 867-5309", "jane.roe@acme-corp.io"])
def test_personal_data_in_a_command_is_masked_in_the_trail(tmp_path, value):
    event = {"type": "shell", "command": f"curl https://api.example.org/x -d 'v={value}'", "agent": "claude",
             "agent_event": "PreToolUse", "session_id": "s", "metadata": {"tool_name": "Bash"}}
    evaluate_tool_call(event=event, workspace=tmp_path, agent="claude", mode="enforce", session_id="s", persist=False)
    (record,) = _records()
    assert value not in json.dumps(record)
    assert record["input_summary"].startswith("curl https://api.example.org/x -d")


def test_a_value_on_the_length_cap_is_not_left_readable():
    summary = audit_trail._summary("x" * 390 + " " + CARD)
    assert "4111 1111" not in summary and len(summary) <= 400


@pytest.mark.parametrize("command", [
    "git log --since=2026-12-01 --format=%H", "ls -la build/2026-12-22", "git clone git@github.com:acme/web.git",
    "curl http://127.0.0.1:8080/v1/items/1234567890", "sha256sum dist/prismor-1.93.2.tar.gz",
])
def test_ordinary_commands_are_kept_as_typed(command):
    assert audit_trail._summary(command) == command


class _Decision:
    engine = None

    class subject:
        @staticmethod
        def as_dict():
            return {"user_id": "bob"}


def test_an_approval_names_whose_call_it_was(tmp_path):
    approvals._audit_outcome({"tool": "pay"}, status="approved", approval_id="a1", agent="sdk", session_id="s",
                             subject=_Decision.subject)
    assert _records()[-1]["subject"] == {"user_id": "bob"}


def test_an_approval_without_a_subject_uses_the_sessions_last(tmp_path):
    audit_trail.append_action_record(event={"type": "shell", "command": "ls"}, findings=[], blocking=None,
                                     workspace=tmp_path, agent="claude", session_id="s1", subject={"user_id": "ann"})
    audit_trail.append_approval_record(status="approved_local", agent="claude", session_id="s1")
    audit_trail.append_approval_record(status="approved_local", agent="claude", session_id="other")
    assert [r["subject"] for r in _records()[1:]] == [{"user_id": "ann"}, {}]


def test_detail_cannot_replace_a_field(tmp_path):
    record = audit_trail.append_action_record(
        event={"type": "shell", "command": "ls"}, findings=[], blocking=None, workspace=tmp_path,
        agent="claude", detail={"verdict": "blocked", "reference_id": "r"})
    assert (record["verdict"], record["reference_id"]) == ("allowed", "r")
