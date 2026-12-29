"""A session uploaded only in part sends one content-free marker.

  * Calls on both sides of the org boundary, in either order → one marker.
  * All personal, all managed, not enrolled, revoked → none.
  * The marker names no folder, repo, reason or count.
"""
from __future__ import annotations

import http.server
import json
import os
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from prismor.runtime.enterprise import identity, session_scope

CALL = {"type": "shell", "agent_event": "PreToolUse", "command": "ls"}


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry", lambda recs, **k: out.extend(recs))
    return out


def _enroll(api_base="http://x"):
    identity.save_identity({"device_id": "d", "org_id": "o", "user_id": "u",
                            "device_key": "prism_dev_x", "org_name": "Acme", "api_base": api_base})


def _run(sides, session="s1", event=CALL):
    for managed in sides:
        session_scope.note(event, session_id=session, managed=managed, agent="claude")


@pytest.mark.parametrize("sides", [
    [True, False], [False, True], [True, True, False, False, True, False], [False, False, True, False],
])
def test_a_split_session_sends_one_marker(sent, sides):
    _enroll()
    _run(sides)
    (rec,) = sent
    assert (rec["type"], rec["category"], rec["session_id"], rec["count"]) == \
        ("agent_activity", "partial_session", "s1", 0)


@pytest.mark.parametrize("sides", [[False] * 5, [True] * 5])
def test_a_session_on_one_side_sends_nothing(sent, sides):
    _enroll()
    _run(sides)
    assert sent == []


def test_sessions_are_told_apart(sent):
    _enroll()
    _run([True], "org"), _run([False], "home")
    assert sent == []
    _run([False], "org")
    assert [r["session_id"] for r in sent] == ["org"]


def test_nothing_without_a_working_enrollment(sent):
    _run([True, False])
    _enroll()
    identity.mark_revoked("device deleted by admin", confirmed=True)
    _run([True, False])
    assert sent == []


def test_only_calls_and_prompts_count(sent):
    """Opening a session in a personal folder and working in the org repo loses nothing."""
    _enroll()
    _run([False], event={"type": "config", "agent_event": "SessionStart"})
    _run([False], event={**CALL, "agent_event": "PostToolUse"})
    _run([True])
    assert sent == []
    _run([False], event={"type": "prompt", "agent_event": "UserPromptSubmit"})
    assert len(sent) == 1


def test_marker_says_nothing_about_the_folder(sent, monkeypatch):
    from prismor.runtime.enterprise import workspace_scope
    _enroll()
    monkeypatch.setattr(workspace_scope, "org_managed_patterns", lambda: ["github.com/acme/*"])
    event = {**CALL, "path": "/home/me/secret-side-project/x", "metadata": {"cwd": "/home/me/secret-side-project"}}
    _run([True, False], event=event)
    (rec,) = sent
    assert set(rec) == {"schema", "event_id", "ts", "type", "verdict", "category", "title",
                        "agent", "session_id", "count", "redacted"}
    assert "side-project" not in json.dumps(rec) and "/home" not in json.dumps(rec)


def test_call_the_global_hook_already_sent_is_not_a_gap(sent, tmp_path, monkeypatch):
    """A project hook pinned to a personal parent folder also sees calls made in
    an org repo below it."""
    from prismor.runtime.enterprise import workspace_scope
    _enroll()
    repo = tmp_path / "parent" / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "src").mkdir()
    monkeypatch.setattr(workspace_scope, "is_managed", lambda w: w == repo)
    event = {**CALL, "metadata": {"cwd": str(repo / "src")}}
    _run([False, True, False], event=event)
    assert sent == []
    _run([False], event={**CALL, "metadata": {"cwd": str(tmp_path / "parent")}})
    assert len(sent) == 1


def test_parallel_calls_send_one_marker(sent):
    _enroll()
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(lambda i: _run([i % 2 == 0]), range(40)))
    assert len(sent) == 1


def test_state_stays_small(sent, monkeypatch):
    _enroll()
    monkeypatch.setattr(session_scope, "_KEEP", 3)
    for i in range(6):
        _run([True], f"s{i}")
    assert list(json.loads(session_scope._path().read_text())) == ["s3", "s4", "s5"]


def test_unreadable_state_never_raises(sent):
    _enroll()
    session_scope._path().write_text("[1, 2")
    _run([True, False])
    assert len(sent) == 1


@pytest.mark.parametrize("org_first", [True, False])
def test_real_hook_marks_a_split_session(tmp_path, org_first):
    """The hook as Claude Code runs it, one process per call, against a local
    server. With the org folder first nothing after it flushes a heartbeat, so
    the marker has to upload by itself."""
    events = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            events.extend(json.loads(self.rfile.read(int(self.headers["Content-Length"]))).get("events") or [])
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def do_GET(self):
            self.send_response(404)
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    org, home = tmp_path / "org", tmp_path / "side-project"
    for d in (org, home):
        d.mkdir()
    _enroll(f"http://127.0.0.1:{srv.server_port}")
    # No repo patterns: every folder is the org's except the one marked personal.
    (identity.prismor_home() / "workspace-scopes.json").write_text(json.dumps({str(home.resolve()): "personal"}))
    env = {k: v for k, v in os.environ.items() if k not in ("PRISMOR_WORKSPACE", "PRISMOR_WARDEN_WORKSPACE")}
    env.update(HOME=str(tmp_path), PYTHONPATH=str(Path(__file__).resolve().parents[1]))

    def call(cwd, n, session, prompt=False):
        payload = {"session_id": session, "cwd": str(cwd)}
        payload.update({"hook_event_name": "UserPromptSubmit", "prompt": "tidy my notes"} if prompt else {
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": f"echo {n}"}, "tool_use_id": f"{session}{n}"})
        done = subprocess.run(
            [sys.executable, "-m", "prismor.runtime.cli", "hook-dispatch", "--agent", "claude", "--mode", "observe"],
            input=json.dumps(payload), text=True, capture_output=True, env=env, cwd=str(cwd), timeout=60)
        assert done.returncode == 0, done.stderr

    try:
        first, second = (org, home) if org_first else (home, org)
        for n, cwd in enumerate([first, second, second]):
            call(cwd, n, "split")
        # Only a prompt on the personal side is still something left out.
        call(first, 3, "asked", prompt=not org_first)
        call(second, 4, "asked", prompt=org_first)
        call(home, 9, "private")
    finally:
        srv.shutdown()
    marks = [e for e in events if e.get("category") == "partial_session"]
    assert [m["session_id"] for m in marks] == ["split", "asked"]
    assert not any(w in json.dumps(events) for w in ("private", "side-project", "tidy my notes"))
