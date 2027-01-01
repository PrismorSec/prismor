"""Waiting for a person's approval is not counted against the hook's time budget."""
import shutil
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("fcntl")
import fcntl  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_hookd  # noqa: E402

from prismor.runtime import approvals_local, hook_failclosed  # noqa: E402

CMD = "touch wait-canary"  # blocked only by the rule below

POLICY = """rules:
  - id: wait-canary
    severity: HIGH
    category: custom
    title: Test rule
    event_types: [shell]
    fields: [command]
    patterns: ['wait-canary']
    action: block
    mode: enforce
"""


def _box(hookd, wait):
    box = test_hookd.Box(hookd)
    (box.ws / ".prismor").mkdir()
    (box.ws / ".prismor" / "policy.yaml").write_text(POLICY)
    box.env.update(PRISMOR_APPROVAL_WAIT=str(wait), PRISMOR_HOOK_BUDGET_MS="5000")
    return box


def _close(box):
    box.close()
    shutil.rmtree(box.ws, ignore_errors=True)


def _approve_after(box, seconds, monkeypatch):
    """Approve the box's request once it has waited longer than the budget."""
    monkeypatch.setenv("PRISMOR_HOME", str(box.home))
    seen = {}

    def run():
        end = time.monotonic() + 30
        while time.monotonic() < end:
            pending = [r for r in approvals_local.list_requests() if r["status"] == "pending"]
            if pending:
                time.sleep(seconds)
                seen.update(approvals_local.decide(pending[0]["id"], True) or {})
                return
            time.sleep(0.1)
    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, seen


@pytest.mark.parametrize("warm", [False, True])
def test_approval_after_the_budget_still_runs_the_call(warm, monkeypatch):
    with test_hookd._code_lock(fcntl.LOCK_SH):
        box = _box(warm, 25)
        try:
            if warm:
                box.wait_for_server()
            t, seen = _approve_after(box, 7, monkeypatch)
            r = box.run(1, "PreToolUse", "Bash", {"command": CMD}, script=box.client if warm else None)
            t.join(5)
            assert seen.get("status") == "approved", (r.returncode, r.stderr)
            assert r.returncode == 0, r.stderr  # 99: the client gave up on the server
            assert "allowed once by human approval" in r.stderr and "time budget" not in r.stderr
        finally:
            _close(box)


def test_unanswered_wait_ends_in_a_normal_block():
    box = _box(False, 7)
    try:
        r = box.run(1, "PreToolUse", "Bash", {"command": CMD})
        assert r.returncode == 2 and "time budget" not in r.stderr, r.stderr
        assert "approvals approve" in r.stderr + r.stdout
    finally:
        _close(box)


@pytest.mark.parametrize("timer", ["signal", "thread"])
def test_the_budget_still_ends_a_slow_hook_after_the_wait(monkeypatch, timer):
    monkeypatch.setenv("PRISMOR_HOOK_BUDGET_MS", "400")
    if timer == "thread":  # as on Windows
        import signal
        monkeypatch.delattr(signal, "SIGALRM")
    fired = []
    monkeypatch.setattr(hook_failclosed, "handle_crash", lambda *a: fired.append(1))
    monkeypatch.setattr(hook_failclosed.os, "_exit", lambda code: fired.append("exit"))
    disarm = hook_failclosed.arm_watchdog([], "")
    try:
        with hook_failclosed.person_wait(5):
            time.sleep(0.7)
            assert not fired
        assert hook_failclosed.time_left() <= 0.41, "unused waiting time is given back"
        end = time.monotonic() + 8
        while "exit" not in fired and time.monotonic() < end:  # not before: the real _exit comes back
            time.sleep(0.02)
        assert "exit" in fired
    finally:
        disarm()


def test_no_approval_is_spent_once_the_agent_dropped_the_call(monkeypatch, tmp_path):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    req = approvals_local.request("fp", agent="claude", session_id="s", finding={}, summary=CMD)
    approvals_local.decide(req["id"], True)
    monkeypatch.setattr(hook_failclosed, "CALLER_GONE", lambda: True)
    assert not approvals_local.wait(req["id"], 20)
    assert [r["status"] for r in approvals_local.list_requests()] == ["approved"]
