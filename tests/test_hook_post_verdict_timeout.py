"""#1328: work done after the verdict cannot get a call refused, and a timeout in
the warm server is answered once."""
import json
import os
import shutil
import sqlite3
import sys
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("fcntl")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hookd import REPO, Box  # noqa: E402

from prismor.runtime import hook_failclosed, hookd, sandbox, store  # noqa: E402
from prismor.runtime.policy_engine import PolicyEngine  # noqa: E402

# The hook command with one function replaced by a loop that never ends.
_STUCK = """import os, sys, time
os.environ["PRISMOR_HOOK_T0"] = str(time.time())
sys.path.insert(0, {repo!r})
import prismor.runtime.{module} as m
def stuck(*a, **kw):
    while True:
        try:
            sum(range(1000))
        except Exception:
            pass
m.{target} = stuck
from prismor.runtime import runtime  # room for the verdict and the answer on a busy machine
runtime._NON_VERDICT_RESERVE_S = runtime._OUTPUT_RESERVE_S = 5.0
from prismor.runtime.immunity_cli import main
sys.exit(main())
"""


@pytest.fixture
def box():
    b = Box(False)
    yield b
    for p in (b.home, b.ws):
        shutil.rmtree(p, ignore_errors=True)


def _stuck(box, module, target):
    script = box.home / "stuck.py"
    script.write_text(_STUCK.format(repo=str(REPO), module=module, target=target))
    return script


def _timing(box):
    [db] = box.home.rglob("prismor.db")
    return json.loads(sqlite3.connect(db).execute(
        "SELECT detail_json FROM hook_timings ORDER BY rowid DESC").fetchone()[0])


@pytest.mark.parametrize("target,stage", [
    ("analysis:analyze_session_incremental", "session_analysis"), ("runtime:save_session_snapshot", "session_analysis"),
    ("runtime:_dispatch_telemetry", "telemetry_sinks"), ("enterprise.session_scope:note", "heartbeat")])
@pytest.mark.parametrize("event,command,code", [
    ("PreToolUse", "git status", 0), ("PreToolUse", "rm -rf /", 2), ("PostToolUse", "git status", 0)])
def test_stuck_bookkeeping_does_not_change_the_answer(box, target, stage, event, command, code):
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "12000"
    r = box.run(1, event, "Bash", {"command": command}, script=_stuck(box, *target.split(":")))
    assert r.returncode == code, r.stderr
    assert "time budget" not in r.stderr + r.stdout
    assert ("Prismor blocked this action" in r.stderr) == (code == 2)
    detail = _timing(box)
    assert f"{stage}:cut" in detail["degraded"] and "timed_out" not in detail


# The control plane takes the upload and never answers.
_HUNG_UPLOAD = """import os, sys, time, urllib.request
os.environ["PRISMOR_HOOK_T0"] = str(time.time())
sys.path.insert(0, {repo!r})
real = urllib.request.urlopen
def urlopen(req, *a, **kw):
    while "/api/telemetry/ingest" in getattr(req, "full_url", ""):
        time.sleep(0.05)
    return real(req, *a, **kw)
urllib.request.urlopen = urlopen
from prismor.runtime import runtime
runtime._OUTPUT_RESERVE_S = 5.0
from prismor.runtime.immunity_cli import main
sys.exit(main())
"""


def test_a_hung_upload_still_blocks_and_keeps_the_record(box):
    (box.home / "identity.json").write_text(json.dumps(
        {"device_key": "k", "device_id": "d", "org_id": "o", "api_base": "http://127.0.0.1:9"}))
    (box.ws / ".prismor").mkdir()
    (box.ws / ".prismor" / "policy.yaml").write_text(
        'version: "1.0"\nsettings:\n  outputs:\n    - type: prismor\nrules: []\n')
    script = box.home / "hung.py"
    script.write_text(_HUNG_UPLOAD.format(repo=str(REPO)))
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "12000"
    r = box.run(1, "PreToolUse", "Bash", {"command": "rm -rf /"}, script=script)
    assert r.returncode == 2 and "Prismor blocked this action" in r.stderr, r.stderr
    assert "telemetry_sinks:cut" in _timing(box)["degraded"]
    held = [json.loads(line) for f in box.home.glob("telemetry-*.jsonl") for line in f.read_text().splitlines()]
    assert any(rec.get("verdict") == "blocked" for rec in held), held


@pytest.mark.parametrize("left,given", [(8.0, 6.5), (1.0, 0.5)])
def test_record_keeping_gets_at_least_half_of_what_is_left(monkeypatch, left, given):
    from prismor.runtime import runtime
    monkeypatch.setenv("PRISMOR_HOOK_BUDGET_MS", str(int(left * 1000)))
    monkeypatch.setattr(hookd, "SENT", False)
    monkeypatch.delenv("PRISMOR_HOOK_T0", raising=False)
    seen = []
    disarm = hook_failclosed.arm_watchdog([], "")
    try:
        runtime._cut_if_slow("x", lambda: seen.append(hook_failclosed.time_left()))
    finally:
        disarm()
    assert given - 0.2 < seen[0] <= given


def test_what_a_cut_leaves_unsent_is_kept_for_the_next_call(tmp_path, monkeypatch):
    from prismor.runtime import runtime
    from prismor.runtime.cloaking import ledger
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    def cut(**kw):
        raise hook_failclosed.SoftDeadline
    monkeypatch.setattr(runtime, "_dispatch_telemetry", cut)
    monkeypatch.setattr(store, "transcript_refusals", lambda p: [{"uuid": "u1", "ts": "t", "category": "c"}])
    rec = {"source": "output", "action": "redacted", "name": "n", "ts": "t"}
    ledger.ledger_path().parent.mkdir(parents=True, exist_ok=True)
    ledger.requeue([rec, rec])
    who = dict(engine=None, workspace=tmp_path, agent="claude", session_id="s", subject=None)
    with pytest.raises(hook_failclosed.SoftDeadline):
        runtime._dispatch_cloak_ledger(**who)
    assert ledger.pending() == [rec, rec]
    with pytest.raises(hook_failclosed.SoftDeadline):
        runtime._dispatch_refusals(event={"metadata": {"raw": {"transcript_path": "p"}}}, **who)
    assert (store.prismor_home() / "cache" / "refusals-s.txt").read_text() == ""  # not marked seen


@pytest.mark.skipif(not sandbox.supported(), reason="no OS sandbox here")
def test_stuck_bookkeeping_keeps_the_sandbox(box):
    (box.ws / ".prismor").mkdir()
    (box.ws / ".prismor" / "policy.yaml").write_text(
        'version: "1.0"\nsettings:\n  sandbox:\n    enabled: true\n    mode: enforce\nrules: []\n')
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "12000"
    r = box.run(1, "PreToolUse", "Bash", {"command": "ls"},
                script=_stuck(box, "analysis", "analyze_session_incremental"))
    assert r.returncode == 0, r.stderr
    assert "sandbox" in json.dumps(json.loads(r.stdout)["hookSpecificOutput"]["updatedInput"])


def test_a_stuck_verdict_is_still_refused_and_names_its_stage(box):
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "3000"
    r = box.run(1, "PreToolUse", "Bash", {"command": "git status"},
                script=_stuck(box, "policy_engine", "PolicyEngine.evaluate"))
    assert r.returncode == 2 and "during stage: policy_eval" in r.stderr, r.stderr
    detail = _timing(box)
    assert detail["running_stage"] == "policy_eval" and detail["timed_out"] is True


def test_a_busy_database_does_not_refuse_a_call(box):
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "12000"
    box.run(1, "PreToolUse", "Bash", {"command": "git status"})
    [db] = box.home.rglob("prismor.db")
    con = sqlite3.connect(db, isolation_level=None)
    con.execute("BEGIN IMMEDIATE")
    try:
        r = box.run(2, "PreToolUse", "Bash", {"command": "git status"})
    finally:
        con.execute("ROLLBACK")
        con.close()
    assert r.returncode == 0 and "time budget" not in r.stderr, r.stderr


def test_the_warm_server_answers_a_timeout_only_when_it_refuses():
    box = Box(True)
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "1"  # every served call times out
    try:
        box.run(0, "PreToolUse", "Bash", {"command": "git status"}, session="warm")
        end = time.time() + 30
        while time.time() < end:  # client only: 99 means the server gave no answer
            r = box.run(1, "PreToolUse", "Bash", {"command": "git status"}, script=box.client)
            if r.returncode != 99:
                break
            time.sleep(0.3)
        assert r.returncode == 2 and "time budget" in r.stderr, (r.returncode, r.stderr)
        # "Not screened" is no answer to settle for: the call is run again.
        for event, tool in (("PostToolUse", "Bash"), ("PreToolUse", "Read")):
            assert box.run(2, event, tool, {"command": "git status"}, script=box.client).returncode == 99
    finally:
        box.close()


@pytest.mark.parametrize("agent,event,refused,code", [
    ("claude", "PreToolUse", True, 2), ("claude", "PostToolUse", False, 0), ("copilot", "PreToolUse", True, 0)])
def test_a_refusal_is_not_read_off_the_exit_code(monkeypatch, capsys, agent, event, refused, code):
    """0 is a pass for Claude and a deny for Copilot; the trail recorded both as blocked."""
    monkeypatch.setattr(hook_failclosed, "_DENIED", False)
    with pytest.raises(SystemExit) as exit_:
        hook_failclosed.handle_crash(["--agent", agent, "--mode", "enforce"], TimeoutError("x"),
                                     json.dumps({"hook_event_name": event, "tool_name": "Bash"}))
    assert exit_.value.code == code and hook_failclosed._DENIED is refused


def test_work_that_swallows_the_cut_still_meets_the_time_limit(box):
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "12000"
    script = _stuck(box, "analysis", "analyze_session_incremental")
    script.write_text(script.read_text().replace("except Exception", "except BaseException"))
    began = time.time()
    r = box.run(1, "PreToolUse", "Bash", {"command": "git status"}, script=script)
    assert r.returncode == 2 and "during stage: session_analysis" in r.stderr, r.stderr
    assert time.time() - began < 30


@pytest.mark.parametrize("event", ["PostToolUse", "PreToolUse"])
def test_an_unreadable_session_log_still_gets_a_decision(tmp_path, monkeypatch, event):
    from prismor.runtime import runtime
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    def unreadable(*a, **kw):
        raise OSError("gone")
    monkeypatch.setattr(runtime, "read_session_events_since", unreadable)
    decision = runtime.evaluate_tool_call(
        event=dict(_events(1)[0], agent_event=event, command="rm -rf /"), workspace=tmp_path,
        agent="claude", mode="enforce", session_id="s")
    assert decision.findings and decision.allow is (event == "PostToolUse")


def test_a_second_run_gets_what_is_left_of_the_budget(monkeypatch):
    monkeypatch.setenv("PRISMOR_HOOK_BUDGET_MS", "30000")
    for sent, used, low, high in ((False, 20, 25, 30), (True, 20, 5, 10.1), (True, 90, 3, 4)):
        monkeypatch.setattr(hookd, "SENT", sent)
        monkeypatch.setenv("PRISMOR_HOOK_T0", str(time.time() - used))
        disarm = hook_failclosed.arm_watchdog([], "")
        try:
            assert low < hook_failclosed.time_left() <= high
        finally:
            disarm()


@pytest.mark.skipif(threading.current_thread() is not threading.main_thread(), reason="needs SIGALRM")
def test_run_until_nests_and_gives_the_time_back(monkeypatch):
    monkeypatch.setenv("PRISMOR_HOOK_BUDGET_MS", "30000")
    monkeypatch.setattr(hookd, "SENT", False)
    done = []
    disarm = hook_failclosed.arm_watchdog([], "")
    try:
        def forever():
            while True:
                pass

        def outer():
            assert not hook_failclosed.run_until(0.7, forever)
            done.append("inner")
            assert 0 < hook_failclosed.time_left() <= 0.8
            forever()
        assert not hook_failclosed.run_until(29.0, outer)
        assert 25 < hook_failclosed.time_left() < 29.5
        with pytest.raises(ZeroDivisionError):  # an ordinary error still comes out
            hook_failclosed.run_until(1.0, lambda: 1 / 0)

        def brief(seconds):
            end = time.monotonic() + seconds
            while time.monotonic() < end:
                pass
        # Work that ends around when its 1 ms timer fires. The length sweeps 0
        # to 2 ms so a slow runner still sees both outcomes.
        cut = [hook_failclosed.run_until(hook_failclosed.time_left() - 0.001,
                                         lambda: brief(i % 21 / 10000))
               for i in range(1000)]
        assert len(set(cut)) == 2, "the race was not exercised"
        assert hook_failclosed.time_left() > 20
    finally:
        disarm()
    assert done == ["inner"]


def _events(n):
    return [{"type": "shell", "agent_event": "PreToolUse", "command": f"echo {i}",
             "ts": f"2026-01-01T00:00:{i:02d}Z", "metadata": {}} for i in range(n)]


def _state(ws, events):
    from prismor.runtime.analysis import analyze_session_incremental
    analyze_session_incremental(events, repo_root=ws, workspace=ws, session_id="s")
    return json.loads(store.session_analysis_path(ws, "s").read_text(encoding="utf-8"))


def test_an_event_cut_short_twice_is_given_up_on(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    real = PolicyEngine.evaluate

    def slow(self, event, index, **kw):
        if index == 1:
            raise hook_failclosed.SoftDeadline
        return real(self, event, index, **kw)

    monkeypatch.setattr(PolicyEngine, "evaluate", slow)
    monkeypatch.setattr(hook_failclosed, "_DEADLINE", time.monotonic() + 60)
    first = _state(tmp_path, _events(4))
    assert first["events"] == 1 and first["cut"] == 1 and "skipped" not in first
    second = _state(tmp_path, _events(4))
    assert second["events"] == 2 and second["skipped"] == [1] and "cut" not in second
    assert _state(tmp_path, _events(4))["events"] == 4


def test_an_error_while_sending_is_not_retried_for_ever(tmp_path, monkeypatch):
    from prismor.runtime import runtime
    from prismor.runtime.cloaking import ledger
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    sent = []

    def broken(**kw):
        sent.append(1)
        raise ValueError("bad row")
    monkeypatch.setattr(runtime, "_dispatch_telemetry", broken)
    monkeypatch.setattr(store, "transcript_refusals", lambda p: [{"uuid": "u1", "ts": "t", "category": "c"}])
    ledger.ledger_path().parent.mkdir(parents=True, exist_ok=True)
    ledger.requeue([{"source": "output", "action": "redacted", "name": "n", "ts": "t"}])
    who = dict(engine=None, workspace=tmp_path, agent="claude", session_id="s", subject=None)
    with pytest.raises(ValueError):
        runtime._dispatch_cloak_ledger(**who)
    assert ledger.pending() == []
    prompt = {"metadata": {"raw": {"transcript_path": "p"}}}
    with pytest.raises(ValueError):
        runtime._dispatch_refusals(event=prompt, **who)
    runtime._dispatch_refusals(event=prompt, **who)
    assert len(sent) == 2  # one ledger row, one refusal


def test_a_refusal_that_cannot_be_marked_is_not_sent(tmp_path, monkeypatch):
    from prismor.runtime import runtime
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    (store.prismor_home() / "cache" / "refusals-s.txt").mkdir(parents=True)  # cannot be opened
    sent = []
    monkeypatch.setattr(runtime, "_dispatch_telemetry", lambda **kw: sent.append(1))
    monkeypatch.setattr(store, "transcript_refusals", lambda p: [{"uuid": "u1", "ts": "t", "category": "c"}])
    runtime._dispatch_refusals(engine=None, event={"metadata": {"raw": {"transcript_path": "p"}}},
                               workspace=tmp_path, agent="claude", session_id="s", subject=None)
    assert sent == []
