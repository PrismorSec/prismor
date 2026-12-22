"""A call the warm server took but never answered runs again in-process with every
protection, and a parallel call holding the session lock cannot stall a hook."""
import glob
import json
import os
import shutil
import sqlite3
import sys
import time
from pathlib import Path

import pytest

fcntl = pytest.importorskip("fcntl")
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_hookd import PAYLOADS, Box  # noqa: E402

from prismor.runtime import hook_dispatch, hookd, sandbox, store  # noqa: E402

# The client gives up on the server at once, while the fork goes on and takes
# the call's claim: what the client sees when the watchdog kills the fork.
NO_ANSWER = {"PRISMOR_HOOKD_TIMEOUT": "0.001"}


@pytest.fixture
def box():
    b = Box(True)
    b.env.update(NO_ANSWER)
    yield b
    for p in (b.home, b.ws):
        shutil.rmtree(p, ignore_errors=True)


def _start_server(box):
    box.run(0, "PreToolUse", "Read", {"file_path": "x"}, session="warm")
    deadline = time.time() + 30
    while not box.socket_path() and time.time() < deadline:
        time.sleep(0.1)
    assert box.socket_path()
    # A served call leaves a claim; make sure the server is the one taking them.
    box.run(1, "PreToolUse", "Read", {"file_path": "x"}, session="warm")


@pytest.mark.skipif(not sandbox.supported(), reason="no OS sandbox here")
def test_second_run_is_still_sandboxed(box):
    (box.ws / ".prismor").mkdir()
    (box.ws / ".prismor" / "policy.yaml").write_text(
        'version: "1.0"\nsettings:\n  sandbox:\n    enabled: true\n    mode: enforce\nrules: []\n')
    _start_server(box)
    for i in range(3):
        r = box.run(f"s{i}", "PreToolUse", "Bash", {"command": "ls"}, session="sbx")
        assert r.returncode == 2 or "sandbox" in json.dumps(
            json.loads(r.stdout)["hookSpecificOutput"]["updatedInput"]), (r.stdout, r.stderr)


def test_second_run_keeps_the_claim_and_a_second_install_does_not(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    payload = {"tool_use_id": "t1", "session_id": "s", "hook_event_name": "PreToolUse"}
    assert hook_dispatch._claim_hook_call(payload, "claude")
    assert not hook_dispatch._claim_hook_call(payload, "claude")
    monkeypatch.setattr(hookd, "SENT", True)
    assert hook_dispatch._claim_hook_call(payload, "claude")
    # It records only if the first run died before it had.
    assert not hook_dispatch._first_run_recorded(payload, "claude")
    hook_dispatch._share_console_events(payload, "claude", True, [], None)
    assert hook_dispatch._first_run_recorded(payload, "claude")


def test_a_call_the_server_did_record_is_stored_once(box):
    _start_server(box)
    event, tool, tool_input = PAYLOADS[0]
    # Served and recorded first, then run again: with both alive at once the
    # count would depend on which is faster.
    del box.env["PRISMOR_HOOKD_TIMEOUT"]
    assert box.run("d", event, tool, tool_input, session="dbl").returncode == 2
    box.env.update(NO_ANSWER)
    assert box.run("d", event, tool, tool_input, session="dbl").returncode == 2
    time.sleep(1)
    for name in ("dbl.jsonl", "trail.jsonl"):
        [path] = glob.glob(str(box.home / "**" / name), recursive=True)
        assert sum("dbl" in line for line in Path(path).read_text().splitlines()) == 1, name


@pytest.mark.parametrize("event", ["PreToolUse", "PostToolUse"])
def test_a_held_session_lock_does_not_refuse_a_call(event):
    box = Box(False)
    box.env["PRISMOR_HOOK_BUDGET_MS"] = "6000"
    try:
        box.run(1, event, "Bash", {"command": "git status"}, session="held")
        [path] = glob.glob(str(box.home / "**" / "held.snapshot.lock.lock"), recursive=True)
        with open(path, "a+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            r = box.run(2, event, "Bash", {"command": "git status"}, session="held")
        assert r.returncode == 0 and "time budget" not in r.stderr, r.stderr
        # Skipped, not lost: the next call analyses and stores what was logged.
        box.run(3, event, "Bash", {"command": "git status"}, session="held")
        db = glob.glob(str(box.home / "**" / "prismor.db"), recursive=True)[0]
        n = sqlite3.connect(db).execute("SELECT count(*) FROM events WHERE session_id = 'held'").fetchone()[0]
        assert n == 3
    finally:
        for p in (box.home, box.ws):
            shutil.rmtree(p, ignore_errors=True)


def test_bounded_lock_reports_busy_and_passes_errors_through(tmp_path):
    with store.file_lock(tmp_path / "x") as got:
        assert got is True
        with store.file_lock(tmp_path / "x", 0.05) as second:
            assert second is False
    with pytest.raises(OSError, match="from the body"):
        with store.file_lock(tmp_path / "x", 0.05) as got:
            assert got is True
            raise OSError("from the body")
