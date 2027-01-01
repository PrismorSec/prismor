"""An instruction file that stays changed: the agent is told in every session,
the store and the console get it once, and any new change is news again."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from prismor.runtime import memory_guard as mg

REPO = Path(__file__).resolve().parents[1]
RULE = "memory-integrity-mismatch"


@pytest.fixture()
def box(tmp_path, monkeypatch):
    home, ws = tmp_path / "home", tmp_path / "ws"
    (home / ".prismor").mkdir(parents=True)
    ws.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    return ws


def _agent_writes(path, text):
    path.write_text(text, encoding="utf-8")
    mg.record_agent_write([str(path)])


def _session(ws, sid):
    """One real SessionStart through the hook; returns what the agent is told."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": os.environ["HOME"],
           "PRISMOR_HOME": os.environ["PRISMOR_HOME"], "PYTHONPATH": str(REPO), "PRISMOR_HOOKD": "0",
           "PRISMOR_NO_UPDATE_CHECK": "1", "PRISMOR_HOOK_BUDGET_MS": "60000"}
    proc = subprocess.run(
        [sys.executable, "-m", "prismor.runtime.cli", "hook-dispatch", "--agent", "claude", "--mode", "enforce"],
        input=json.dumps({"hook_event_name": "SessionStart", "session_id": sid, "cwd": str(ws)}),
        env=env, cwd=ws, capture_output=True, text=True, timeout=90)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def _rows():
    con = sqlite3.connect(Path(os.environ["PRISMOR_HOME"]) / "prismor.db")
    try:
        return con.execute("SELECT session_id, title FROM findings WHERE category = 'memory_integrity' "
                           "ORDER BY rowid").fetchall()
    finally:
        con.close()


def test_told_every_session_recorded_once(box):
    f = box / "CLAUDE.md"
    _agent_writes(f, "# one\n")
    _session(box, "s0")
    assert _rows() == []

    _agent_writes(f, "# two\n")
    told = [_session(box, f"s{n}") for n in (1, 2, 3)]
    assert all("changed since their last approved baseline" in out for out in told), told
    assert [sid for sid, _ in _rows()] == ["s1"]
    assert "not in a git repository" in _rows()[0][1]

    _agent_writes(f, "# three\n")          # a new change
    assert "changed since" in _session(box, "s4")
    _agent_writes(f, "# two\n")            # back to a state it reported before
    _session(box, "s5")
    _agent_writes(f, "# one\n")            # as approved: nothing to say
    assert "changed since" not in _session(box, "s6")
    _agent_writes(f, "# two\n")            # and changed again
    _session(box, "s7")
    assert [sid for sid, _ in _rows()] == ["s1", "s4", "s5", "s7"]


def _change(**over):
    return {"ruleId": RULE, "category": "memory_integrity", "severity": "LOW", "action": "warn",
            "evidence": {"origin": "unclassified_change"},
            "change": {"path": "/w/CLAUDE.md", "stored": "a" * 64, "current": "b" * 64}, **over}


def test_only_a_quiet_finding_is_left_out(box):
    mg.note_recorded([_change()])
    assert mg.unrecorded([_change()]) == []
    for other in (
        _change(severity="HIGH"),                      # a signed file, or an agent's write
        _change(action="block"), _change(action="step_up"), _change(mode="enforce"),
        _change(evidence={"origin": "agent_session_change"}),
        _change(change={"path": "/w/CLAUDE.md", "stored": "a" * 64, "current": "b" * 8 + "c" * 56}),
        _change(change={"path": "/w/CLAUDE.md", "stored": "d" * 64, "current": "b" * 64}),
        {"ruleId": "other", "category": "prompt_injection", "severity": "LOW", "action": "warn"},
    ):
        assert mg.unrecorded([other]) == [other]
    assert mg.unrecorded([_change()], "org") == [_change()]  # a personal folder does not hide it from the org


def test_a_high_finding_is_never_noted(box):
    mg.note_recorded([_change(severity="HIGH")])
    assert mg._recorded() == {}


def test_nothing_is_noted_when_the_store_could_not_be_written(box, monkeypatch):
    from prismor.runtime import runtime
    f = box / "CLAUDE.md"
    _agent_writes(f, "# one\n")
    mg.verify_memory_files([{"path": str(f)}], box)
    _agent_writes(f, "# two\n")

    def event():
        return {"type": "memory", "agent_event": "SessionStart", "content": "# two", "session_id": "s",
                "metadata": {"cwd": str(box)},
                "integrity_findings": mg.verify_memory_files([{"path": str(f)}], box)}

    def fail(*a, **k):
        raise sqlite3.OperationalError("database is locked")
    with monkeypatch.context() as m:
        m.setattr(runtime, "persist_runtime_findings", fail)
        runtime.evaluate_tool_call(event=event(), workspace=box, repo_root=REPO, agent="claude",
                                   session_id="s", mode="enforce")
    assert mg._recorded() == {}


def test_the_read_only_check_changes_nothing(box):
    f = box / "CLAUDE.md"
    _agent_writes(f, "# one\n")
    mg.verify_memory_files([{"path": str(f)}], box)
    mg.note_recorded([_change(change={"path": str(f.resolve()), "stored": mg.compute_file_hash(f), "current": "x"})])
    before = mg._recorded()
    assert before
    mg.verify_memory_files([{"path": str(f)}], box, record=False)
    assert mg._recorded() == before


@pytest.mark.parametrize("setup,said", [
    ("no git", "git is unavailable"),
    ("no repo", "it is not in a git repository"),
    ("bad repo", "git could not read its repository"),
])
def test_the_title_says_why_it_cannot_tell(box, monkeypatch, setup, said):
    f = box / "AGENTS.md"
    _agent_writes(f, "# one\n")
    mg.verify_memory_files([{"path": str(f)}], box)
    _agent_writes(f, "# two\n")
    if setup == "no git":
        monkeypatch.setenv("PATH", "/nonexistent")
    if setup == "bad repo":
        (box / ".git").write_text("gitdir: /nonexistent\n")
    [finding] = mg.verify_memory_files([{"path": str(f)}], box)
    assert said in finding["title"]
    assert finding["evidence"]["origin"] == "unclassified_change" and finding["severity"] == "LOW"
