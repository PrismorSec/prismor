"""analyze without the judge, quiet judge errors, subagent transcripts, friction noise."""

import argparse
import json
import sqlite3
import subprocess

from prismor.runtime import cli, devlog, semantic_guard
from prismor.runtime.semantic_guard_v2 import judge_time_left


def test_analyze_judges_only_with_semantic(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(cli, "load_input_events", lambda *a, **k: [])
    monkeypatch.setattr(cli, "analyze_events", lambda *a, **k: seen.append(judge_time_left()) or {})
    monkeypatch.setattr(cli, "emit", lambda *a, **k: None)
    for semantic in (False, True):
        cli._cmd_analyze(argparse.Namespace(input="x", file=None, json=True, sarif=False, semantic=semantic),
                         workspace=tmp_path, repo_root=tmp_path)
    assert seen == [0, None]


def test_judge_timeout_does_not_dump_the_prompt(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    for text in ("first document", "second document"):
        exc = subprocess.TimeoutExpired(["claude", "-p", text, "--system-prompt", "line\n" * 50], 20.0)
        semantic_guard.note_judge_error("claude", f"batch failed: {exc!r}")
    err = capsys.readouterr().err
    assert err == "[prismor] judge (claude) fell back to heuristics: batch failed: timed out after 20s\n"


def test_reading_a_log_is_not_a_failure_but_running_tests_is():
    for cmd in ('tail -6 t.output', 'grep -E "FAILED|passed" t.output | sed "s/ - .*//"', "cd /x && git log -3"):
        assert devlog._only_reads(cmd), cmd
    for cmd in ("python -m pytest -q | tail -5", "cargo test > t.out; grep -E ^t t.out", "git push"):
        assert not devlog._only_reads(cmd), cmd
    for text in ("Permission for this action was denied by the Claude Code auto mode classifier.",
                 "The server-side auto mode classifier gave no verdict for Bash"):
        assert devlog._DENIAL.match(text), text


def _row(call_id, command, kind="user"):
    use = {"type": "assistant", "timestamp": f"t{call_id}", "message": {"content": [
        {"type": "tool_use", "id": call_id, "name": "Bash", "input": {"command": command}}]}}
    done = {"type": kind, "message": {"content": [
        {"type": "tool_result", "tool_use_id": call_id, "is_error": True, "content": "boom"}]}}
    return json.dumps(use) + "\n" + json.dumps(done) + "\n"


def test_subagent_calls_are_part_of_the_session(monkeypatch, tmp_path):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    main = tmp_path / "s.jsonl"
    main.write_text(_row("1", "make build"))
    subs = tmp_path / "s" / "subagents"
    subs.mkdir(parents=True)
    # each fails the same command once: not a loop; call 1 is a fork's copy of the parent
    for name, call_id in (("agent-a", "2"), ("agent-b", "3"), ("agent-c", "4")):
        (subs / f"{name}.jsonl").write_text(_row("1", "make build") + _row(call_id, "make lint"))
    monkeypatch.setattr(devlog, "_db", lambda: sqlite3.connect(":memory:"))
    monkeypatch.setattr(devlog, "_transcript_path", lambda conn, sid: str(main))
    monkeypatch.setattr(devlog, "_tokens_between", lambda *a: 0)
    out = devlog.rca("s")
    assert (out["calls"], out["failures"], out["loops"]) == (4, 4, [])


def test_friction_says_when_the_session_cap_cut_the_window():
    base = {"days": 14, "sessions": 40, "patterns": [{"agentsMd": "- x"}]}
    assert "newest 40 sessions of the last 14 days" in devlog.format_friction({**base, "capped": True})
    assert "last 14 days (40 sessions)" in devlog.format_friction({**base, "capped": False})
