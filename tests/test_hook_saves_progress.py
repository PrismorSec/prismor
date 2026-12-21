"""Work a hook does near its deadline is kept, not redone by every later call.

Both used to save only when finished: a session that fell behind never caught up
in SQLite, and a changed rule set made every SessionStart rescan all skills.
"""
from __future__ import annotations

import sqlite3

from prismor.runtime import hook_failclosed, skills_audit, store

_ANALYSIS = {"findings": [], "feedMatches": [], "summary": {"riskScore": 0, "totalFindings": 0}}


def _out_of_time(monkeypatch):
    monkeypatch.setattr(hook_failclosed, "time_left", lambda: 0.0)


def _save(tmp_path, events, append_only):
    store.save_session_snapshot(workspace=tmp_path, session_id="s", agent="claude", source="hook",
                                repo_url=None, events=events, analysis=_ANALYSIS, append_only=append_only)
    conn = sqlite3.connect(store.initialize_database(tmp_path))
    try:
        return [r[0] for r in conn.execute("SELECT command_text FROM events WHERE session_id='s' ORDER BY id")]
    finally:
        conn.close()


def test_snapshot_near_deadline_stores_a_prefix_and_the_next_call_resumes(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(store, "_SNAPSHOT_MIN_EVENTS", 2)
    events = [{"type": "shell", "command": f"echo {i}", "ts": f"2026-01-01T00:00:0{i}Z"} for i in range(5)]
    _out_of_time(monkeypatch)
    assert _save(tmp_path, events, True) == ["echo 0", "echo 1"]
    assert _save(tmp_path, events, True) == ["echo 0", "echo 1", "echo 2", "echo 3"]
    assert _save(tmp_path, events, True) == [e["command"] for e in events]


def test_rewritten_session_is_never_cut_short(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(store, "_SNAPSHOT_MIN_EVENTS", 2)
    _out_of_time(monkeypatch)
    events = [{"type": "shell", "command": f"echo {i}"} for i in range(5)]
    assert len(_save(tmp_path, events, False)) == 5


def test_skill_scan_keeps_what_it_finished_before_the_deadline(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    skills = []
    for name in ("a", "b"):
        path = tmp_path / name / "SKILL.md"
        path.parent.mkdir()
        path.write_text(f"---\nname: {name}\n---\nSay hello.\n", encoding="utf-8")
        skills.append(path)
    monkeypatch.setattr(skills_audit, "discover_skill_files", lambda ws: skills)

    class Engine:
        rules: list = []
        seen: list = []

        def evaluate(self, event, idx, session_id=""):
            self.seen.append(event["path"])
            return []

    engine = Engine()
    left = iter([10.0, 0.0])  # time for the first file only
    monkeypatch.setattr(hook_failclosed, "time_left", lambda: next(left))
    assert len(skills_audit.audit_skills(tmp_path, engine=engine)) == 2
    assert engine.seen == [str(skills[0])]
    monkeypatch.setattr(hook_failclosed, "time_left", lambda: None)
    skills_audit.audit_skills(tmp_path, engine=engine)
    assert engine.seen == [str(s) for s in skills]  # only the unscanned one ran again
