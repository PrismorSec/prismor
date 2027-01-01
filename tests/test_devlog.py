"""prismor rca / blame / friction / session --changes, and the PostToolUseFailure
loop warning, over a synthetic Claude transcript and a fresh store
(conftest gives every test its own $PRISMOR_HOME)."""
import json
import os
import sqlite3
import sys
import pytest

from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import devlog
from prismor.runtime.store import initialize_database, prismor_home

SID = "s-devlog"


def _use(i, name, inp):
    return {"type": "assistant", "timestamp": f"2026-10-07T10:00:{i:02d}Z",
            "message": {"content": [{"type": "tool_use", "id": f"t{i}", "name": name, "input": inp}]}}


def _result(i, error=None, denied=False):
    rec = {"type": "user", "timestamp": f"2026-10-07T10:00:{i:02d}Z",
           "message": {"content": [{"type": "tool_result", "tool_use_id": f"t{i}",
                                    "is_error": bool(error), "content": error or "ok"}]}}
    if denied:
        rec["toolDenialKind"] = "hook"
    return rec


def _seed(tmp_path: Path, target: Path) -> None:
    edit = {"file_path": str(target), "old_string": "a = 1", "new_string": "a = 2"}
    undo = {"file_path": str(target), "old_string": "a = 2", "new_string": "a = 1"}
    recs = [{"type": "user", "gitBranch": "fix/x", "timestamp": "2026-10-07T10:00:00Z",
             "message": {"content": "make the tests pass"}}]
    recs += [_use(1, "Edit", edit), _result(1)]
    for i in (2, 3, 4):  # same failing command three times: a loop
        recs += [_use(i, "Bash", {"command": "pytest -q"}),
                 _result(i, "Exit code 1\nTraceback (most recent call last):\nImportError: no foo")]
    recs += [_use(5, "Bash", {"command": "cat .env"}), _result(5, "Blocked by policy", denied=True)]
    recs += [_use(6, "Edit", undo), _result(6), _use(7, "Bash", {"command": "pytest -q -x"}), _result(7)]
    transcript = tmp_path / "t.jsonl"
    transcript.write_text("\n".join(json.dumps(r) for r in recs))

    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    raw = lambda extra: json.dumps({"metadata": {"raw": {"transcript_path": str(transcript), **extra}}})
    conn.execute("INSERT INTO sessions (session_id, agent, source, workspace_path, started_at, updated_at) "
                 "VALUES (?, 'claude', 'hook', ?, datetime('now'), datetime('now'))", (SID, str(tmp_path)))
    conn.execute("INSERT INTO events (session_id, ts, type, agent_event, raw_json) VALUES (?, 't0', 'prompt', "
                 "'UserPromptSubmit', ?)", (SID, raw({"prompt": "make the tests pass"})))
    conn.execute("INSERT INTO events (session_id, ts, type, agent_event, path_text, raw_json) VALUES "
                 "(?, 't1', 'file_write', 'PostToolUse', ?, ?)",
                 (SID, str(target), raw({"tool_use_id": "t1", "tool_input": edit})))
    conn.commit()
    conn.close()


def test_rca_changes_blame(tmp_path):
    target = tmp_path / "mod.py"
    target.write_text("x = 0\na = 2\n")
    _seed(tmp_path, target)

    r = devlog.rca(SID)
    assert (r["failures"], r["denied"], r["branch"]) == (3, 1, "fix/x")
    assert r["firstFailure"]["error"] == "ImportError: no foo"
    assert [(l["detail"], l["count"]) for l in r["loops"]] == [("pytest -q", 3)]
    assert [v["path"] for v in r["reverts"]] == [str(target)]

    ch = devlog.changes(SID)
    f0 = ch["files"][0]
    assert (f0["path"], f0["writes"], f0["added"], f0["removed"]) == (str(target), 2, 2, 2)
    assert f0["diff"] == ["@@", "-a = 1", "+a = 2", "@@", "-a = 2", "+a = 1"]
    assert "- make the tests pass" in ch["prDescription"] and "`pytest -q -x`" in ch["prDescription"]

    hit = devlog.blame(str(target), line=2)
    assert hit["text"] == "a = 2" and hit["writes"][0]["prompt"] == "make the tests pass"
    assert hit["writes"][0]["diff"] == ["@@", "-a = 1", "+a = 2"]
    assert devlog.blame(str(target), line=1)["writes"] == []  # line 1 was never written by an agent
    assert [f["path"] for f in devlog.files("mod.py")["files"]] == [str(target)]

    f = devlog.friction(days=1)
    assert f["sessions"] == 1 and f["patterns"] == []  # one session is not a pattern


def test_friction_reads_a_transcript_again_only_when_it_changes(tmp_path, monkeypatch):
    initialize_database(tmp_path)
    fail = lambda i, cmd, err: "".join(json.dumps(r) + "\n" for r in (_use(i, "Bash", {"command": cmd}), _result(i, err)))
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    for sid in ("a", "b"):
        path = tmp_path / f"{sid}.jsonl"
        path.write_text(fail(1, "make", "no rule") + json.dumps(_use(2, "Bash", {"command": "ls"})) + "\n")
        conn.execute("INSERT INTO sessions (session_id, agent, source, workspace_path, started_at, updated_at) "
                     "VALUES (?, 'claude', 'hook', ?, datetime('now'), datetime('now'))", (sid, str(tmp_path)))
        conn.execute("INSERT INTO events (session_id, ts, type, raw_json) VALUES (?, 't', 'prompt', ?)",
                     (sid, json.dumps({"metadata": {"raw": {"transcript_path": str(path)}}})))
    conn.commit()
    conn.close()
    reads, read = [], devlog._from_transcript
    monkeypatch.setattr(devlog, "_from_transcript", lambda p, *a: reads.append(Path(p).name) or read(p, *a))
    counts = lambda: {p["command"]: (p["sessions"], p["failures"]) for p in devlog.friction(days=1)["patterns"]}

    assert counts() == counts() == {"make": (2, 2)}
    assert sorted(reads) == ["a.jsonl", "b.jsonl"]

    with open(tmp_path / "a.jsonl", "a") as fh:  # the session went on
        fh.write(fail(3, "make", "no rule"))
    assert counts() == {"make": (2, 3)} and reads[2:] == ["a.jsonl"]

    sub = tmp_path / "b" / "subagents" / "agent-1.jsonl"  # and one started a subagent
    sub.parent.mkdir(parents=True)
    sub.write_text(fail(4, "make", "no rule"))
    assert counts() == {"make": (2, 4)} and reads[3:] == ["b.jsonl", "agent-1.jsonl"]


def test_friction_leaves_out_failures_copied_into_a_forked_session(tmp_path, monkeypatch):
    # The rows a fork inherited are the parent's failures; counting them again would invent a pattern.
    from prismor.runtime import attribution
    path = tmp_path / "fork.jsonl"
    rows = [{**_use(1, "Bash", {"command": "make"}), "uuid": "u1"}, {**_result(1, "no rule"), "uuid": "u2"},
            {**_use(2, "Bash", {"command": "tox"}), "uuid": "u3"}, {**_result(2, "no env"), "uuid": "u4"}]
    path.write_text("\n".join(json.dumps(r) for r in rows))
    initialize_database(tmp_path)
    monkeypatch.setattr(devlog, "_transcript_path", lambda conn, sid: str(path))
    monkeypatch.setattr(attribution, "lineage", lambda t: {"from": "parent", "inherited": {"u1", "u2"}})
    assert devlog._failures("fork")[0] == [("tox", "Bash", "no env")]


def test_loop_warning_on_third_identical_failure():
    p = {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "make"}, "error": "Exit code 2\nno rule"}
    assert devlog.on_failure(p) is None and devlog.on_failure(p) is None
    out = devlog.on_failure(p)["hookSpecificOutput"]
    assert out["hookEventName"] == "PostToolUseFailure" and "failed 3 times" in out["additionalContext"]
    assert devlog.on_failure({**p, "tool_input": {"command": "make test"}}) is None  # different call


def test_claude_patch_wins_over_text_diff():
    patch = {"structuredPatch": [{"oldStart": 4, "oldLines": 1, "newStart": 4, "newLines": 1,
                                  "lines": ["-x = 1", "+x = 2"]}]}
    call = {"tool": "Write", "input": {"content": "whole new file"}}
    assert devlog._call_diff(call, patch) == ["@@ -4,1 +4,1 @@", "-x = 1", "+x = 2"]
    assert devlog._call_diff(call, {"type": "create", "structuredPatch": [], "content": "a\nb"}) == ["@@ new file", "+a", "+b"]
    # No result: text fallback, headed so "−0" isn't read as "nothing was removed".
    assert devlog._call_diff(call, None) == ["@@ previous content not recorded", "+whole new file"]


def test_asked_skips_injected_prompts():
    # A background task finishing arrives as a prompt; "asked:" must show what the person typed.
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, session_id TEXT, type TEXT, raw_json TEXT)")
    for p in ("fix the &gt; bug", "<task-notification><task-id>x</task-id></task-notification>", "  <agent-message>done"):
        conn.execute("INSERT INTO events (session_id, type, raw_json) VALUES ('s', 'prompt', ?)",
                     (json.dumps({"metadata": {"raw": {"prompt": p}}}),))
    assert devlog._asked(conn, "s", 99) == "fix the > bug"
    assert devlog._asked(conn, "s", 1) == ""


def test_default_session_skips_empty_replay(monkeypatch):
    from prismor.runtime import devlog
    monkeypatch.setattr(devlog, "session_calls", lambda sid: ([{"x": 1}] if sid == "live1" else [], {}))
    sess = [{"sessionId": "replay:a"}, {"sessionId": "live0"}, {"sessionId": "live1"}]
    assert devlog.default_session_id(sess) == "live1"
    assert devlog.default_session_id([{"sessionId": "replay:a"}]) == "replay:a"
    assert devlog.default_session_id([]) is None


def test_files_covers_pre_only_agents_and_multi_file_patches(tmp_path):
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    for sid, agent in (("s-claude", "claude"), ("s-agy", "antigravity")):
        conn.execute("INSERT INTO sessions (session_id, agent, source, started_at, updated_at) "
                     "VALUES (?, ?, 'hook', datetime('now'), datetime('now'))", (sid, agent))
    ins = lambda sid, ev, path, raw="{}": conn.execute(
        "INSERT INTO events (session_id, ts, type, agent_event, path_text, raw_json) "
        "VALUES (?, '2026-12-01T00:00:00Z', 'file_write', ?, ?, ?)", (sid, ev, path, raw))
    ins("s-claude", "PreToolUse", "/r/denied.py")          # no Post: a denied write, not a change
    ins("s-claude", "PostToolUse", "/r/a.py", json.dumps({"metadata": {"patch_paths": ["/r/a.py", "/r/b.py"]}}))
    ins("s-agy", "PreToolUse", "/r/agy.py")                # Antigravity never sends a Post
    conn.commit()
    conn.close()
    got = {f["path"]: f for f in devlog.files()["files"]}
    assert set(got) == {"/r/a.py", "/r/b.py", "/r/agy.py"}
    assert got["/r/agy.py"]["agents"] == ["antigravity"]


def test_blame_and_changes_cover_patch_files_and_non_claude_writes(tmp_path):
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    conn.execute("INSERT INTO sessions (session_id, agent, source, started_at, updated_at) "
                 "VALUES ('s-cx', 'codex', 'hook', datetime('now'), datetime('now'))")
    conn.execute("INSERT INTO sessions (session_id, agent, source, started_at, updated_at) "
                 "VALUES ('s-agy', 'antigravity', 'hook', datetime('now'), datetime('now'))")
    patch = "*** Begin Patch\n*** Update File: a.py\n@@\n-x\n+y\n*** Add File: b.py\n+new\n*** End Patch"
    raw = json.dumps({"metadata": {"patch_paths": ["a.py", "b.py"], "tool_name": "apply_patch",
                                    "raw": {"tool_input": {"command": patch}}}})
    for ev in ("PreToolUse", "PostToolUse"):
        conn.execute("INSERT INTO events (session_id, ts, type, agent_event, path_text, raw_json) "
                     "VALUES ('s-cx', '2026-12-01T00:00:00Z', 'file_write', ?, 'a.py', ?)", (ev, raw))
    conn.execute("INSERT INTO events (session_id, ts, type, agent_event, path_text, raw_json) VALUES "
                 "('s-agy', '2026-12-01T00:00:00Z', 'file_write', 'PreToolUse', '/r/c.py', ?)",
                 (json.dumps({"metadata": {"tool_name": "edit_file"}}),))
    conn.commit()
    conn.close()
    b = devlog.blame("b.py")["writes"]
    assert len(b) == 1 and b[0]["added"] == 1 and b[0]["agent"] == "codex"
    assert devlog.blame("a.py")["writes"][0]["removed"] == 1
    assert {f["path"] for f in devlog.changes("s-cx")["files"]} == {"a.py", "b.py"}
    assert [f["path"] for f in devlog.changes("s-agy")["files"]] == ["/r/c.py"]


def test_rca_pairs_opencode_post_results(tmp_path):
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    conn.execute("INSERT INTO sessions (session_id, agent, source, started_at, updated_at) "
                 "VALUES ('s-oc', 'opencode', 'hook', datetime('now'), datetime('now'))")
    ins = lambda ev, cid, extra: conn.execute(
        "INSERT INTO events (session_id, ts, type, agent_event, command_text, raw_json) "
        "VALUES ('s-oc', '2026-12-01T00:00:00Z', 'shell', ?, 'pytest', ?)",
        (ev, json.dumps({"metadata": {"callId": cid, "tool_name": "bash", "raw": extra}})))
    ins("PreToolUse", "c1", {"toolInput": {"command": "pytest"}})
    ins("PostToolUse", "c1", {"result": "collected 3\nFAILED tests/test_x.py::test_a - assert 1 == 2"})
    conn.commit()
    conn.close()
    calls, meta = devlog.session_calls("s-oc")
    assert meta["outcomes"] is True
    assert calls[0]["error"].startswith("FAILED tests/test_x.py")
    assert "don't report outcomes" not in devlog.format_rca(devlog.rca("s-oc"))


def test_rca_counts_blocks_in_a_session_without_a_transcript(tmp_path):
    """Hook-only sessions (SDKs, replays) have no transcript: their blocks are
    the enforced findings, or rca says "0 denied, nothing went wrong"."""
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    conn.execute("INSERT INTO sessions (session_id, agent, source, started_at, updated_at) "
                 "VALUES ('s-sdk', 'codex', 'hook', datetime('now'), datetime('now'))")
    for i, (ev, cmd) in enumerate([("PreToolUse", "terraform destroy"), ("PostToolUse", "ls"),
                                   ("PreToolUse", "ls"), ("PreToolUse", "rm -rf /")]):
        conn.execute("INSERT INTO events (session_id, ts, type, agent_event, command_text, raw_json) "
                     "VALUES ('s-sdk', ?, 'shell', ?, ?, '{}')", (f"t{i}", ev, cmd))
    finding = lambda fid, idx, mode: conn.execute(
        "INSERT INTO findings (finding_id, session_id, event_index, title, enrichment_json) VALUES (?, 's-sdk', ?, ?, ?)",
        (fid, idx, f"rule {fid}", json.dumps({"action": "block", "mode": mode})))
    finding("a", 0, "enforce")
    finding("b", 2, "observe")  # flagged only
    finding("c", 3, "enforce")
    conn.commit()
    conn.close()
    r = devlog.rca("s-sdk")
    assert (r["calls"], r["denied"], r["failures"]) == (3, 2, 0)
    assert [c["detail"] for c in r["deniedCalls"]] == ["terraform destroy", "rm -rf /"]
    text = devlog.format_rca(r)
    assert "Blocked" in text and "rule c" in text and "Nothing went wrong" not in text


def test_files_and_blame_join_relative_patch_paths_to_their_cwd(tmp_path):
    """Codex names patch files relative to its cwd: the Files tab showed them as a
    second `src/` tree, and the same name in two repos as one file."""
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    for sid, agent in (("s-cl", "claude"), ("s-cx1", "codex"), ("s-cx2", "codex")):
        conn.execute("INSERT INTO sessions (session_id, agent, source, started_at, updated_at) "
                     "VALUES (?, ?, 'hook', datetime('now'), datetime('now'))", (sid, agent))
    r1, r2 = tmp_path / "repo1", tmp_path / "repo2"

    def ins(sid, path, cwd, inp=None, extra=None):
        meta = {"cwd": str(cwd), "raw": {"tool_use_id": sid, "tool_input": inp or {}}, **(extra or {})}
        conn.execute("INSERT INTO events (session_id, ts, type, agent_event, path_text, raw_json) "
                     "VALUES (?, '2026-12-01T00:00:00Z', 'file_write', 'PostToolUse', ?, ?)",
                     (sid, path, json.dumps({"metadata": meta})))

    ins("s-cl", str(r1 / "src" / "config.py"), r1, {"file_path": str(r1 / "src" / "config.py"),
                                                    "old_string": "a", "new_string": "b"})
    p1 = "*** Begin Patch\n*** Update File: src/config.py\n@@\n-x\n+y\n*** Add File: src/new.py\n+n\n*** End Patch"
    ins("s-cx1", "src/config.py", r1, {"command": p1}, {"patch_paths": ["src/config.py", "src/new.py"]})
    p2 = "*** Begin Patch\n*** Update File: src/config.py\n@@\n-q\n+r\n+s\n*** End Patch"
    ins("s-cx2", "src/config.py", r2, {"command": p2})
    conn.commit()
    conn.close()

    got = {f["path"]: f for f in devlog.files()["files"]}
    c1, c2 = str(r1 / "src" / "config.py"), str(r2 / "src" / "config.py")
    assert set(got) == {c1, c2, str(r1 / "src" / "new.py")}
    assert got[c1]["sessions"] == 2 and got[c1]["agents"] == ["claude", "codex"]
    assert got[c2]["sessions"] == 1 and got[c2]["agents"] == ["codex"]
    assert {f["path"] for f in devlog.files("repo2")["files"]} == {c2}

    assert {w["sessionId"] for w in devlog.blame(c1)["writes"]} == {"s-cl", "s-cx1"}
    w2 = devlog.blame(c2)["writes"]
    assert [w["sessionId"] for w in w2] == ["s-cx2"] and w2[0]["added"] == 2
    assert [w["sessionId"] for w in devlog.blame(str(r1 / "src" / "new.py"))["writes"]] == ["s-cx1"]


def test_deleted_files_stay_listed_and_blame_shows_the_deletion(tmp_path):
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    conn.execute("INSERT INTO sessions (session_id, agent, source, started_at, updated_at) "
                 "VALUES ('s-del', 'claude', 'hook', datetime('now'), datetime('now'))")
    r = str(tmp_path / "r")

    def ev(ts, typ, path="", cmd="", raw=None):
        conn.execute("INSERT INTO events (session_id, ts, type, agent_event, path_text, command_text, raw_json) "
                     "VALUES ('s-del', ?, ?, 'PostToolUse', ?, ?, ?)",
                     (ts, typ, path, cmd, json.dumps(raw or {"metadata": {"cwd": r}})))
    ev("2026-12-01T00:00:01Z", "file_write", f"{r}/blog.md")
    ev("2026-12-01T00:00:02Z", "file_write", f"{r}/build/out.js")
    ev("2026-12-01T00:00:03Z", "file_write", f"{r}/a.log")
    ev("2026-12-01T00:00:04Z", "file_write", f"{r}/back.py")
    ev("2026-12-01T00:00:05Z", "shell", cmd="rm -f blog.md back.py")
    ev("2026-12-01T00:00:06Z", "shell", cmd="rm -rf build && rm *.log")
    ev("2026-12-01T00:00:07Z", "shell", cmd="git rm -q never_written.py")
    ev("2026-12-01T00:00:08Z", "file_write", f"{r}/back.py")  # recreated: not deleted any more
    patch = "*** Begin Patch\n*** Delete File: old.py\n*** End Patch"
    ev("2026-12-01T00:00:09Z", "file_write", "old.py",
       raw={"metadata": {"cwd": r, "raw": {"tool_input": {"command": patch}}}})
    conn.commit()
    conn.close()

    got = {f["path"]: f["deleted"] for f in devlog.files()["files"]}
    assert got == {f"{r}/blog.md": True, f"{r}/build/out.js": True, f"{r}/a.log": True,
                   f"{r}/never_written.py": True, f"{r}/back.py": False, f"{r}/old.py": True}

    b = devlog.blame(f"{r}/blog.md")["writes"]
    assert [w["deleted"] for w in b] == [True, False] and b[0]["via"] == "shell"
    assert devlog.blame(f"{r}/build/out.js")["writes"][0]["deleted"]
    assert devlog.blame(f"{r}/old.py")["writes"][0]["deleted"]
    assert "deleted" in devlog.format_blame(devlog.blame(f"{r}/a.log"))


def test_files_window_keeps_an_old_file_whose_folder_was_deleted_inside_it(tmp_path):
    from datetime import datetime, timedelta, timezone
    db = prismor_home() / "prismor.db"
    initialize_database(db)
    now = datetime.now(timezone.utc)
    old, recent = (now - timedelta(days=40)).isoformat(), (now - timedelta(days=1)).isoformat()
    w = str(tmp_path)

    def event(sid, ts, kind, path="", cmd=""):
        conn.execute("INSERT INTO events (session_id, ts, type, agent_event, path_text, command_text, raw_json) "
                     "VALUES (?,?,?,'PostToolUse',?,?,?)", (sid, ts, kind, path, cmd, json.dumps({"metadata": {"cwd": w}})))

    with sqlite3.connect(db) as conn:
        for f in ("win/pkg/a.py", "win/stale.py", "win/both.py"):
            event("win-old", old, "file_write", f"{w}/{f}")
        event("win-new", recent, "file_write", f"{w}/win/both.py")
        event("win-new", recent, "file_write", "win/rel.py")
        event("win-new", recent, "shell", cmd=f"rm -rf {w}/win/pkg")
    got = {f["path"][len(w) + 1:]: (f["deleted"], f["sessions"]) for f in devlog.files(f"{w}/win", days=7)["files"]}
    assert got == {"win/pkg/a.py": (True, 1), "win/both.py": (False, 1), "win/rel.py": (False, 1)}
    assert len(devlog.files(f"{w}/win")["files"]) == 4


HOOK = "PreToolUse:Bash hook error: [command hook 1]: "


@pytest.mark.parametrize("text,kind,by", [
    (HOOK + "Prismor blocked this action: [HIGH] x (rule: y)", "permission-rule", "prismor"),
    ("PreToolUse:Bash hook error: Prismor cloaking: this command reads .env", "permission-rule", "prismor"),
    (HOOK + "Prismor hook failed (TimeoutError: hook exceeded its 8000 ms time budget); blocked", "permission-rule", "timeout"),
    (HOOK + "Prismor hook failed (ValueError: x); blocked", "permission-rule", "prismor"),
    # Another hook that quotes a path with Prismor in it did not become Prismor.
    ("PreToolUse:Bash hook error: [/w/Prismor/lint.sh]: /w/Prismor/a.py is not formatted", "permission-rule", "other"),
    ("The server-side auto mode classifier gave no verdict for Bash", "", "auto"),
    ("This is not a judgement against Bash.", "automode-unavailable", "auto"),
    ("The user doesn't want to take this action right now. STOP", "user-rejected", "user"),
    ("The user doesn't want to proceed with this tool use.", "", "user"),
    ("[Tool call not completed: your task was stopped.]", "cancelled", "other"),
    ("Permission to use Bash has been denied.", "permission-rule", "other"),
])
def test_stopped_by(text, kind, by):
    assert devlog._stopped_by(text, kind) == by
    assert devlog._stopped_by(f"<tool_use_error>{text}</tool_use_error>", kind) == by


def _session(tmp_path, sid, refusals):
    recs = []
    for i, error in enumerate(refusals):
        recs += [_use(i, "Bash", {"command": f"cmd-{i}"}), _result(i, error, denied=True)]
    path = tmp_path / f"{sid}.jsonl"
    path.write_text("\n".join(json.dumps(r) for r in recs))
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    conn.execute("INSERT INTO sessions (session_id, agent, source, workspace_path, started_at, updated_at) VALUES "
                 "(?, 'claude', 'hook', ?, datetime('now'), strftime('%Y-%m-%dT%H:%M:%S', 'now'))", (sid, str(tmp_path)))
    conn.execute("INSERT INTO events (session_id, ts, type, agent_event, raw_json) VALUES (?, 't0', 'prompt', "
                 "'UserPromptSubmit', ?)", (sid, json.dumps({"metadata": {"raw": {"transcript_path": str(path)}}})))
    conn.commit()
    conn.close()


def test_rca_lists_prismor_stops_first_and_refusals_cannot_push_them_out(tmp_path):
    _session(tmp_path, "s-stops", [HOOK + "Prismor blocked this action: rule a",
                                   HOOK + "Prismor hook failed (TimeoutError: x)"]
             + ["The user doesn't want to proceed with this tool use."] * 35)
    r = devlog.rca("s-stops")
    assert r["denied"] == 37 and r["stops"] == {"prismor": 1, "timeout": 1, "user": 35}
    assert [c["detail"] for c in r["deniedCalls"][:2]] == ["cmd-0", "cmd-1"] and len(r["deniedCalls"]) == 32
    text = devlog.format_rca(r)
    order = [text.index(h) for h in ("Blocked by Prismor (1)", "Blocked by a Prismor timeout (1)",
                                     "Stopped by something else (35), last 30 shown")]
    assert order == sorted(order) and "by you" in text


def test_stops_are_listed_across_sessions_without_other_refusals(tmp_path):
    _session(tmp_path, "s-a", [HOOK + "Prismor blocked this action: rule a", "The user doesn't want to proceed"])
    _session(tmp_path, "s-b", [HOOK + "Prismor hook failed (TimeoutError: x)"])
    f = devlog.friction(days=1)
    assert {(s["sessionId"], s["by"]) for s in f["stops"]} == {("s-a", "prismor"), ("s-b", "timeout")}
    text = devlog.format_stops(f)
    assert "2 calls blocked" in text and "rule a" in text and "Prismor timed out" in text
    assert "No blocked call found" in devlog.format_stops({**f, "stops": []})


def test_a_session_without_a_transcript_is_never_reported_clean(tmp_path):
    """Its record says a rule blocked a call, not whether a pause let it run."""
    initialize_database(tmp_path)
    conn = sqlite3.connect(prismor_home() / "prismor.db")
    conn.execute("INSERT INTO sessions (session_id, agent, source, workspace_path, started_at, updated_at) VALUES "
                 "('s-ev', 'sdk', 'hook', ?, datetime('now'), strftime('%Y-%m-%dT%H:%M:%S', 'now'))", (str(tmp_path),))
    for event in ("PreToolUse", "PostToolUse"):
        conn.execute("INSERT INTO events (session_id, ts, type, agent_event, command_text, raw_json) "
                     "VALUES ('s-ev', 't1', 'shell', ?, 'rm x', '{}')", (event,))
    # Opened and closed again: no call, so nothing to miss.
    conn.execute("INSERT INTO sessions (session_id, agent, source, workspace_path, started_at, updated_at) VALUES "
                 "('s-empty', 'claude', 'hook', ?, datetime('now'), strftime('%Y-%m-%dT%H:%M:%S', 'now'))", (str(tmp_path),))
    enforced = json.dumps({"mode": "enforce", "action": "block", "ruleId": "r"})
    for i in (0, 1):  # before the call, and again on its result
        conn.execute("INSERT INTO findings (finding_id, session_id, event_index, severity, title, enrichment_json) "
                     "VALUES (?, 's-ev', ?, 'HIGH', 'rule a', ?)", (f"f{i}", i, enforced))
    conn.commit()
    conn.close()
    f = devlog.friction(days=1)
    assert f["stops"] == [] and f["stopsUnread"] == 1
    assert "1 of these sessions left no transcript" in devlog.format_stops(f)
    r = devlog.rca("s-ev")
    assert r["stops"] == {"prismor": 1}
    assert "if Prismor was paused" in devlog.format_rca(r)


def test_session_dev_reads_the_session_once_and_says_the_same(tmp_path, monkeypatch):
    target = tmp_path / "mod.py"
    target.write_text("x = 0\na = 2\n")
    _seed(tmp_path, target)
    apart = {"rca": devlog.rca(SID), "changes": devlog.changes(SID)}

    reads, real = [], devlog.session_calls
    monkeypatch.setattr(devlog, "session_calls", lambda sid: reads.append(sid) or real(sid))
    assert devlog.session_dev(SID) == apart
    assert reads == [SID]
    assert apart["rca"]["calls"] and apart["changes"]["files"]


def test_a_shell_write_is_scanned_once(monkeypatch):
    from prismor.runtime import provenance
    scanned, real = [], provenance.shell_scan
    monkeypatch.setattr(provenance, "shell_scan", lambda cmd, cwd=None: scanned.append(cmd) or real(cmd, cwd))
    cmd = "cat > /r/a.py <<EOF\nx = 1\nEOF\necho hi > /r/b.txt; rm /r/old.py"
    got = {path: diff[-1] for path, diff in devlog._shell_write_diffs(cmd, "/r")}
    assert got["/r/a.py"] == "+x = 1"
    assert got["/r/b.txt"].startswith("@@ written from the shell")
    assert got["/r/old.py"].startswith(devlog._DELETED)
    assert scanned.count(cmd) == 1
