from prismor.runtime.store import _attach_task_durations


def _note(task_id, tool_use_id, ts):
    prompt = f"<task-notification>\n<task-id>{task_id}</task-id>\n"
    if tool_use_id:
        prompt += f"<tool-use-id>{tool_use_id}</tool-use-id>\n"
    prompt += "<summary>done</summary>\n</task-notification>"
    return {"_tsRaw": ts, "artifacts": {"prompt": prompt}}


CALLS = {"toolu_1": {"ts": "2026-09-10T16:18:03+00:00", "tool": "Bash", "detail": "aws s3 sync a b"}}


def test_duration_and_launching_call_come_from_the_tool_use_id():
    events = [_note("b1", "toolu_1", "2026-09-10T16:33:11+00:00")]
    _attach_task_durations(events, CALLS)
    artifacts = events[0]["artifacts"]
    assert artifacts["task_took"] == "15m 8s"
    assert artifacts["task_launched_by"] == "Bash - aws s3 sync a b"


def test_a_monitor_is_timed_from_its_own_first_event():
    # Newest first, the order the trail arrives in.
    events = [_note("b2", "", "2026-09-10T16:40:00+00:00"),
              _note("b2", "", "2026-09-10T16:33:00+00:00")]
    _attach_task_durations(events, CALLS)
    assert events[1]["artifacts"].get("task_took") is None  # nothing to measure from yet
    assert events[0]["artifacts"]["task_took"] == "+7m 0s"
    assert "Monitor" in events[0]["artifacts"]["task_launched_by"]


def test_an_unseen_launch_is_named_not_guessed():
    events = [_note("b3", "toolu_gone", "2026-09-10T16:33:11+00:00")]
    _attach_task_durations(events, CALLS)
    assert "task_took" not in events[0]["artifacts"]
    assert "toolu_gone" in events[0]["artifacts"]["task_launched_by"]


class _FakeRule:
    id = "dos-resource-exhaustion"
    raw_patterns = [r"yes\s*\|"]

    def matched_pattern(self, value):
        import re
        return self.raw_patterns[0] if re.search(self.raw_patterns[0], value) else None


def test_blocked_row_quotes_the_pattern_that_fired(monkeypatch):
    from prismor.runtime import policy_engine, store

    monkeypatch.setattr(policy_engine, "PolicyEngine",
                        lambda **kw: type("E", (), {"rules": [_FakeRule()]})())
    events = [{
        "verdict": "blocked",
        # The stored rule id keeps the session prefix and event index around it.
        "policy": {"ruleId": "abc:dos-resource-exhaustion-136", "evidence": "truncated..."},
        "artifacts": {"command": "aws ec2 describe-images | yes | head"},
    }]
    store._attach_matched_patterns(events, None)
    assert events[0]["policy"]["pattern"] == r"yes\s*\|"
    assert events[0]["policy"]["matched"] == "yes |"


def test_a_finding_that_carries_its_pattern_still_quotes_the_words():
    from prismor.runtime import store

    def event(command, verdict="blocked"):
        return {"verdict": verdict, "artifacts": {"command": command},
                "policy": {"pattern": r"frob\s+--hard", "evidence": command[:20] + "..."}}

    late = event("echo " + "x" * 300 + "; frob --hard now")
    warned = event("FROB --hard", "warned")
    rewritten = event("fr''ob --hard")
    store._attach_matched_patterns([late, warned, rewritten], None)
    assert late["policy"]["matched"] == "frob --hard"
    assert warned["policy"]["matched"] == "FROB --hard"
    assert "matched" not in rewritten["policy"]


def test_hook_runs_from_the_transcript_attach_to_their_call_and_prompt(tmp_path):
    # Prismor sees only its own hook; the agent's transcript lists every hook
    # that ran for a call, with timing. Pre sorts before Post.
    import json
    from prismor.runtime.store import _attach_hook_runs
    lines = [
        {"timestamp": "2026-01-01T00:00:02Z", "attachment": {"type": "hook_success", "hookEvent": "PostToolUse",
         "toolUseID": "t1", "command": "post.sh", "durationMs": 40, "exitCode": 0}},
        {"timestamp": "2026-01-01T00:00:01Z", "attachment": {"type": "hook_success", "hookEvent": "PreToolUse",
         "toolUseID": "t1", "command": "a/b/pre.sh", "durationMs": 2500, "exitCode": 0}},
        {"timestamp": "2026-01-01T00:00:00Z", "attachment": {"type": "hook_non_blocking_error", "hookEvent": "SessionStart",
         "toolUseID": "x", "command": "start.sh", "durationMs": 9, "exitCode": 1}},
        {"type": "user", "message": "not a hook"},
    ]
    path = tmp_path / "t.jsonl"
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\nnot json\n")
    call = {"toolUseId": "t1", "agentEvent": "PreToolUse", "_tsRaw": "2026-01-01T00:00:01Z"}
    start = {"agentEvent": "SessionStart", "_tsRaw": "2026-01-01T00:00:03Z"}
    other = {"toolUseId": "t2", "agentEvent": "PreToolUse", "_tsRaw": "2026-01-01T00:00:05Z"}
    _attach_hook_runs([call, start, other], str(path))
    assert [(r["event"], r["command"], r["ms"]) for r in call["hookRuns"]] == [
        ("PreToolUse", "a/b/pre.sh", 2500), ("PostToolUse", "post.sh", 40)]
    assert start["hookRuns"][0]["ok"] is False and start["hookRuns"][0]["exit"] == "1"
    assert "hookRuns" not in other
    _attach_hook_runs([other], str(tmp_path / "missing.jsonl"))  # no transcript, no crash


def test_hook_runs_tell_timeouts_from_errors_and_fold_context_into_their_run(tmp_path):
    # Context and system-message attachments are what a run printed, not runs;
    # a cancel with no command never started; a timeout is not an exit.
    import json
    from prismor.runtime.store import _transcript_hook_runs
    lines = [
        {"attachment": {"type": "hook_success", "hookEvent": "SessionStart", "toolUseID": "s",
                        "command": "start.sh", "durationMs": 5, "exitCode": 0}},
        {"attachment": {"type": "hook_additional_context", "hookEvent": "SessionStart", "content": ["be careful"]}},
        {"attachment": {"type": "hook_cancelled", "hookEvent": "UserPromptSubmit", "command": "slow.py",
                        "durationMs": 30100, "timedOut": True, "timeoutMs": 30000}},
        {"attachment": {"type": "hook_cancelled", "hookEvent": "PostToolUse", "toolUseID": "t1"}},
        {"attachment": {"type": "hook_blocking_error", "hookEvent": "PreToolUse", "command": "deny.sh",
                        "durationMs": 3, "exitCode": 2}},
    ]
    path = tmp_path / "t.jsonl"
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n")
    runs = _transcript_hook_runs(str(path))
    assert [(r["command"], r["outcome"], r["ok"]) for r in runs] == [
        ("start.sh", "ok", True), ("slow.py", "timeout", False), ("deny.sh", "blocked", True)]
    assert runs[0]["content"] == "be careful"


def test_hook_stats_count_one_hook_however_it_was_launched(tmp_path):
    import json
    from prismor.runtime.store import get_hook_stats
    run = lambda cmd, **kw: {"timestamp": "2026-01-01T00:00:00Z", "attachment": {
        "type": "hook_success", "hookEvent": "PreToolUse", "command": cmd, "durationMs": 10, "exitCode": 0, **kw}}
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "a.jsonl").write_text("\n".join(json.dumps(x) for x in [
        run('PYTHONPATH="/home/u/venv/lib" "/home/u/venv/bin/python3" -m prismor.runtime.immunity_cli hook-dispatch'),
        run('"/Users/me/.local/pipx/venvs/prismor/bin/python" -m prismor.runtime.immunity_cli hook-dispatch'),
        {"attachment": {"type": "hook_cancelled", "hookEvent": "PreToolUse", "durationMs": 600000, "timedOut": True,
                        "command": "/home/u/venv/bin/python3 -m prismor.runtime.immunity_cli hook-dispatch"}},
        run("node other.mjs")]) + "\n")
    hooks = {h["command"].split()[-1]: h for h in get_hook_stats(root=tmp_path)["hooks"]}
    dispatch = hooks["hook-dispatch"]
    assert (dispatch["runs"], dispatch["failures"], dispatch["timeouts"], dispatch["p50Ms"]) == (3, 1, 1, 10)
    assert len(dispatch["variants"]) == 2 and dispatch["sessionCount"] == 1
    assert hooks["other.mjs"]["runs"] == 1

def test_duration_rounds_up_into_the_next_minute():
    calls = {"toolu_1": {"ts": "2026-09-10T16:18:00+00:00", "tool": "Bash", "detail": "npm test"}}
    events = [_note("b4", "toolu_1", "2026-09-10T16:19:59.600000+00:00")]
    _attach_task_durations(events, calls)
    assert events[0]["artifacts"]["task_took"] == "2m 0s"