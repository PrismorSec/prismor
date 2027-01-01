"""The session flow and the Problems row count the same blocked calls.

The flow used to count every enforced finding, so calls a pause let through and
matches on a command's output showed as blocked beside a smaller, true number.
"""
import json

import pytest

SID = "sess-1"
REFUSED = "PreToolUse:Bash hook error: [command hook 1]: Prismor blocked this action: [CRITICAL] nope"
TIMED_OUT = "PreToolUse:Bash hook error: [command hook 1]: Prismor hook failed (TimeoutError: 8 s)"
NOTICE = "<task-notification>done</task-notification>"


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("PRISMOR_HOME", str(h / ".prismor"))
    return h


def _transcript(path):
    """refused / ran / output match / timed out / auto mode refusal, and three
    prompts: one sent with an image, a background notice, and one refused."""
    recs = []

    def said(n, content):
        recs.append({"type": "user", "timestamp": f"2026-01-01T00:0{n}:00Z", "message": {"content": content}})

    for n, (uid, body, error) in enumerate([("refused", REFUSED, True), ("ran", "ok", False), ("output", "ok", False),
                                            ("late", TIMED_OUT, True),
                                            ("auto", "Permission for this action was denied", True)]):
        recs.append({"type": "assistant", "timestamp": f"2026-01-01T00:0{n}:00Z", "message": {"content": [
            {"type": "tool_use", "id": uid, "name": "Bash", "input": {"command": f"run {uid}"}}]}})
        said(n, [{"type": "tool_result", "tool_use_id": uid, "content": body, "is_error": error}])
    said(5, [{"type": "text", "text": "image prompt"}, {"type": "image"}])
    said(6, NOTICE)
    recs.append({"type": "system", "timestamp": "2026-01-01T00:07:01Z",
                 "content": "UserPromptSubmit operation blocked by hook:\nPrismor cloaking: detected secret(s)"})
    path.write_text("\n".join(json.dumps(r) for r in recs))


def _build(tmp_path, transcript=True, twice=False):
    from prismor.runtime import store
    path = tmp_path / "t.jsonl"
    _transcript(path)

    def event(n, uid, phase="PreToolUse"):
        hook = {"tool_use_id": uid, "tool_name": "Bash", "tool_input": {"command": f"run {uid}"}}
        ev = {"ts": f"2026-01-01T00:0{n}:00+00:00", "type": "shell", "agent_event": phase, "command": f"run {uid}"}
        if phase == "UserPromptSubmit":
            hook, ev = {"prompt": uid}, {**ev, "type": "prompt", "command": "", "prompt": uid}
        if transcript:
            hook["transcript_path"] = str(path)
        return {**ev, "metadata": {"tool_name": hook.get("tool_name", ""), "raw": hook}}

    # "late" has no row: a hook that times out may not leave one.
    events = [event(0, "refused"), event(1, "ran"), event(2, "output", "PostToolUse")]
    if twice:  # the same hook installed at user and project scope
        events += [event(0, "refused"), event(1, "ran")]
    events += [event(5, "image prompt", "UserPromptSubmit"), event(6, NOTICE, "UserPromptSubmit"),
               event(7, "my key is x", "UserPromptSubmit")]
    findings = [{"id": f"f{i}", "eventIndex": i, "severity": "HIGH", "category": "c", "title": "Rule",
                 "evidence": "e", "ruleId": "r", "action": "block", "mode": "enforce"} for i in range(len(events))]
    ws = tmp_path / "ws"
    ws.mkdir()
    store.register_workspace(ws)
    store.save_session_snapshot(
        workspace=ws, session_id=SID, agent="claude", source="hook", repo_url=None,
        events=events + [event(4, "auto")],
        analysis={"summary": {"totalFindings": len(findings), "riskScore": 0}, "findings": findings, "feedMatches": []})
    return store.get_session_scoped_detail(ws, SID)


def _name(ev):
    return ev["toolUseId"] or ev["artifacts"].get("prompt") or ev["action"]


def _problems():
    """The number the Problems row prints."""
    from prismor.runtime import devlog
    r = devlog.rca(SID)
    return r["stops"].get("prismor", 0) + r["stops"].get("timeout", 0) + r["refusedPrompts"]


@pytest.mark.parametrize("twice", [False, True])
def test_flow_and_problems_count_the_same_blocks(home, tmp_path, twice):
    detail = _build(tmp_path, twice=twice)
    blocked = [_name(e) for e in detail["recent_events"] if e["verdict"] == "blocked"]
    assert sorted(blocked) == ["late", "my key is x", "refused"]
    assert len(blocked) == _problems() == len(detail["recent_blocked"])
    rows = {_name(e): e for e in detail["recent_events"]}
    # Still shown as a match, and says what became of it.
    for name in ("ran", "output", "image prompt", NOTICE):
        assert (rows[name]["verdict"], rows[name]["outcome"]) == ("warned", "ran"), name
    assert rows["late"]["policy"]["title"] == "Prismor's check timed out"
    assert rows["auto"]["verdict"] == "allowed"  # auto mode stopped it, not Prismor


@pytest.mark.parametrize("twice", [False, True])
def test_the_counts_agree_without_a_transcript(home, tmp_path, twice):
    detail = _build(tmp_path, transcript=False, twice=twice)
    blocked = sum(e["verdict"] == "blocked" for e in detail["recent_events"])
    # refused, ran and the three prompts: nothing says which went through. Not the output match.
    assert blocked == _problems() == 5
