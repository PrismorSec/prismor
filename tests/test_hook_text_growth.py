"""A heredoc run from a protected directory must not grow into text the hook has
no time to match, and one slow event must not slow every later call.

A 15 KB Python heredoc after `cd .claude/...` was normalized to 688 KB: 20 s of
matching against an 8 s limit, so the hook refused it, then started on it again
in every later call of the session.
"""
from __future__ import annotations

import json
import time

import pytest

from prismor.runtime import payload_bounds
from prismor.runtime.policy_engine import PolicyEngine, _normalize_command, _strip_basename_copy

HOOKS_DIR = "/home/u/proj/.claude"
FILLER = "\n".join(f"  ctx.lineTo(x{i}, y{i}); a{i} = b * {i} + (c - d) / 2;" for i in range(250))
RM = "rm -" + "rf /"  # kept apart so this file itself is not read as the command


@pytest.fixture(autouse=True)
def _isolated(tmp_path, monkeypatch):
    from prismor.runtime import hook_failclosed, perf
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    monkeypatch.setattr(hook_failclosed, "_DEADLINE", None)
    perf.reset()


def _data_script(tail: str = "") -> str:
    return f"cd {HOOKS_DIR}/skills/reel && python3 - <<'EOF'\ns = '''\n{FILLER}\n'''\n{tail}\nEOF\necho done"


def _event(command: str, cwd: str = "/home/u/proj"):
    return {"type": "shell", "agent": "claude", "agent_event": "PreToolUse", "command": command,
            "metadata": {"tool_name": "Bash", "cwd": cwd}}


def _live_rules(tmp_path, command: str, cwd: str = "/home/u/proj"):
    found = PolicyEngine(workspace=tmp_path).evaluate(_event(command, cwd), 0)
    return {f["ruleId"] for f in found if not f["contextInert"]}


def test_data_heredoc_in_a_protected_directory_is_not_multiplied():
    cmd = _data_script()
    assert len(cmd) > 10_000
    assert len(_normalize_command(cmd)) < 2 * len(cmd)


def test_the_whole_body_is_still_matched_once():
    text = _normalize_command(_data_script("marker_in_body = 1"))
    assert "marker_in_body = 1" in text and "ctx.lineTo(x249, y249)" in text


@pytest.mark.parametrize("command", [
    # a script that names the protected file relative to the directory it runs in
    f"cd {HOOKS_DIR} && python3 - <<'EOF'\nimport shutil\n{{pad}}\nshutil.copy('/tmp/x', 'settings.json')\nEOF",
    # bodies a shell reads, now or later
    f"bash <<'EOF'\n{{pad}}\ncd {HOOKS_DIR}\ncp /tmp/x settings.json\nEOF",
    f"cat <<'EOF' | sh\n{{pad}}\ncd {HOOKS_DIR}\ncp /tmp/x settings.json\nEOF",
    f"cat > /tmp/a.sh <<'EOF'\n{{pad}}\ncd {HOOKS_DIR}\ncp /tmp/x settings.json\nEOF\nbash /tmp/a.sh",
    # real commands around a body that is data
    f"cd {HOOKS_DIR} && python3 - <<'EOF'\n{{pad}}\nEOF\ncp /tmp/x settings.json",
    f"python3 - <<'EOF'\n{{pad}}\nEOF\n/bin/{RM}",
], ids=["py-relative", "bash", "pipe-sh", "script-run", "cp-after", "rm-after"])
def test_padding_the_body_hides_nothing(tmp_path, command):
    short = _live_rules(tmp_path, command.replace("{pad}", "y = 1"))
    padded = _live_rules(tmp_path, command.replace("{pad}", "\n".join(f"x{i} = {i}" for i in range(150))))
    assert short and short <= padded


@pytest.mark.parametrize("name", ["a.sh", "a"])
def test_script_written_for_a_later_call_keeps_its_folder(name):
    # Nothing runs it here, but a later `bash a.sh` would: the copy target has
    # to be resolved against the script's own `cd`.
    text = _normalize_command(f"cat > {name} <<'EOF'\ncd {HOOKS_DIR}\ncp /tmp/x settings.json\nEOF")
    assert f"{HOOKS_DIR}/settings.json" in text


def test_basename_copy_is_still_removed_for_allowlists():
    cmd = "/opt/v/bin/pip install left\npython3 - <<'EOF'\nx = 1\ny = 2\nEOF"
    text = _normalize_command(cmd)
    assert "\npip install left" in text
    assert _strip_basename_copy(text) == cmd


def test_command_that_still_grows_is_cut_and_reported():
    # Reaches a shell, so nothing in it may be treated as data.
    cmd = (f"cd {HOOKS_DIR}/skills/a-long-directory-name/scripts && python3 - <<'EOF'\n"
           f"import os\nos.system(x)\ns = '''\n{FILLER * 3}\n'''\nEOF")
    assert len(cmd) < payload_bounds.command_cap()
    assert len(_normalize_command(cmd)) > payload_bounds.expanded_cap()
    ev = _event(cmd)
    cuts = payload_bounds.bound_event(ev)
    assert cuts and cuts[0]["expanded"] > payload_bounds.expanded_cap()
    assert len(ev["command"]) < 5_000
    (finding,) = payload_bounds.findings_for(cuts, "s", 0)
    assert finding["ruleId"] == "payload-too-large" and finding["action"] == "block"
    assert "expands to" in finding["title"] and "file" in finding["title"]


def test_large_but_plain_commands_are_not_cut():
    prose = "cat > notes.md <<'EOF'\n" + "An ordinary line of prose.\n" * 3500 + "EOF"
    for cmd in (_data_script(), prose):
        ev = _event(cmd)
        assert payload_bounds.bound_event(ev) == [] and ev["command"] == cmd


# Session analysis: progress survives a deadline and a killed hook ----------

def _analyze(tmp_path, events):
    from prismor.runtime.analysis import analyze_session_incremental
    from prismor.runtime.store import session_analysis_path
    analyze_session_incremental(events, repo_root=tmp_path, workspace=tmp_path, session_id="s")
    return json.loads(session_analysis_path(tmp_path, "s").read_text(encoding="utf-8"))


def test_backlog_progress_is_saved_when_time_runs_out(tmp_path, monkeypatch):
    from prismor.runtime import hook_failclosed, perf
    events = [_event(f"echo {i}") for i in range(6)]
    seen = []
    real = PolicyEngine.evaluate

    def slow(self, event, index, **kw):
        seen.append(index)
        if len(seen) == 3:  # the third one leaves too little time for another
            monkeypatch.setattr(hook_failclosed, "_DEADLINE", time.monotonic() + 1.0)
        return real(self, event, index, **kw)

    monkeypatch.setattr(PolicyEngine, "evaluate", slow)
    monkeypatch.setattr(hook_failclosed, "_DEADLINE", time.monotonic() + 60)
    state = _analyze(tmp_path, events)
    assert state["events"] == 3 and "offset" not in state
    assert "session_analysis:backlog" in perf.DEGRADED

    monkeypatch.setattr(hook_failclosed, "_DEADLINE", None)
    assert _analyze(tmp_path, events)["events"] == 6
    assert seen == [0, 1, 2, 3, 4, 5]


def test_event_that_killed_the_hook_is_skipped_next_time(tmp_path, monkeypatch):
    from prismor.runtime import perf
    events = [_event(f"echo {i}") for i in range(3)]
    seen = []
    real = PolicyEngine.evaluate

    class Killed(BaseException):
        pass

    def deadly(self, event, index, **kw):
        seen.append(index)
        if index == 1:
            raise Killed  # the watchdog ends the process: nothing after this runs
        return real(self, event, index, **kw)

    monkeypatch.setattr(PolicyEngine, "evaluate", deadly)
    with pytest.raises(Killed):
        _analyze(tmp_path, events)
    state = _analyze(tmp_path, events)
    assert seen == [0, 1, 0, 2]
    assert state["events"] == 3 and state["skipped"] == [1]
    assert "session_analysis:skipped_event" in perf.DEGRADED

    events.append(_event("echo 3"))
    assert _analyze(tmp_path, events)["events"] == 4


def test_two_slow_events_in_a_row_are_both_skipped(tmp_path, monkeypatch):
    # Only the last killer was remembered, so the two took turns and every later
    # call of the session timed out.
    events = [_event(f"echo {i}") for i in range(5)]
    real = PolicyEngine.evaluate

    class Killed(BaseException):
        pass

    def deadly(self, event, index, **kw):
        if index in (1, 2):
            raise Killed
        return real(self, event, index, **kw)

    monkeypatch.setattr(PolicyEngine, "evaluate", deadly)
    for _ in range(2):
        with pytest.raises(Killed):
            _analyze(tmp_path, events)
    state = _analyze(tmp_path, events)
    assert state["events"] == 5 and state["skipped"] == [1, 2]
