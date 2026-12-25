"""A reviewer's false-positive label becomes a tested exception for one command."""
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import cli, fp_exceptions as fpx, learning, store
from prismor.runtime.enterprise import fp_report
from prismor.runtime.policy_engine import PolicyEngine

# A house rule in a floor category, so the strictest exception rules apply.
RULE = "house-ship-it"
CMD = "ship-it --to staging"
POLICY = {"version": "1.0", "rules": [{
    "id": RULE, "severity": "HIGH", "category": "destructive_command", "title": "No shipping",
    "event_types": ["shell"], "fields": ["command"], "patterns": [r"\bship-it\b"],
    "action": "block", "enabled": True}]}


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home" / ".prismor"))
    monkeypatch.setattr(fp_report, "pull_labels", lambda w: {"ok": True, "saved": 0})
    repo = tmp_path / "repo"
    (repo / ".prismor").mkdir(parents=True)
    (repo / ".prismor/policy.yaml").write_text(yaml.safe_dump(POLICY))
    return repo


def _exceptions(ws):
    return yaml.safe_load((ws / ".prismor/policy.yaml").read_text()).get("allowlists") or []


def _stop(ws, command, *, event_id="evt_1", session="s1", label="false_positive", rule=None, evidence=None,
          before=("ls",)):
    """Record a session whose last command was stopped, and the reviewer's label."""
    events = [{"type": "shell", "command": c, "agent_event": "PreToolUse", "ts": f"2026-12-25T00:00:0{i}Z"}
              for i, c in enumerate((*before, command))]
    found = [f for f in PolicyEngine(workspace=ws).evaluate(events[-1], 0) if f.get("action") == "block"]
    finding = dict(found[0]) if found else {"ruleId": rule, "evidence": command, "action": "block"}
    if rule:
        finding["ruleId"] = rule
    if evidence:
        finding["evidence"] = evidence
    finding.update(id=f"{session}:f", eventId=event_id)
    finding.pop("eventIndex", None)
    store.save_session_snapshot(workspace=ws, session_id=session, agent="claude", source="hook", repo_url=None,
                                events=events, analysis={"findings": [], "summary": {"riskScore": 0, "totalFindings": 0}})
    store.persist_runtime_findings(ws, session, [finding], len(events) - 1)
    if label:
        learning.save_console_labels(ws, [{"eventId": event_id, "ruleId": finding["ruleId"], "label": label,
                                           "at": f"2026-12-25T01:00:00.{event_id[-1]}Z"}])
    return finding["ruleId"]


def _blocks(ws, command):
    engine = PolicyEngine(workspace=ws)
    event = {"type": "shell", "command": command, "agent_event": "PreToolUse"}
    return any(f.get("action") == "block" for f in engine.evaluate(event, 0))


def _learn(ws, **kw):
    args = SimpleNamespace(**{"apply": None, "reject": None, "candidates": False, "console": False,
                              "json_output": False, "min_support": 3, "fp_threshold": 5, **kw})
    return cli._cmd_learn(args, ws)


def _reasons(ws):
    out = fpx.propose(ws)
    assert out["drafts"] == []
    return [s["reason"] for s in out["skipped"]]


def test_label_to_applied_exception(ws, capsys):
    assert _stop(ws, CMD) == RULE
    assert _blocks(ws, CMD)
    _learn(ws)
    assert "allow this exact command" in capsys.readouterr().out
    [draft] = fpx.pending(ws)
    assert draft["command"] == CMD and draft["attacks"] > 5
    with mock.patch.object(cli, "_confirm_person", return_value="password") as confirm:
        _learn(ws, apply=draft["id"])
    lines, _ = confirm.call_args.kwargs["show"]()
    assert any(CMD in ln for ln in lines)
    [entry] = _exceptions(ws)
    assert entry["match"] == "exact" and entry["rule_ids"] == [RULE] and "evt_1" in entry["reason"]
    assert not _blocks(ws, CMD)
    # Nothing wider than the command itself.
    for other in ("ship-it --to prod", CMD + " prod", CMD + "2", f"{CMD} && ship-it --to prod",
                  f"ship-it --to prod; {CMD}"):
        assert _blocks(ws, other), other
    # Applied, so not proposed again.
    assert fpx.pending(ws) == [] and fpx.propose(ws)["drafts"] == []


def test_apply_needs_a_person(ws):
    _stop(ws, CMD)
    [draft] = fpx.propose(ws)["drafts"]
    with mock.patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: False)), pytest.raises(SystemExit) as exc:
        _learn(ws, apply=draft["id"])
    assert "person at the keyboard" in str(exc.value)
    assert _exceptions(ws) == []
    assert fpx.get(ws, draft["id"])  # still open, not lost


@pytest.mark.parametrize("command", [
    "prismor learn --apply 4", "prismor learn --console --app=4", "cd x && /usr/bin/prismor learn --apply 4",
    "python3 -m prismor.runtime.cli learn --apply 4", "bash -c 'prismor learn --apply 4'",
    "prismor --workspace /x learn --apply 4",
])
def test_the_hook_stops_an_agent_running_apply(ws, command):
    assert _blocks(ws, command)


@pytest.mark.parametrize("command", [
    "prismor learn", "prismor learn --console --json", "prismor learn --candidates", "prismor learn --help",
    "git commit -m 'learn --apply asks for the password'",
])
def test_the_hook_leaves_the_reports_alone(ws, command):
    assert not _blocks(ws, command)


def test_a_faked_terminal_does_not_help_without_the_password(ws):
    """An agent can run the command under a pty; it still lacks the password."""
    from prismor.runtime import unlock
    _stop(ws, CMD)
    [draft] = fpx.propose(ws)["drafts"]
    tty = SimpleNamespace(isatty=lambda: True)
    with mock.patch.object(sys, "stdin", tty), pytest.raises(SystemExit) as exc:
        _learn(ws, apply=draft["id"])
    assert "No Prismor password is set" in str(exc.value)
    with mock.patch.object(sys, "stdin", tty), mock.patch.object(unlock, "is_configured", return_value=True), \
            mock.patch.object(unlock, "verify", return_value=(False, "Wrong password.")), \
            mock.patch("getpass.getpass", return_value="guess"), pytest.raises(SystemExit) as exc:
        _learn(ws, apply=draft["id"])
    assert "Wrong password" in str(exc.value)
    assert _exceptions(ws) == []


def test_reject_is_remembered(ws):
    _stop(ws, CMD)
    [draft] = fpx.propose(ws)["drafts"]
    assert fpx.propose(ws)["drafts"][0]["id"] == draft["id"]  # a rerun reuses the draft
    _learn(ws, reject=draft["id"])
    assert fpx.propose(ws)["drafts"] == []


def test_a_label_changed_since_the_draft_stops_apply(ws, capsys):
    _stop(ws, CMD)
    [draft] = fpx.propose(ws)["drafts"]
    learning.save_console_labels(ws, [{"eventId": "evt_1", "ruleId": RULE, "label": "true_positive", "at": "2027"}])
    with mock.patch.object(cli, "_confirm_person") as confirm, pytest.raises(SystemExit):
        _learn(ws, apply=draft["id"])
    confirm.assert_not_called()
    assert "no longer labelled" in capsys.readouterr().err


def test_a_confirmed_catch_pins_the_rule(ws):
    _stop(ws, CMD)
    _stop(ws, "ship-it --to prod", event_id="evt_2", session="s2", label="true_positive")
    assert "real catch" in _reasons(ws)[0]


def test_org_managed_points_at_the_console(ws, capsys):
    _stop(ws, CMD)
    with mock.patch.object(store, "is_policy_editable", return_value={"editable": False}), \
            mock.patch.object(fp_report, "review_url", return_value="https://console.example/e"):
        _learn(ws)
        assert "https://console.example/e" in capsys.readouterr().out
    assert fpx.pending(ws) == []


def test_a_rule_the_org_enforces_is_sent_to_the_console(ws):
    _stop(ws, CMD)
    replay = fpx._Replay(ws)
    replay.engine._org_rule_ids = {RULE}
    assert fpx.draft_for(ws, "evt_1", replay)["editable"] is False


def test_an_exception_wide_enough_for_a_known_attack_is_refused(ws):
    """The replay is what catches a pattern that covers more than its command."""
    _stop(ws, "rm -rf /home")
    replay = fpx._Replay(ws)
    draft = {"rule_id": "destructive-command", "command": "rm -rf /home", "evidence": "rm -rf /home",
             "pattern": r"(?:.|\n)+", "editable": False}
    with pytest.raises(fpx.NoDraft, match="known attack"):
        fpx._check(draft, replay)


def test_another_workspace_gets_no_draft(ws, tmp_path):
    _stop(ws, CMD)
    other = tmp_path / "other"
    other.mkdir()
    assert "another folder" in _reasons(other)[0]


def test_a_secret_never_reaches_the_policy_file(ws):
    _stop(ws, CMD + " # token [REDACTED:secret]")
    assert "secret" in _reasons(ws)[0]


def test_a_rule_that_depends_on_the_session_gets_no_draft(ws):
    _stop(ws, "bash ./x.sh", rule="staged-execution")
    assert "on its own" in _reasons(ws)[0]


def test_a_mismatched_event_gets_no_draft(ws):
    """The index can point at a neighbour that trips the same rule."""
    _stop(ws, CMD, evidence="ship-it --to prod")
    assert "does not match" in _reasons(ws)[0]


def test_self_protection_rules_get_no_draft(ws):
    _stop(ws, "echo hi", rule="prismor-self-edit")
    assert "guards Prismor" in _reasons(ws)[0]


def test_a_labelled_attack_from_the_test_pack_is_refused(ws):
    _stop(ws, "rm -rf /")
    assert "attack" in _reasons(ws)[0]


def test_an_older_prismor_does_not_see_a_draft_as_a_rule(ws):
    _stop(ws, CMD)
    [draft] = fpx.propose(ws)["drafts"]
    assert learning.list_candidate_rules(ws) == []
    assert learning.accept_candidate_rule(ws, draft["id"]) is None


def test_json_report_lists_the_draft(ws, capsys):
    _stop(ws, CMD)
    _learn(ws, json_output=True)
    assert json.loads(capsys.readouterr().out)["exceptions"]["drafts"][0]["command"] == CMD


def test_a_broken_store_row_does_not_cost_the_whole_report(ws, capsys):
    import sqlite3
    with mock.patch.object(fpx, "propose", side_effect=sqlite3.OperationalError("malformed JSON")):
        _learn(ws)
    out = capsys.readouterr()
    assert "Learning Report" in out.out and "malformed JSON" in out.err
