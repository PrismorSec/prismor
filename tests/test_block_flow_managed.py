"""The rest of the block -> exemption flow in an org-managed workspace: the
block message offers only what works there, doctor shows where an exemption
stands, and the update note does not repeat on every command."""

import tempfile
from pathlib import Path
from unittest import mock

import pytest

from prismor.runtime import unblock


def _floor_finding():
    return {"ruleId": "privilege-escalation", "severity": "CRITICAL",
            "category": "privilege_escalation", "title": "t",
            "pattern": r"\bsetcap\b"}


@pytest.fixture
def managed(tmp_path):
    cached = tmp_path / "remote-policy.yaml"
    cached.write_text("version: '1.0'\n")
    with mock.patch("prismor.runtime.enterprise.workspace_scope.is_managed", return_value=True), \
            mock.patch("prismor.runtime.enterprise.remote_policy.cached_policy_path", return_value=cached):
        yield tmp_path


# Item 4
@pytest.mark.parametrize("finding", [
    _floor_finding(),
    {"ruleId": "secret-access", "severity": "HIGH", "category": "secret_access",
     "title": "t", "pattern": r"\.ssh/id_rsa"},
])
def test_managed_block_offers_only_what_works(managed, finding):
    text = unblock.format_unblock(finding, workspace=managed, org_managed=True)
    assert "--yes" not in text  # `prismor allow ... --yes` is refused here
    assert "Or let the agent apply" not in text  # unlock window: local edits only
    assert "unless `prismor unlock` is open" not in text
    assert "run it in their own terminal" in text
    assert "retry the same call unchanged" in text


def test_managed_floor_block_routes_the_request_through_report_fp(managed):
    # The console's Allow -> This exact call on the reported event is the only
    # grant that lifts a floor rule; a repo exemption never does.
    f = {**_floor_finding(), "eventId": "evt_9", "onConsole": True}
    with mock.patch("prismor.runtime.enterprise.fp_report.review_url", return_value="https://c/x?event=evt_9"):
        text = unblock.format_unblock(f, workspace=managed, session_id="s", org_managed=True, enrolled=True)
    assert "prismor report-fp evt_9 --reason" in text
    assert "Allow -> This exact call there: https://c/x?event=evt_9" in text
    assert "exempt request" not in text
    assert text.count("prismor report-fp") == 1  # not repeated as a separate FP footer


def test_managed_floor_block_without_a_console_link_names_the_console_action(managed):
    text = unblock.format_unblock(_floor_finding(), workspace=managed, org_managed=True)
    assert "open this blocked event and pick Allow -> This exact call" in text


def test_capture_off_says_the_console_may_have_no_call(managed):
    with mock.patch("prismor.runtime.enterprise.remote_policy.current_full_capture", return_value=False):
        text = unblock.format_unblock(_floor_finding(), workspace=managed, org_managed=True)
    assert "full capture is off" in text


def test_an_exemption_that_did_not_match_is_named(managed):
    policy = {"settings": {"rule_exemptions": [
        {"id": "r1", "ruleId": "privilege-escalation", "scope": "session", "scopeId": "s",
         "action": "allow", "pattern": "some exact command"}]}}
    with mock.patch("prismor.runtime.enterprise.remote_policy.verify_and_load", return_value=policy):
        text = unblock.format_unblock(_floor_finding(), workspace=managed, org_managed=True)
    assert "has an exemption for privilege-escalation (session scope, one exact call)" in text
    assert "did not cover this call" in text


# An exact-call exemption the console can pin by hash, for redacted orgs and
# calls too long to upload.
def test_sha256_pattern_matches_only_the_same_call():
    from prismor.runtime.runtime import _apply_rule_exemptions, call_hash
    cmd = "python3 - <<'EOF'\nprint(1)\nEOF"
    finding = {"ruleId": "privilege-escalation", "category": "privilege_escalation", "action": "block"}
    ex = [{"ruleId": "privilege-escalation", "scope": "org", "scopeId": "org", "action": "allow",
           "pattern": call_hash(" ".join(cmd.split()))}]
    kept = _apply_rule_exemptions([dict(finding)], ex, session_id="s", subject=None,
                                  event={"type": "shell", "command": cmd})
    assert kept == []
    other = _apply_rule_exemptions([dict(finding)], ex, session_id="s", subject=None,
                                   event={"type": "shell", "command": cmd + " ; id"})
    assert other and other[0]["ruleId"] == "privilege-escalation"


def test_record_carries_the_call_hash_even_redacted():
    from prismor.runtime.enterprise.telemetry import assert_redacted, build_record
    from prismor.runtime.runtime import call_hash
    rec = build_record({"ruleId": "r", "title": "t", "severity": "HIGH"},
                       {"type": "shell", "command": "ls   -la"}, full_capture=False)
    assert rec["call_hash"] == call_hash("ls -la")
    assert_redacted(rec)


def test_unmanaged_block_keeps_local_steps(tmp_path):
    text = unblock.format_unblock(_floor_finding(), workspace=tmp_path)
    assert "prismor allow privilege-escalation --pattern" in text


# Item 5
def test_doctor_lists_exemptions_by_state(tmp_path):
    from prismor.runtime.enterprise import exemption_status as exs
    policy = {"settings": {
        "repo_exemptions": [{"id": "e1", "pattern": "github.com/o/applied", "expires": "2999-01-01T00:00:00Z"}],
        "rule_exemptions": [
            {"id": "r1", "ruleId": "privilege-escalation", "scope": "device", "pattern": "x",
             "expires": "2000-01-01T00:00:00Z"},
        ],
    }}
    exs.record_request("github.com/o/pending", "docs")
    exs.record_request("github.com/o/applied", "docs")
    with mock.patch("prismor.runtime.enterprise.remote_policy.verify_and_load", return_value=policy):
        lines = exs.lines(None)
    text = "\n".join(lines)
    assert "repo github.com/o/applied: applied (expires 2999-01-01T00:00:00Z)" in text
    assert "rule privilege-escalation" in text and "expired" in text and "this exact call" in text
    assert "repo github.com/o/pending: requested" in text
    assert "github.com/o/applied: requested" not in text


# Item 6
def _notice(monkeypatch, capsys, latest):
    from prismor.runtime import immunity_cli, version_check
    for k in ("PRISMOR_NO_UPDATE_CHECK", "AI_AGENT", "CLAUDECODE", "CODEX_THREAD_ID",
              "CODEX_SANDBOX", "CURSOR_AGENT", "GEMINI_CLI"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(version_check, "latest_known_version", lambda: latest)
    immunity_cli._update_notice()
    return capsys.readouterr().err


def test_update_note_once_a_day(monkeypatch, capsys):
    assert "999.0.0 is available" in _notice(monkeypatch, capsys, "999.0.0")
    assert _notice(monkeypatch, capsys, "999.0.0") == ""
    assert "999.0.1 is available" in _notice(monkeypatch, capsys, "999.0.1")
