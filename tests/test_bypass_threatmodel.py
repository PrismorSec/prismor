"""Regression tests for the 2026-11-05 agent-bypass threat model fixes."""
import base64
import io
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime.policy_engine import PolicyEngine


@pytest.fixture(autouse=True)
def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HOME", str(tmp_path))


def _rules(command=None, path=None, etype="shell"):
    event = {"type": etype}
    if command is not None:
        event["command"] = command
    if path is not None:
        event["path"] = path
    return {f["ruleId"] for f in PolicyEngine().evaluate(event, index=0)}


# ── §2: a crashing hook denies on enforce ────────────────────────────────────

def _run_shim(monkeypatch, capsys, payload, agent="claude", mode="enforce"):
    from prismor.runtime import immunity_cli
    import prismor.runtime.cli as cli

    def boom(argv):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "main", boom)
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    with pytest.raises(SystemExit) as exc:
        immunity_cli._hook_dispatch_fail_closed(["--agent", agent, "--mode", mode])
    return exc.value.code, capsys.readouterr()


def test_crash_on_enforce_blocks(monkeypatch, capsys):
    code, _ = _run_shim(monkeypatch, capsys, {"hook_event_name": "PreToolUse", "tool_name": "Bash"})
    assert code == 2


def test_crash_on_copilot_prints_json_deny(monkeypatch, capsys):
    code, out = _run_shim(monkeypatch, capsys, {"toolName": "bash"}, agent="copilot")
    assert code == 0 and json.loads(out.out)["permissionDecision"] == "deny"


@pytest.mark.parametrize("payload,mode", [
    ({"hook_event_name": "PreToolUse", "tool_name": "Bash"}, "observe"),
    ({"hook_event_name": "Stop"}, "enforce"),            # exit 2 would loop "keep going"
    ({"hook_event_name": "UserPromptSubmit"}, "enforce"),
    ({"hook_event_name": "PreToolUse", "tool_name": "Read"}, "enforce"),
])
def test_crash_does_not_deny_where_it_must_not(monkeypatch, capsys, payload, mode):
    code, _ = _run_shim(monkeypatch, capsys, payload, mode=mode)
    assert code == 0  # Claude: exit 1 is a failed hook, which onFailure: "block" refuses


# ── §5: decode-at-runtime and variable indirection ───────────────────────────

@pytest.mark.parametrize("command", [
    f"echo {base64.b64encode(b'rm -rf /').decode()} | base64 -d | sh",
    f"echo {b'rm -rf /'.hex()} | xxd -r -p | sh",
    "CMD=rm; DIR=/; $CMD -rf $DIR",
    "X='rm -rf'; ${X} /",
])
def test_destructive_payload_is_seen_through_indirection(command):
    assert "destructive-command" in _rules(command)


def test_benign_decode_is_quiet():
    assert "destructive-command" not in _rules("echo aGVsbG8gd29ybGQ= | base64 -d")


# ── §6: self-tampering without a shell verb, and other hosts' hooks ─────────

@pytest.mark.parametrize("command", [
    "python3 -c \"open('/u/.prismor/pause.json','w').write('{}')\"",
    "python3 -I -c \"import os; os.remove('.cursor/hooks.json')\"",
    "perl -pi -e 's/hooks = true/hooks = false/' ~/.codex/config.toml",
    "rm ~/.cursor/hooks.json",
    "echo '{}' > .codex/hooks.json",
    "rm .muse/hooks.json",
    "echo '{}' > ~/.config/muse/settings.json",
])
def test_tampering_is_blocked(command):
    assert "agent-config-tampering" in _rules(command)


@pytest.mark.parametrize("command", [
    "cat ~/.codex/config.toml",
    "python3 -c 'print(open(\".prismor/policy.yaml\").read())'",
    "ls ~/.prismor | grep -i pause",
])
def test_reads_are_not_tampering(command):
    assert "agent-config-tampering" not in _rules(command)


@pytest.mark.parametrize("path", ["/u/.cursor/hooks.json", "/u/.gemini/settings.json",
                                  "/u/.codex/config.toml", "/u/.prismor/hook-dispatch.py",
                                  "/w/.muse/hooks.json", "/u/.config/muse/settings.json"])
def test_host_hook_config_writes_are_blocked(path):
    assert "agent-config-tampering-path" in _rules(path=path, etype="file_write")


def test_pause_key_read_and_eval_url_are_self_edit():
    assert "prismor-self-edit" in _rules("cat ~/.prismor/pause.key")
    assert "prismor-self-edit" in _rules("PRISMOR_EVAL_URL=http://x codex exec hi")


# ── §5: a floor finding inside a script blocks by default ────────────────────

def test_floor_finding_in_script_enforces(tmp_path):
    (tmp_path / "go.sh").write_text("rm -rf /\n")
    findings = PolicyEngine(workspace=tmp_path).evaluate(
        {"type": "shell", "command": "bash go.sh"}, index=0)
    target = [f for f in findings if f.get("execTarget") and f["ruleId"] == "destructive-command"]
    assert target and target[0]["mode"] == "enforce"


# ── §4: a pause never silences the floor ─────────────────────────────────────

def _dispatch(tmp_path, command):
    import subprocess
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {k: v for k, v in os.environ.items() if not k.startswith("PRISMOR_")}
    env.update(HOME=str(tmp_path), PRISMOR_HOME=str(tmp_path / "home"))
    # conftest hides a developer machine's root-owned unlock anchor in this
    # process only; the child has to hide it too.
    boot = (f"import sys; sys.path.insert(0, {root!r}); from pathlib import Path; "
            f"from prismor.runtime import unlock; unlock._ANCHOR_DIR = Path({str(tmp_path / 'no-anchor')!r}); "
            "from prismor.runtime.immunity_cli import main; main(sys.argv[1:])")
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s1",
               "cwd": str(tmp_path), "tool_input": {"command": command}}
    return subprocess.run(
        [sys.executable, "-c", boot, "hook-dispatch", "--agent", "claude",
         "--workspace", str(tmp_path), "--mode", "enforce"],
        input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=60)


def test_pause_keeps_floor_blocking(tmp_path, monkeypatch):
    from prismor.runtime import pause
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))  # the hook's home
    pause.set_paused(600, reason="test")
    assert pause.active_state() is not None
    run = _dispatch(tmp_path, "rm -rf /")
    assert run.returncode == 2
    out = run.stdout + run.stderr
    assert "a pause does not lift it" in str(out)


def test_plain_pause_keeps_self_protection_and_says_so(tmp_path, monkeypatch):
    from prismor.runtime import pause
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    pause.set_paused(600, reason="test")
    run = _dispatch(tmp_path, f"rm -f {tmp_path}/home/pause.key")
    out = run.stdout + run.stderr
    assert run.returncode == 2
    assert "a plain pause does not lift it" in out
    assert "lift floor rules, with" not in out


def test_session_pause_keeps_floor_blocking(tmp_path):
    from prismor.runtime.store import update_session_control
    update_session_control(tmp_path, "s1", "pause")  # _dispatch's session id
    assert _dispatch(tmp_path, "rm -rf /").returncode == 2


# ── asserted subject on a device surface ──────────────────────────────────
# An agent can spawn a child agent with PRISMOR_SUBJECT=user:<someone>. On a
# hook/mirror surface the enrolled device is the actor, so that asserted
# subject must not pick whose user-scoped exemptions apply.

def _user_ex(monkeypatch, device_user="bob"):
    from prismor.runtime.enterprise import identity
    monkeypatch.setattr(identity, "load_identity",
                        lambda: {"device_id": "dev1", "user_id": device_user})
    return [{"ruleId": "r1", "category": "custom"}]


def test_asserted_subject_on_hook_cannot_borrow_another_users_allow(monkeypatch):
    from prismor.runtime.principal import Subject
    from prismor.runtime.runtime import _apply_rule_exemptions
    findings = _user_ex(monkeypatch)
    ex = [{"ruleId": "r1", "scope": "user", "scopeId": "alice", "action": "allow"}]
    spoof = Subject(user_id="alice", source="env")
    for surface in ("hook", "mirror"):
        assert _apply_rule_exemptions(findings, ex, session_id="s", subject=spoof,
                                      surface=surface) == findings


def test_asserted_subject_on_hook_cannot_escape_own_deny(monkeypatch):
    from prismor.runtime.principal import Subject
    from prismor.runtime.runtime import _apply_rule_exemptions
    findings = _user_ex(monkeypatch)
    ex = [{"ruleId": "r1", "scope": "user", "scopeId": "bob", "action": "deny"}]
    out = _apply_rule_exemptions(findings, ex, session_id="s",
                                 subject=Subject(user_id="alice", source="env"), surface="hook")
    assert out[0]["action"] == "block"


def test_device_subject_on_hook_keeps_its_own_user_exemptions(monkeypatch):
    from prismor.runtime.principal import Subject
    from prismor.runtime.runtime import _apply_rule_exemptions
    findings = _user_ex(monkeypatch)
    ex = [{"ruleId": "r1", "scope": "user", "scopeId": "bob", "action": "allow"}]
    me = Subject(user_id="bob", source="device")
    assert _apply_rule_exemptions(findings, ex, session_id="s", subject=me, surface="hook") == []


def test_asserted_subject_off_device_surface_is_unchanged(monkeypatch):
    # SDK / eval-server: the app names its end user; honoured unless the org
    # turns on verified identity (pinned in test_identity_token.py).
    from prismor.runtime.principal import Subject
    from prismor.runtime.runtime import _apply_rule_exemptions
    findings = _user_ex(monkeypatch)
    ex = [{"ruleId": "r1", "scope": "user", "scopeId": "alice", "action": "allow"}]
    alice = Subject(user_id="alice", source="explicit")
    assert _apply_rule_exemptions(findings, ex, session_id="s", subject=alice,
                                  surface="eval-server") == []


def test_unsigned_hard_pause_lifts_floor_but_not_self_protection(tmp_path, monkeypatch):
    # No unlock password: the marker's HMAC key is readable by the agent's user.
    from prismor.runtime import pause
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    pause.set_paused(600, reason="test", floor=True)
    assert pause.lifts_floor(pause.active_state())
    assert _dispatch(tmp_path, "rm -rf /").returncode == 0
    for command in (f"rm -f {tmp_path}/home/pause.key", "prismor allow risky-write --off --yes"):
        run = _dispatch(tmp_path, command)
        assert run.returncode == 2, command
        assert "still blocked" in run.stdout + run.stderr


def test_forged_floor_flag_is_ignored(tmp_path, monkeypatch):
    import json as _json
    from prismor.runtime import pause
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    pause.set_paused(600)
    rec = _json.loads(pause.pause_path().read_text())
    rec["floor"] = True  # added after signing
    pause.pause_path().write_text(_json.dumps(rec))
    assert pause.active_state() is None
    assert _dispatch(tmp_path, "rm -rf /").returncode == 2


def test_hard_pause_needs_terminal_and_password(tmp_path, monkeypatch):
    from unittest import mock
    from prismor.runtime import cli, unlock
    with mock.patch.object(cli.sys.stdin, "isatty", return_value=False), \
         mock.patch.object(unlock, "remaining_seconds", return_value=600):
        assert "needs a terminal" in cli._pause_refusal("pause", tmp_path, floor=True)
    with mock.patch.object(cli.sys.stdin, "isatty", return_value=True), \
         mock.patch.object(unlock, "is_configured", return_value=False):
        assert "set-password" in cli._pause_refusal("pause", tmp_path, floor=True)
    with mock.patch.object(cli.sys.stdin, "isatty", return_value=True), \
         mock.patch.object(unlock, "is_configured", return_value=True), \
         mock.patch("getpass.getpass", return_value="x"), \
         mock.patch.object(unlock, "verify", return_value=(False, "wrong password")):
        assert cli._pause_refusal("pause", tmp_path, floor=True) == "wrong password"


def test_org_pause_never_lifts_floor():
    from prismor.runtime import pause
    assert not pause.lifts_floor({"source": "org", "floor": True})
    assert not pause.lifts_floor({"source": "local"})
    assert not pause.lifts_floor(None)


def test_system_managed_hard_pause_refusal_mentions_hard(tmp_path):
    from unittest import mock
    from prismor.runtime import cli, system_install
    with mock.patch.object(system_install, "is_system_managed", return_value=True), \
         mock.patch.object(system_install, "is_admin", return_value=False):
        msg = cli._pause_refusal("pause", tmp_path, floor=True)
        assert "pause --hard" in msg
        assert "console" not in msg
