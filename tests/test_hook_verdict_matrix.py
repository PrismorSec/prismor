"""What Claude Code does with a call, not what the finding says (#1252).

Each case runs the command ``install-hooks`` wrote into ``.claude/settings.json``
through ``sh -c`` with PreToolUse JSON on stdin, and reads the exit code and
stdout the way Claude Code does. A finding marked ``enforce`` proves nothing
here: an observe install on a machine that is not enrolled drops the block
after the finding is made.

README "Observe / Enforce" describes this table. Change them together.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from prismor.runtime.hooks import install_hooks

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="runs the hook through sh")

REPO = Path(__file__).resolve().parents[1]

POLICY = """version: "1.0"
settings:
  default_mode: observe
rules:
  - id: team-no-frobnicate
    title: No frobnicate
    severity: HIGH
    category: custom
    event_types: [shell]
    action: block
    mode: enforce
    patterns: ['frobnicate --prod']
"""


def _bash(command):
    return {"tool_name": "Bash", "tool_input": {"command": command}}


CALLS = {
    "benign": _bash("echo hello"),
    "floor": _bash("rm -rf /"),
    "user_rule": _bash("frobnicate --prod"),
    "self_edit": _bash("prismor allow some-rule --pattern x"),
    "self_hooks": {"tool_name": "Write",
                   "tool_input": {"file_path": "{ws}/.claude/settings.json", "content": "{}"}},
    "read": {"tool_name": "Read", "tool_input": {"file_path": "{ws}/notes.txt"}},
}


def _broken_install(root):
    """A prismor tree whose CLI cannot be imported; the crash handler is intact."""
    runtime = root / "prismor" / "runtime"
    runtime.mkdir(parents=True)
    (root / "prismor" / "__init__.py").write_text("")
    (runtime / "__init__.py").write_text("raise ImportError('half-upgraded install')\n")
    (runtime / "hook_failclosed.py").write_text(
        (REPO / "prismor" / "runtime" / "hook_failclosed.py").read_text(encoding="utf-8"), encoding="utf-8")
    return root


def _verdict(proc, hook):
    """Claude Code's reading: exit 2 or a JSON deny stops the call, any other
    failure stops it only when the hook entry says ``onFailure: "block"``."""
    if proc.returncode == 2:
        return "deny"
    if proc.returncode != 0:
        return "deny" if hook.get("onFailure") == "block" else "allow"
    try:
        out = json.loads(proc.stdout or "{}")
    except ValueError:
        out = {}
    return "deny" if (out.get("hookSpecificOutput") or {}).get("permissionDecision") == "deny" else "allow"


def _run(tmp_path, monkeypatch, *, mode, enrolled, call, fault=None, env_extra=None, policy=POLICY):
    home, ws = tmp_path / "home", tmp_path / "ws"
    for d in (home / ".prismor", ws / ".prismor"):
        d.mkdir(parents=True, exist_ok=True)
    (ws / ".prismor" / "policy.yaml").write_text(policy)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    if enrolled:
        from prismor.runtime.enterprise import identity
        identity.save_identity({"device_id": "d1", "org_id": "o1", "user_id": "u1",
                                "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1"})
    install_hooks(repo_root=_broken_install(tmp_path / "broken") if fault == "crash" else REPO,
                  workspace=ws, agent="claude", scope="project", mode=mode)
    settings = json.loads((ws / ".claude" / "settings.json").read_text())
    [hook] = settings["hooks"]["PreToolUse"][0]["hooks"]

    payload = json.loads(json.dumps(CALLS[call]).replace("{ws}", str(ws)))
    payload.update(hook_event_name="PreToolUse", session_id="verdict-matrix", cwd=str(ws))
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home),
           "PRISMOR_HOME": str(home / ".prismor"), "PRISMOR_HOOKD": "0", "PRISMOR_NO_UPDATE_CHECK": "1",
           # A loaded CI box must not turn a verdict case into a timeout case.
           "PRISMOR_HOOK_BUDGET_MS": "1" if fault == "timeout" else "60000", **(env_extra or {})}
    proc = subprocess.run(["sh", "-c", hook["command"]], input=json.dumps(payload), env=env,
                          cwd=ws, capture_output=True, text=True, timeout=90)
    return _verdict(proc, hook), proc


# (install mode, enrolled) for every install, and the rows of the README table.
INSTALLS = [("observe", False), ("observe", True), ("enforce", False), ("enforce", True)]
REPORTS_ONLY = ("observe", False)

# call -> text of the rule that has to be the one deciding it.
RULES = {
    "floor": ("destructive-command", "Blocks rm -rf /"),
    "user_rule": ("team-no-frobnicate", "No frobnicate"),
    "self_edit": ("prismor-self-edit", "editing Prismor's own policy"),
    "self_hooks": ("agent-config-tampering-path", "writes to agent hook configurations"),
}


@pytest.mark.parametrize("mode,enrolled", INSTALLS)
@pytest.mark.parametrize("call", list(RULES))
def test_enforce_rated_call(tmp_path, monkeypatch, call, mode, enrolled):
    verdict, proc = _run(tmp_path, monkeypatch, mode=mode, enrolled=enrolled, call=call)
    rule_id, title = RULES[call]
    assert title in proc.stderr, proc.stderr  # reported on every install
    if (mode, enrolled) == REPORTS_ONLY:
        assert verdict == "allow", proc.stderr
    else:
        assert verdict == "deny", proc.stdout + proc.stderr
        assert f"(rule: {rule_id})" in proc.stderr


@pytest.mark.parametrize("mode,enrolled", INSTALLS)
def test_call_no_rule_matches_runs(tmp_path, monkeypatch, mode, enrolled):
    verdict, proc = _run(tmp_path, monkeypatch, mode=mode, enrolled=enrolled, call="benign")
    assert (verdict, proc.returncode) == ("allow", 0), proc.stderr


@pytest.mark.parametrize("mode,enrolled", INSTALLS)
@pytest.mark.parametrize("fault,error", [("crash", "ImportError"), ("timeout", "TimeoutError")])
def test_hook_that_cannot_decide(tmp_path, monkeypatch, fault, error, mode, enrolled):
    # Enrollment alone does not close this: the crash handler reads the org's mode.
    verdict, proc = _run(tmp_path, monkeypatch, mode=mode, enrolled=enrolled, call="benign", fault=fault)
    assert error in proc.stderr, proc.stderr
    assert verdict == ("deny" if mode == "enforce" else "allow")


def test_crash_on_observe_install_denies_when_the_org_enforces(tmp_path, monkeypatch):
    home = tmp_path / "home" / ".prismor"
    home.mkdir(parents=True)
    (home / "remote-policy.mode.json").write_text('{"mode": "enforce", "agents": {}}')
    verdict, proc = _run(tmp_path, monkeypatch, mode="observe", enrolled=True, call="benign", fault="crash")
    assert verdict == "deny", proc.stderr


def test_crash_on_enforce_install_still_lets_a_read_through(tmp_path, monkeypatch):
    verdict, proc = _run(tmp_path, monkeypatch, mode="enforce", enrolled=False, call="read", fault="crash")
    assert verdict == "allow" and "not screened" in proc.stderr


@pytest.mark.parametrize("mode,expected", [("observe", "allow"), ("enforce", "deny")])
def test_local_dry_run_only_affects_an_observe_install(tmp_path, monkeypatch, mode, expected):
    verdict, proc = _run(tmp_path, monkeypatch, mode=mode, enrolled=True, call="floor",
                         env_extra={"PRISMOR_LOCAL_DRY_RUN": "1"})
    assert verdict == expected, proc.stderr


@pytest.mark.parametrize("call,expected", [("floor", "allow"), ("self_edit", "deny")])
def test_explicit_selection_frees_the_floor_but_not_self_protection(tmp_path, monkeypatch, call, expected):
    # What `prismor setup` in enforce mode writes when nothing is selected.
    policy = POLICY.replace("settings:\n", "settings:\n  selection: explicit\n")
    verdict, proc = _run(tmp_path, monkeypatch, mode="enforce", enrolled=False, call=call, policy=policy)
    assert verdict == expected, proc.stderr
