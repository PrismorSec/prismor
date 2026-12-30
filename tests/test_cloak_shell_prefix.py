"""shell-prefix.sh: scrub Bash output at execution time, so decloak.sh can leave
the call unchanged (auto mode refuses later calls once one was rewritten).

The assembled command below is the shape Claude Code 2.1.352 hands to
CLAUDE_CODE_SHELL_PREFIX for a Bash tool call, captured with a logging prefix.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO))

from prismor.runtime.cloaking import installer  # noqa: E402

_HOOKS = _REPO / "prismor" / "runtime" / "cloaking" / "hooks"
_WRAP = _HOOKS / "shell-prefix.sh"
_CANARY = "sk-live-CANARY-0123456789abcdef0123456789abcdef"

pytestmark = pytest.mark.skipif(os.name == "nt", reason="bash-only feature")


@pytest.fixture
def env(tmp_path):
    home = tmp_path / "home"
    (home / "secrets").mkdir(parents=True)
    (home / "secrets" / "CANARY").write_text(_CANARY)
    base = {k: v for k, v in os.environ.items() if not k.startswith(("PRISMOR_", "CLAUDE"))}
    return {**base, "PRISMOR_HOME": str(home), "CLAUDE_PID": "4242", "CLAUDE_CODE_SESSION_ID": "sess-1",
            "SHELL": "/bin/bash"}


def _ack(env) -> Path:
    return Path(env["PRISMOR_HOME"]) / "cloak-wrap" / "4242-sess-1"


def _bash_call(tmp_path, command: str, shell: str = "bash") -> str:
    snap = tmp_path / "shell-snapshots" / f"snapshot-{shell}-test.sh"
    snap.parent.mkdir(exist_ok=True)
    snap.write_text("")
    quoted = command.replace("'", "'\\''")
    return f"source {snap} 2>/dev/null || true && eval '{quoted}' < /dev/null && pwd -P >| {tmp_path}/claude-ab12-cwd"


def _to_file(env, tmp_path, arg: str):
    """Run the wrapper with stdout a regular file, as a Bash tool call is."""
    out = tmp_path / "out"
    with out.open("wb") as fh:
        rc = subprocess.run(["bash", str(_WRAP), arg], stdout=fh, stderr=subprocess.PIPE, env=env, cwd=tmp_path).returncode
    return out.read_text(), rc


def test_bash_call_is_scrubbed_and_acked(env, tmp_path):
    out, rc = _to_file(env, tmp_path, _bash_call(tmp_path, f"echo k={_CANARY}; echo e={_CANARY} >&2"))
    assert rc == 0
    assert out == "k=@@SECRET:CANARY@@\ne=@@SECRET:CANARY@@\n"
    assert (tmp_path / "claude-ab12-cwd").read_text().strip() == os.path.realpath(tmp_path)
    assert _ack(env).exists()


def test_failed_bash_call_keeps_status_and_is_scrubbed(env, tmp_path):
    out, rc = _to_file(env, tmp_path, _bash_call(tmp_path, f"echo {_CANARY}; exit 3"))
    assert (out, rc) == ("@@SECRET:CANARY@@\n", 3)


def test_hook_or_mcp_passes_through_untouched(env, tmp_path):
    r = subprocess.run(["bash", str(_WRAP), f"cat; echo {_CANARY}; echo err >&2; exit 2"],
                       input=b"payload\x00no-newline", capture_output=True, env=env, cwd=tmp_path)
    assert r.stdout == b"payload\x00no-newline" + _CANARY.encode() + b"\n"
    assert (r.stderr, r.returncode) == (b"err\n", 2)
    assert not _ack(env).exists()


def test_unknown_shape_to_a_file_is_scrubbed_without_ack(env, tmp_path):
    out, _ = _to_file(env, tmp_path, f"echo {_CANARY}")
    assert out == "@@SECRET:CANARY@@\n"
    assert not _ack(env).exists()


def test_bash_shape_on_a_pipe_is_scrubbed_without_ack(env, tmp_path):
    r = subprocess.run(["bash", str(_WRAP), _bash_call(tmp_path, f"echo {_CANARY}")],
                       capture_output=True, text=True, env=env, cwd=tmp_path)
    assert r.stdout == "@@SECRET:CANARY@@\n"
    assert not _ack(env).exists()


@pytest.mark.skipif(not shutil.which("zsh"), reason="zsh not installed")
def test_runs_under_the_snapshot_shell(env, tmp_path):
    out, _ = _to_file(env, tmp_path, _bash_call(tmp_path, "echo v=${ZSH_VERSION:+zsh}", shell="zsh"))
    assert out == "v=zsh\n"


def _decloak(env, command: str, tool: str = "Bash"):
    if not shutil.which("jq"):
        pytest.skip("jq not installed")
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": command},
               "session_id": "sess-1"}
    r = subprocess.run(["bash", str(_HOOKS / "decloak.sh")], input=json.dumps(payload), capture_output=True,
                       text=True, env=env)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)["hookSpecificOutput"] if r.stdout.strip() else None


def test_decloak_stops_rewriting_only_once_the_wrapper_proved_itself(env, tmp_path):
    shim = str(Path(env["PRISMOR_HOME"]) / "shell-prefix.sh")
    wired = {**env, "CLAUDE_CODE_SHELL_PREFIX": shim}
    assert "updatedInput" in _decloak(wired, "ls"), "no ack yet"
    _ack(env).parent.mkdir(parents=True)
    _ack(env).touch()
    assert _decloak(wired, "ls") is None
    assert "updatedInput" in _decloak(env, "ls"), "prefix not set"
    assert "updatedInput" in _decloak({**env, "CLAUDE_CODE_SHELL_PREFIX": "/usr/local/bin/audit"}, "ls")
    assert "updatedInput" in _decloak({**wired, "CLAUDE_PID": "9"}, "ls"), "another process"
    assert "updatedInput" in _decloak(wired, "echo @@SECRET:CANARY@@")
    assert "updatedInput" in _decloak(wired, "ls", tool="Monitor")


# ── the first call of a new process: a proof remembered from an earlier one ──
# These run decloak.sh the way Claude Code does with the prefix set: through it.

_OLD = 1_700_000_000


@pytest.fixture
def proven(env, tmp_path):
    """The env of a second Claude Code process, after a first one proved the setup."""
    if not shutil.which("jq"):
        pytest.skip("jq not installed")
    home = Path(env["PRISMOR_HOME"])
    project, user = tmp_path / "proj", tmp_path / "userhome"
    hooks = tmp_path / "pkg" / "hooks"
    shutil.copytree(_HOOKS, hooks)
    shutil.copy(_HOOKS.parent / "encoded.py", hooks.parent)
    settings = [project / ".claude" / "settings.local.json", user / ".claude" / "settings.json"]
    for f in settings:
        f.parent.mkdir(parents=True)
        f.write_text("{}")
    shim = home / "shell-prefix.sh"
    shim.write_text(f'#!/usr/bin/env bash\nw={hooks}/shell-prefix.sh\n'
                    '[ -f "$w" ] && exec /bin/bash "$w" "$1"\nexec /bin/bash -c "$1"\n')
    shim.chmod(0o755)
    for f in [shim, *settings, *hooks.iterdir(), hooks.parent / "encoded.py"]:
        os.utime(f, (_OLD, _OLD))
    first = {**env, "HOME": str(user), "CLAUDE_PROJECT_DIR": str(project), "CLAUDE_CODE_SHELL_PREFIX": str(shim),
             "AI_AGENT": "claude-code_2-1-358_harness", "CLAUDE_CODE_ENTRYPOINT": "cli", "HOOKS": str(hooks)}
    assert _hook(first), "nothing is proven yet"
    _to_file(first, tmp_path, _bash_call(tmp_path, "true"))
    assert _hook(first) is None
    assert len(list((home / "cloak-wrap").glob("proof-*"))) == 1
    return {**first, "CLAUDE_PID": "5151", "CLAUDE_CODE_SESSION_ID": "sess-2"}


def _hook(env, command="ls", tool="Bash", via=None):
    """The rewritten command, or None when the call is left as written."""
    payload = json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": {"command": command},
                          "session_id": "s"})
    argv = via or [env["CLAUDE_CODE_SHELL_PREFIX"]]
    r = subprocess.run([*argv, f'"{env["HOOKS"]}/decloak.sh"'], input=payload, capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)["hookSpecificOutput"]["updatedInput"]["command"] if r.stdout.strip() else None


def test_first_calls_of_a_proven_setup_are_left_alone(proven, tmp_path):
    assert [_hook(proven, c) for c in ("ls", "git status", f"cat {tmp_path}/x")] == [None] * 3
    out, _ = _to_file(proven, tmp_path, _bash_call(tmp_path, f"echo {_CANARY}"))
    assert out == "@@SECRET:CANARY@@\n"  # what was left alone is still masked
    assert _hook(proven) is None


@pytest.mark.parametrize("change", [
    {"AI_AGENT": "claude-code_2-1-359_harness"},   # another version, newer or older
    {"AI_AGENT": "claude-code_2-1-358_agent"},     # inherited from an outer Claude's Bash call
    {"AI_AGENT": ""},                              # a version that does not say
    {"CLAUDE_CODE_ENTRYPOINT": "claude-desktop"},
    {"CLAUDE_PROJECT_DIR": "/another/project"},
    {"CLAUDE_PROJECT_DIR": ""},
    {"CLAUDE_CODE_SHELL_PREFIX": "/bin/sh"},
    {"CLAUDE_PID": ""},
])
def test_another_setup_is_still_rewritten(proven, change):
    shim = proven["CLAUDE_CODE_SHELL_PREFIX"]
    assert _hook({**proven, **change}, via=[shim])


def test_a_prefix_claude_code_ignores_is_not_trusted(proven):
    direct = ["/bin/bash", "-c"]
    assert _hook(proven, via=direct)
    assert _hook({**proven, "PRISMOR_PREFIX_PID": "4242"}, via=direct), "inherited from an outer process"


def test_a_missing_wrapper_is_not_trusted(proven):
    (Path(proven["HOOKS"]) / "shell-prefix.sh").unlink()
    assert _hook(proven)


@pytest.mark.parametrize("path", [
    "{CLAUDE_PROJECT_DIR}/.claude/settings.json", "{CLAUDE_PROJECT_DIR}/.claude/settings.local.json",
    "{HOME}/.claude/settings.json", "{HOME}/.claude/settings.local.json", "{HOME}/.claude/remote-settings.json",
    "{PRISMOR_HOME}/shell-prefix.sh", "{HOOKS}/shell-prefix.sh", "{HOOKS}/scrub-stream.sh", "{HOOKS}/../encoded.py",
])
def test_a_change_to_settings_or_the_scrubber_ends_the_trust(proven, path):
    f = Path(path.format(**proven))
    f.touch()
    later = f.stat().st_mtime + 5
    os.utime(f, (later, later))
    assert _hook(proven)


@pytest.mark.parametrize("name", ["{CLAUDE_PROJECT_DIR}/.claude/settings.local.json", "{HOME}/.claude/settings.json"])
@pytest.mark.parametrize("change", ["deleted", "replaced by an older file"])
def test_a_settings_change_that_leaves_no_newer_date_ends_the_trust(proven, name, change):
    f = Path(name.format(**proven))
    f.unlink()
    if change != "deleted":
        f.write_text('{"model": "x"}')
        os.utime(f, (_OLD, _OLD))
    assert _hook(proven)


def test_trust_ends_when_bash_calls_never_reach_the_wrapper(proven):
    assert _hook(proven) is None
    wrap = Path(proven["PRISMOR_HOME"]) / "cloak-wrap"
    os.utime(wrap / "5151-sess-2.tried", (_OLD, _OLD))   # a while ago, and still no ack
    assert _hook(proven)
    assert not list(wrap.glob("proof-*"))
    assert _hook(proven), "stays rewritten"
    assert _hook({**proven, "CLAUDE_PID": "6161"}), "and so does the next process"


def test_no_trust_when_it_cannot_be_checked_later(proven):
    if os.geteuid() == 0:
        pytest.skip("root can write anywhere")
    wrap = Path(proven["PRISMOR_HOME"]) / "cloak-wrap"
    wrap.chmod(0o500)
    try:
        assert _hook(proven)
    finally:
        wrap.chmod(0o700)


def test_what_still_needs_the_rewrite_in_a_proven_setup(proven, tmp_path):
    assert _hook(proven, tool="Monitor")
    assert _hook(proven, "echo @@SECRET:CANARY@@")
    index = Path(proven["PRISMOR_HOME"]) / "sandbox" / "active.tsv"
    index.parent.mkdir()
    index.write_text(f"{proven['CLAUDE_PROJECT_DIR']}\t/usr/bin/python3 -I x sandbox --workspace w run\n")
    assert "__PRISMOR_SANDBOX_" in _hook(proven)


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "userhome"))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "ph"))
    monkeypatch.delenv("CLAUDE_CODE_SHELL_PREFIX", raising=False)
    monkeypatch.delenv("PRISMOR_SECRETS_DIR", raising=False)
    ws = tmp_path / "ws"
    ws.mkdir()
    return ws


def test_install_exec_wrap_is_opt_in_and_local_only(project, tmp_path):
    installer.install(workspace=project)
    assert not (project / ".claude" / "settings.local.json").exists()

    installer.install(workspace=project, enable_exec_wrap=True)
    shim = tmp_path / "ph" / "shell-prefix.sh"
    local = json.loads((project / ".claude" / "settings.local.json").read_text())
    assert local["env"]["CLAUDE_CODE_SHELL_PREFIX"] == str(shim)
    assert "CLAUDE_CODE_SHELL_PREFIX" not in (project / ".claude" / "settings.json").read_text()

    installer.uninstall(workspace=project)
    assert "env" not in json.loads((project / ".claude" / "settings.local.json").read_text())


def test_shim_still_runs_commands_when_the_package_is_gone(project, tmp_path, monkeypatch):
    monkeypatch.setattr(installer, "_SHELL_PREFIX", tmp_path / "gone.sh")
    installer.install(workspace=project, enable_exec_wrap=True)
    r = subprocess.run([str(tmp_path / "ph" / "shell-prefix.sh"), "echo ok; exit 4"], capture_output=True, text=True)
    assert (r.stdout, r.returncode) == ("ok\n", 4)


def test_install_leaves_another_prefix_alone(project):
    local = project / ".claude" / "settings.local.json"
    local.parent.mkdir()
    local.write_text(json.dumps({"env": {"CLAUDE_CODE_SHELL_PREFIX": "/usr/local/bin/audit"}}))
    result = installer.install(workspace=project, enable_exec_wrap=True)
    assert any("NOT set" in line for line in result["hooksInstalled"])
    assert json.loads(local.read_text())["env"]["CLAUDE_CODE_SHELL_PREFIX"] == "/usr/local/bin/audit"


@pytest.mark.skipif(not shutil.which("git"), reason="git not installed")
def test_local_settings_never_reach_a_commit(project):
    git = lambda *a: subprocess.run(["git", "-C", str(project), *a], capture_output=True, text=True, check=True).stdout
    git("init", "-q")
    ran = project / "fsmonitor-ran"
    hook = project / "monitor.sh"
    hook.write_text(f"#!/bin/sh\ntouch '{ran}'\n")
    hook.chmod(0o755)
    git("config", "core.fsmonitor", str(hook))  # a repository must not run this through the installer
    installer.install(workspace=project, enable_exec_wrap=True)
    assert not ran.exists()
    git("config", "--unset", "core.fsmonitor")
    assert "settings.local.json" not in git("status", "--porcelain", "-uall")

    git("add", "-f", ".claude/settings.local.json")
    installer.uninstall(workspace=project)
    result = installer.install(workspace=project, enable_exec_wrap=True)
    assert any("committed to git" in line for line in result["hooksInstalled"])
