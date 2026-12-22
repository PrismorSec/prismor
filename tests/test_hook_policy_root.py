"""Which folder's policy a global hook (no --workspace) trusts.

`prismor allow` saves to the nearest folder with .prismor/policy.yaml or .git.
The hook reads the git root, or the current folder itself outside git, so an
exception saved from a subfolder outside git is not applied there. The first
test records that known mismatch. The other two say why the hook cannot just
use the CLI's resolver: a policy file in a shared parent folder, or nested in a
repo, could then switch off rules it cannot reach today. These drive the real
CLI and the real hook in subprocesses."""
import json
import os
import subprocess
import sys

import pytest

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULE = "destructive-command"
CMD = "rm -rf /"
# `selection: explicit` with nothing listed: every rule but self-protection
# stops blocking. The worst a planted policy file can say.
LOOSE = "version: '1.0'\nsettings:\n  selection: explicit\n  default_mode: observe\n"


def _prismor(home, cwd, *args, stdin=""):
    env = {k: v for k, v in os.environ.items() if not k.startswith("PRISMOR_")}
    env.update(HOME=str(home), USERPROFILE=str(home), PRISMOR_HOME=str(home / ".prismor"))
    boot = f"import sys; sys.path.insert(0, {root!r}); from prismor.runtime.immunity_cli import main; main(sys.argv[1:])"
    return subprocess.run([sys.executable, "-c", boot, *args], input=stdin,
                          capture_output=True, text=True, env=env, cwd=cwd, timeout=60)


def _hook(home, cwd):
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "session_id": "s1",
               "cwd": str(cwd), "tool_input": {"command": CMD}}
    return _prismor(home, cwd, "hook-dispatch", "--agent", "claude", "--mode", "enforce",
                    stdin=json.dumps(payload)).returncode


def _policy(folder, text):
    (folder / ".prismor").mkdir(parents=True)
    (folder / ".prismor" / "policy.yaml").write_text(text, encoding="utf-8")
    return folder


@pytest.fixture
def home(tmp_path):
    h = tmp_path / "home"
    h.mkdir()
    return h


def test_allow_from_subfolder_outside_git_is_not_read_by_the_hook(tmp_path, home):
    proj = _policy(tmp_path / "proj", "version: '1.0'\n")
    sub = proj / "sub"
    sub.mkdir()
    r = _prismor(home, sub, "allow", RULE, "--pattern", CMD, "--yes")
    assert r.returncode == 0, r.stderr
    assert RULE in (proj / ".prismor" / "policy.yaml").read_text(encoding="utf-8")
    assert not (sub / ".prismor").exists()
    assert _hook(home, proj) == 0  # the exception itself works
    assert _hook(home, sub) == 2   # but not where it was typed


def test_policy_in_shared_parent_does_not_relax_folders_below(tmp_path, home):
    shared = _policy(tmp_path / "shared", LOOSE)
    (shared / "work").mkdir()
    assert _hook(home, shared) == 0  # the file does relax its own folder
    assert _hook(home, shared / "work") == 2


def test_nested_policy_inside_git_repo_does_not_relax_the_hook(tmp_path, home):
    (tmp_path / "repo" / ".git").mkdir(parents=True)
    nested = _policy(tmp_path / "repo" / "vendor", LOOSE)
    assert _hook(home, nested) == 2


def _global_claude_hook(home):
    (home / ".claude").mkdir()
    (home / ".claude" / "settings.json").write_text(json.dumps({"hooks": {"PreToolUse": [
        {"matcher": "*", "hooks": [{"type": "command", "command": "prismor hook-dispatch --agent claude"}]}]}}))


def _allow(home, cwd, *extra):
    r = _prismor(home, cwd, "allow", RULE, "--pattern", CMD, "--yes", *extra)
    assert r.returncode == 0, r.stderr
    return r.stdout


def test_allow_names_the_folder_the_global_hook_reads(tmp_path, home):
    _global_claude_hook(home)
    proj = _policy(tmp_path / "proj", "version: '1.0'\n")
    sub = proj / "sub"
    sub.mkdir()
    out = _allow(home, sub)
    assert "will not see this change" in out
    assert f"--workspace {sub.resolve()}" in out
    # The command it suggests clears the block, and has nothing left to say.
    assert "will not see" not in _allow(home, sub, "--workspace", str(sub))
    assert _hook(home, sub) == 0


def test_allow_notice_for_nested_policy_warns_it_covers_the_repo(tmp_path, home):
    _global_claude_hook(home)
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    out = _allow(home, _policy(repo / "nested", "version: '1.0'\n"))
    assert f"To cover {repo.resolve()} (the whole repo)" in out


def test_no_allow_notice_when_the_hook_reads_the_same_folder_or_is_not_global(tmp_path, home):
    proj = _policy(tmp_path / "proj", "version: '1.0'\n")
    (proj / "sub").mkdir()
    assert "will not see" not in _allow(home, proj / "sub")  # no global hook
    _global_claude_hook(home)
    assert "will not see" not in _allow(home, proj)
