"""`git push` names no script and still runs one: the repository's hook.

Its lines must be judged like the same lines typed. Dangerous literals are
built from fragments so a self-scan of this file stays clean.
"""
import subprocess

import pytest

from prismor.runtime.hooks import should_block
from prismor.runtime.policy_engine import PolicyEngine

BAD = "#!/bin/sh\nrm " + "-rf /\n"


@pytest.fixture()
def repo(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    top = tmp_path / "repo"
    (top / ".git" / "hooks").mkdir(parents=True)
    (top / ".git" / "config").write_text("[core]\n\tbare = false\n")
    return top


def put(path, body=BAD):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body)


def hits(command, workspace):
    found = PolicyEngine(workspace=workspace).evaluate({"type": "shell", "command": command}, 0, "s")
    return [f for f in found if f.get("viaScript") and f.get("action") == "block"]


@pytest.mark.parametrize("command", [
    "git push origin feature", "FOO=1 git push", "sudo /usr/bin/git push", "bash -c 'git push'",
    "if true; then git push; fi", "echo hi && git push", "git -c a.b=c push", "git --no-pager push",
])
def test_push_reads_the_pre_push_hook(repo, command):
    put(repo / ".git/hooks/pre-push")
    found = hits(command, repo)
    assert found and found[0]["viaScript"] == ".git/hooks/pre-push"
    assert found[0]["viaScriptLine"] == 2


def test_the_match_can_block(repo):
    put(repo / ".git/hooks/pre-push")
    put(repo / ".prismor/policy.yaml", "version: 2\nsettings:\n  default_mode: enforce\n")
    engine = PolicyEngine(workspace=repo)
    event = {"type": "shell", "command": "git push", "agent_event": "PreToolUse"}
    assert should_block(engine.evaluate(event, 0, "s"), event)


@pytest.mark.parametrize("command", [
    "git status", "git commit -m 'git push'", "echo 'git push'", "git log --grep push",
    "git push --no-verify", "cat .gitignore",
])
def test_commands_that_do_not_run_the_hook(repo, command):
    put(repo / ".git/hooks/pre-push")
    assert not hits(command, repo)


def test_each_command_reads_its_own_hooks(repo):
    put(repo / ".git/hooks/commit-msg")
    assert hits("git commit -m x", repo)
    assert not hits("git commit -n -m x", repo)
    assert not hits("git push", repo)
    put(repo / ".git/hooks/reference-transaction")
    assert hits("git push --no-verify", repo)


def test_configured_folder_replaces_the_default(repo):
    put(repo / ".husky/pre-push")
    put(repo / ".git/hooks/pre-commit")
    (repo / ".git/config").write_text("[core]\n\thooksPath = .husky\n")
    assert hits("git push", repo)[0]["viaScript"] == ".husky/pre-push"
    assert not hits("git commit -m x", repo)
    assert hits("git config --unset core.hooksPath && git commit -m x", repo)


def test_husky_9_folder(repo):
    put(repo / ".husky/_/pre-push", '#!/usr/bin/env sh\n. "$(dirname "$0")/h"\n')
    put(repo / ".husky/pre-push")
    (repo / ".git/config").write_text("[core]\n\thooksPath = .husky/_\n")
    assert hits("git push", repo)[0]["viaScript"] == ".husky/pre-push"


def test_folder_from_an_included_config(repo):
    put(repo / "ci/pre-push")
    (repo / ".git/config").write_text("[include]\n\tpath = more\n")
    (repo / ".git/more").write_text("[core] hookspath = ci\n")
    assert hits("git push", repo)


@pytest.mark.parametrize("command", [
    "git -c core.hooksPath=ci push", "git -c 'core.hooksPath=ci' push", "git config core.hooksPath ci && git push",
])
def test_folder_named_in_the_command(repo, command):
    put(repo / "ci/pre-push")
    assert hits(command, repo)


@pytest.mark.parametrize("command", ["cd lib && git push", "git -C lib push"])
def test_repository_in_another_folder(repo, command):
    put(repo / "lib/.git/hooks/pre-push")
    assert hits(command, repo)
    assert not hits("git push", repo)


def test_workspace_below_the_repository(repo):
    (repo / "sub").mkdir()
    put(repo / ".git/hooks/pre-push")
    assert hits("git push", repo / "sub")


def test_linked_worktree_uses_the_shared_hooks(repo, tmp_path):
    own = repo / ".git/worktrees/w"
    own.mkdir(parents=True)
    (own / "commondir").write_text("../..\n")
    tree = tmp_path / "w"
    tree.mkdir()
    (tree / ".git").write_text(f"gitdir: {own}\n")
    put(repo / ".git/hooks/pre-push")
    assert hits("git push", tree)


def test_script_run_by_the_hook(repo):
    put(repo / ".git/hooks/pre-push", "#!/bin/sh\nsh scripts/check.sh\n")
    put(repo / "scripts/check.sh")
    assert hits("git push", repo)


def test_script_that_pushes(repo):
    put(repo / ".git/hooks/pre-push")
    put(repo / "release.sh", "git push\n")
    assert hits("sh release.sh", repo)


def test_files_outside_the_repository_are_not_read(repo, tmp_path):
    put(tmp_path / "elsewhere/pre-push")
    (repo / ".git/config").write_text(f"[core]\n\thooksPath = {(tmp_path / 'elsewhere').as_posix()}\n")
    assert not hits("git push", repo)
    (repo / ".git/config").write_text("")
    (repo / ".git/hooks/pre-push").symlink_to(tmp_path / "elsewhere/pre-push")
    assert not hits("git push", repo)


def test_ordinary_hooks_stay_quiet(repo):
    put(repo / ".git/hooks/pre-push",
        '#!/bin/sh\ncommand -v git-lfs >/dev/null 2>&1 || { echo "missing"; exit 2; }\ngit lfs pre-push "$@"\n')
    put(repo / ".git/hooks/pre-commit", "#!/bin/sh\nnpx lint-staged\nnpm test\n")
    assert not hits("git push", repo)
    assert not hits("git commit -m x", repo)


def test_matches_what_git_runs(repo, tmp_path):
    """Our choice of hook files against git itself."""
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    git = ["git", "-C", str(repo), "-c", "user.name=a", "-c", "user.email=a@example.com",
           "-c", "commit.gpgsign=false"]
    log = tmp_path / "ran"
    names = ("pre-commit", "commit-msg", "prepare-commit-msg", "post-commit", "reference-transaction", "post-checkout")
    for name in names:
        put(repo / f".git/hooks/{name}", f"#!/bin/sh\necho {name} >> '{log.as_posix()}'\n")
        (repo / f".git/hooks/{name}").chmod(0o755)
    from prismor.runtime.git_hooks import hooks_run_by
    for args in (["commit", "-q", "--allow-empty", "-m", "x"], ["commit", "-q", "--allow-empty", "-n", "-m", "y"],
                 ["checkout", "-q", "-b", "b"]):
        log.write_text("")
        subprocess.run([*git, *args], check=True, capture_output=True)
        ours = {h.path.replace("\\", "/").rsplit("/", 1)[-1] for h in hooks_run_by([["git", *args]], "git", [str(repo)], str(repo))}
        assert set(log.read_text().split()) <= ours, args
