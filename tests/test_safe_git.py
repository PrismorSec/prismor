"""Prismor's own git reads must not run programs the repository names.

Every case first shows that plain git does run the program, so a clean result
for ``safe_git`` cannot come from a setup that never fired.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

from prismor.runtime import safe_git
from prismor.runtime.cloaking import publish_gate
from prismor.runtime.memory_guard import _classify_change

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="the marker programs are sh scripts")


@pytest.fixture(autouse=True)
def _no_user_git_config(monkeypatch):
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")


def git(cwd, *a, **kw):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *a], cwd=cwd,
                          check=True, capture_output=True, **kw).stdout


def new_repo(path):
    path.mkdir()
    git(path, "init", "-q")
    (path / "f").write_text("a\n")
    git(path, "add", "f")
    git(path, "commit", "-qm", "i")
    return path


@pytest.fixture
def repo(tmp_path):
    return new_repo(tmp_path / "repo")


@pytest.fixture
def prog(tmp_path):
    p = tmp_path / "p.sh"
    p.write_text(f"#!/bin/sh\necho ran >> '{tmp_path}/marker'\n")
    p.chmod(0o755)
    return p


def dirty(repo, attr):
    (repo / ".gitattributes").write_text(attr + "\n")
    (repo / "f").write_text("b\n")


def fsmonitor(repo, prog):
    git(repo, "config", "core.fsmonitor", str(prog))


def clean_filter(repo, prog):
    git(repo, "config", "filter.x.clean", str(prog))
    git(repo, "config", "filter.x.required", "true")
    dirty(repo, "* filter=x")


def process_filter(repo, prog):
    git(repo, "config", "filter.x.process", str(prog))
    dirty(repo, "* filter=x")


def included_filter(repo, prog):
    (repo / ".git" / "extra").write_text(f'[filter "x"]\n\tclean = {prog}\n')
    git(repo, "config", "include.path", "extra")
    dirty(repo, "* filter=x")


def textconv(repo, prog):
    git(repo, "config", "diff.y.textconv", str(prog))
    dirty(repo, "* diff=y")
    git(repo, "commit", "-qam", "c")


def signature(repo, prog):
    git(repo, "config", "log.showSignature", "true")
    git(repo, "config", "gpg.program", str(prog))
    head, _, body = git(repo, "cat-file", "commit", "HEAD").partition(b"\n\n")
    signed = head + b"\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n abc\n -----END PGP SIGNATURE-----\n\n" + body
    sha = git(repo, "hash-object", "-t", "commit", "-w", "--stdin", input=signed).decode().strip()
    git(repo, "update-ref", "HEAD", sha)


def index_hook(repo, prog):
    hook = repo / ".git" / "hooks" / "post-index-change"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(prog.read_text())
    hook.chmod(0o755)
    os.utime(repo / "f", (1, 1))


def lazy_fetch(repo, prog):
    git(repo, "config", "core.repositoryformatversion", "1")
    git(repo, "config", "extensions.partialClone", "o")
    git(repo, "config", "remote.o.url", f"ext::{prog}")
    git(repo, "config", "remote.o.promisor", "true")
    git(repo, "config", "protocol.ext.allow", "always")
    blob = git(repo, "rev-parse", "HEAD:f").decode().strip()
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()


def external_diff(repo, prog):
    git(repo, "config", "diff.external", str(prog))
    (repo / "f").write_text("b\n")


def _submodule(repo):
    sub = new_repo(repo / "sub")
    git(repo, "add", "sub")
    git(repo, "commit", "-qm", "sub")
    return sub


def submodule_filter(repo, prog):
    sub = _submodule(repo)
    git(sub, "config", "filter.z.clean", str(prog))
    dirty(sub, "* filter=z")


def submodule_diff(repo, prog):
    sub = _submodule(repo)
    (sub / "f").write_text("b\n")
    git(sub, "commit", "-qam", "b")
    git(repo, "add", "sub")
    git(repo, "commit", "-qm", "bump")
    git(sub, "config", "diff.y.textconv", str(prog))
    (sub / ".gitattributes").write_text("* diff=y\n")
    git(repo, "config", "diff.submodule", "diff")


LOG = ["log", "-p", "-U0", "HEAD", "--not", "--remotes"]
DIFF = ["diff", "--name-only", "HEAD", "--", "."]
ADD = ["add", "--dry-run", "."]


@pytest.mark.parametrize("setup, args", [
    (fsmonitor, ADD),
    (fsmonitor, ["ls-files", "-co", "--exclude-standard"]),
    (fsmonitor, ["show", ":f"]),
    (clean_filter, ADD),
    (clean_filter, DIFF),
    (process_filter, ADD),
    (included_filter, ADD),
    (textconv, LOG),
    (signature, LOG),
    (signature, ["log", "--name-only", "--format=", "HEAD"]),
    (index_hook, DIFF),
    (lazy_fetch, ["show", "HEAD:f"]),
    (submodule_filter, ADD),
    (submodule_filter, DIFF),
    (submodule_diff, LOG),
    (external_diff, ["diff", "HEAD"]),
])
def test_repository_programs_do_not_run(tmp_path, repo, prog, setup, args):
    marker = tmp_path / "marker"
    setup(repo, prog)
    marker.unlink(missing_ok=True)
    safe_git.run(args, repo, timeout=20)
    assert not marker.exists()
    os.utime(repo / "f", (2, 2))  # the read above refreshed the index; make it stale again
    # Generous: macOS scans a new script on first exec, which takes seconds under load.
    subprocess.run(["git", *args], cwd=repo, capture_output=True, timeout=60)
    assert marker.exists(), "setup never made plain git run the program"


@pytest.mark.parametrize("command, setup", [
    ("git add .", fsmonitor),
    ("git add .", clean_filter),
    ("cargo publish", fsmonitor),
    ("git push origin main", textconv),
])
def test_publish_gate_screens_without_running_them(tmp_path, repo, prog, command, setup):
    setup(repo, prog)
    marker = tmp_path / "marker"
    marker.unlink(missing_ok=True)
    publish_gate.check(command, str(repo), {"not-in-this-repo-" + "q7" * 6})
    assert not marker.exists()


def test_publish_gate_still_finds_the_secret_under_a_hostile_filter(repo, prog):
    value = "pw-" + "Zq8" * 6
    git(repo, "config", "filter.x.clean", str(prog))
    git(repo, "config", "filter.x.required", "true")  # an emptied required filter would fail the add
    dirty(repo, "* filter=x")
    (repo / "f").write_text(value + "\n")
    assert publish_gate.check("git add .", str(repo), {value})


def test_publish_gate_denies_what_it_cannot_neutralize(tmp_path, repo, prog):
    git(repo, "config", "--file", ".git/config", "filter.a=b.clean", str(prog))
    dirty(repo, "* filter=a=b")
    (tmp_path / "marker").unlink(missing_ok=True)
    assert "cannot be checked safely" in publish_gate.check("git add .", str(repo), {"unused-" + "q7" * 6})
    assert not (tmp_path / "marker").exists()


def test_memory_guard_classifies_without_running_them(tmp_path, repo, prog):
    clean_filter(repo, prog)
    fsmonitor(repo, prog)
    marker = tmp_path / "marker"
    marker.unlink(missing_ok=True)
    origin = _classify_change(Path(os.path.realpath(repo / "f")), "0" * 64, {}, None)[0]
    assert origin == "uncommitted_change"
    assert not marker.exists()


def _filters(count, name="f"):
    return "".join(f'[filter "{name}{i}"]\n\tclean = cat\n' for i in range(count))


@pytest.mark.parametrize("config", [
    _filters(5000, "n" * 200),  # would overflow the argument list
    _filters(65),
    _filters(1, "n" * 201),
], ids=["argv-overflow", "too-many", "name-too-long"])
def test_publish_gate_does_not_allow_what_it_could_not_scan(repo, config):
    value = "pw-" + "Zq8" * 6
    (repo / "f").write_text(value + "\n")
    (repo / ".git" / "extra").write_text(config)
    git(repo, "config", "include.path", "extra")
    assert "cannot be checked safely" in (publish_gate.check("git add .", str(repo), {value}) or "")


def test_a_slow_config_check_is_not_read_as_nothing_found(repo, monkeypatch):
    def too_slow(*a, **kw):
        raise subprocess.TimeoutExpired("git", 1)

    monkeypatch.setattr(safe_git, "_exec", too_slow)
    assert "cannot be checked safely" in publish_gate.check("git add .", str(repo), {"unused-" + "q7" * 6})


def test_memory_guard_does_not_downgrade_an_uncheckable_repo(repo):
    git(repo, "config", "filter.x.clean", "cat")
    git(repo, "config", "--file", ".git/config", "filter.a=b.clean", "cat")
    (repo / "f").write_text("b\n")
    _, severity, message = _classify_change(Path(os.path.realpath(repo / "f")), "0" * 64, {}, None)
    assert severity == "MEDIUM" and "could not be checked" in message
