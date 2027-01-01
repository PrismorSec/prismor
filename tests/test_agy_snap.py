"""A snap-packaged agy cannot start a normal Prismor hook, and then runs every
call unscreened (agy 1.5.30, seen live 2026-12-24). Installed must not look fine."""
import os
import sys
from pathlib import Path

import pytest

from prismor.runtime import cli, hooks

pytestmark = pytest.mark.skipif(os.name != "posix", reason="snaps are Linux only")
REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def snap(tmp_path, monkeypatch):
    """`agy` as snapd lays it out, with a stand-in `snap` that runs the probe in
    its own home folder. ``deny`` makes it unable to start Python."""
    home, snap_home, bin_ = tmp_path / "home", tmp_path / "snap-home", tmp_path / "bin"
    for d in (home, snap_home, bin_):
        d.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(hooks.Path, "home", lambda: home)
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "state"))
    monkeypatch.setenv("PATH", f"{bin_}{os.pathsep}{os.environ['PATH']}")

    def write(deny=False, broken=False):
        body = "exit 1\n" if broken else (
            f'[ "$1 $2 $3 $4" = "run --shell antigravity-cli -c" ] || exit 9\nexport HOME="{snap_home}"\n'
            + (f'set -- 1 2 3 4 "$(printf %s "$5" | sed "s#{sys.executable}#/not/in/the/snap#")"\n' if deny else "")
            + 'exec sh -c "$5"\n')
        (bin_ / "snap").write_text("#!/bin/sh\n" + body)
        (bin_ / "snap").chmod(0o755)

    write()
    (bin_ / "antigravity-cli").symlink_to(bin_ / "snap")
    (bin_ / "agy").symlink_to("antigravity-cli")
    write.home, write.snap_home, write.bin = home, snap_home, bin_
    return write


def install(ws, scope="project"):
    ws.mkdir(exist_ok=True)
    return hooks.install_hooks(repo_root=REPO, workspace=ws, agent="antigravity", scope=scope, mode="enforce")[0]


def row(ws, scope="project"):
    return next(c for c in hooks.hook_health(ws, check_client=True) if c["scope"] == scope)


def test_hook_that_cannot_start_in_the_snap_is_reported(tmp_path, snap, capsys):
    snap(deny=True)
    ws = tmp_path / "ws"
    assert "cannot start inside it" in install(ws)["loadWarning"]
    assert row(ws)["state"] == "fail"
    assert hooks.hook_health(ws)[0]["state"] == "ok"  # the plain check stays passive
    with pytest.raises(SystemExit) as stop:
        cli._run_doctor(ws)
    assert stop.value.code and "screens nothing" in capsys.readouterr().out


def test_working_hook_in_the_snap_is_fine(tmp_path, snap):
    ws = tmp_path / "ws"
    assert not install(ws).get("loadWarning")
    assert row(ws)["state"] == "ok"


@pytest.mark.parametrize("scope", ["global", "user"])  # the CLI turns global into user
def test_global_hook_outside_the_snaps_home_is_reported(tmp_path, snap, scope):
    ws = tmp_path / "ws"
    assert "cannot read this hook file" in install(ws, scope)["loadWarning"]
    # The same file where the snap looks for it.
    seen = snap.snap_home / ".gemini" / "config" / "hooks.json"
    seen.parent.mkdir(parents=True)
    seen.write_text((snap.home / ".gemini" / "config" / "hooks.json").read_text())
    assert row(ws, "global")["state"] == "ok"


def test_snap_that_cannot_be_checked_only_warns(tmp_path, snap):
    snap(broken=True)
    ws = tmp_path / "ws"
    assert not install(ws).get("loadWarning")
    assert row(ws)["state"] == "warn" and "could not check" in row(ws)["detail"]


def test_ordinary_agy_is_never_probed(tmp_path, snap, monkeypatch):
    (snap.bin / "agy").unlink()
    (snap.bin / "agy").write_text("#!/bin/sh\n")
    (snap.bin / "agy").chmod(0o755)
    assert hooks._agy_snap() is None
    ws = tmp_path / "ws"
    snap(broken=True)
    assert not install(ws).get("loadWarning") and row(ws)["state"] == "ok"
