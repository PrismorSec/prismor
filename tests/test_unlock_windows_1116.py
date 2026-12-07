"""Issue 1116, Windows: the admin-only anchor and Windows spellings of the
files a window never lifts.

The spelling tests run everywhere (the respelling is platform-agnostic); the
ACL tests need a real Windows file system.
"""
import os
import sys
from pathlib import Path

import pytest

from prismor.runtime import unlock
from prismor.runtime.policy_engine import _respell_windows

CRED = "un" + "lock" + ".json"  # kept out of literal source text
HOME = r"$HOME\.prismor"

WINDOWS_SPELLINGS = [
    rf"Get-Content {HOME}\un`lock.json",                        # PowerShell escape
    rf"type %USERPROFILE%\.prismor\un^lock.json",               # cmd escape
    rf"Get-Content {HOME}\unlo*.json",                          # wildcard
    rf"Get-Content {HOME}\un?ock.json",
    r"type C:\Users\ADMINI~1\.prismor\UNLOCK~1.JSO",            # 8.3 short name
    rf'Get-Content ($HOME + "\.prismor\un" + "lock.json")',     # joined literals
    rf'Set-Content {HOME}\un`lock.json "{{}}"',                 # a write, escaped
]


@pytest.mark.parametrize("command", WINDOWS_SPELLINGS)
def test_windows_spelling_names_the_credential(command):
    assert CRED in _respell_windows(command)
    assert not unlock.may_lift("prismor-self-edit", command)


@pytest.mark.parametrize("command", WINDOWS_SPELLINGS)
def test_windows_spelling_is_blocked_with_a_window_open(tmp_path, monkeypatch, command):
    from tests.test_unlock_window_lift import _dispatch, _open_window
    assert _dispatch(tmp_path, command).returncode == 2
    _open_window(tmp_path, monkeypatch)
    assert _dispatch(tmp_path, command).returncode == 2


@pytest.mark.parametrize("command", [
    r"ls C:\work\*.json",
    rf"Get-Content {HOME}\*.json",          # no letter before the wildcard
    "rm -rf ~/.prismor/cache/*",            # not the home's own folder
    "echo a^b",
    "git log --oneline HEAD~3",
    "grep -E '^foo' notes.txt",
    "gh issue create --title gap --body 'a writer can forge un`lock.json on Windows'",
])
def test_near_misses_stay_allowed(tmp_path, command):
    from tests.test_unlock_window_lift import _dispatch
    assert _dispatch(tmp_path, command).returncode == 0


# ── the anchor (real ACLs) ───────────────────────────────────────────────────

win_only = pytest.mark.skipif(sys.platform != "win32", reason="Windows ACLs")


@win_only
def test_admin_only_on_real_paths(tmp_path):
    from prismor.runtime.winutil import admin_only
    f = tmp_path / "x.pub"
    f.write_text("a" * 64)
    assert not admin_only(f)  # under the user's profile, owned by the user
    assert not admin_only(tmp_path / "missing.pub")
    hosts = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    if hosts.exists():
        assert admin_only(hosts)


@win_only
def test_anchor_path_is_keyed_by_the_token_sid():
    from prismor.runtime.winutil import token_sid
    assert token_sid().startswith("S-1-")
    assert unlock.anchor_path().name == token_sid() + ".pub"


@win_only
def test_anchor_folder_a_user_made_reads_as_not_hardened(tmp_path, monkeypatch):
    """Any user can create folders under ProgramData. One that isn't
    admin-only is not an anchor, and must not lock its owner's victim out."""
    monkeypatch.setattr(unlock, "_ANCHOR_DIR", tmp_path / "prismor-unlock")
    unlock.set_password("correct horse battery")
    unlock._ANCHOR_DIR.mkdir()
    unlock.anchor_path().write_text("b" * 64 + "\n")
    assert unlock.anchored_public_key() is None
    assert unlock.verify("correct horse battery")[0]
