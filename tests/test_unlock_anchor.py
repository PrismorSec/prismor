"""Signed unlock grants and the root anchor (`prismor unlock --harden`).

The attacker modelled here runs as the same user, bypasses the hook (a
disguised script), and can read and write everything under $PRISMOR_HOME.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from prismor.runtime import unlock

OPERATOR = "correct horse battery"
AGENT = "agent-chosen password"


@pytest.fixture(autouse=True)
def _no_org(monkeypatch):
    monkeypatch.setattr(unlock, "_org_self_edit", lambda: {})


@pytest.fixture
def anchored(tmp_path, monkeypatch):
    """Operator set a password and hardened. Root ownership is faked: tests
    can't create root-owned files, and _root_only is tested on its own below."""
    monkeypatch.setattr(unlock, "_ANCHOR_DIR", tmp_path / "anchor")
    monkeypatch.setattr(unlock, "_root_only", lambda p, own=2: True)
    unlock.set_password(OPERATOR)
    unlock.anchor_path().parent.mkdir()
    unlock.anchor_path().write_text(unlock._public_key_for(OPERATOR, unlock._read(unlock.credential_path())) + "\n")
    return tmp_path


def _agent_replaces_credential():
    unlock.credential_path().unlink()
    unlock.set_password(AGENT)  # first-credential path: no proof needed


def _forge_grant(key=None, **extra):
    now = unlock._now()
    rec = {"schema": unlock._GRANT_SCHEMA, "at": unlock._iso(now), "until": unlock._iso(now + 120),
           "by": "agent", "workspace": ""}
    if key is not None:
        rec["sig"] = key.sign(unlock._canonical(unlock._grant_payload(rec))).hex()
    rec.update(extra)
    unlock.grant_path().write_text(json.dumps(rec))


def test_operator_still_unlocks_with_just_the_password(anchored):
    assert unlock.verify(OPERATOR)[0]
    unlock.open_window(password=OPERATOR)
    assert unlock.is_open()


def test_agent_replacing_the_credential_gets_nothing(anchored):
    _agent_replaces_credential()
    assert not unlock.verify(AGENT)[0]
    with pytest.raises(PermissionError):
        unlock.open_window(password=AGENT)
    # ...nor by signing a grant itself with the key its own password derives.
    _forge_grant(unlock._private_key(AGENT, unlock._read(unlock.credential_path())))
    assert not unlock.is_open()


def test_grant_signed_with_any_other_key_is_refused(anchored):
    _forge_grant(Ed25519PrivateKey.generate())
    assert not unlock.is_open()


def test_correctly_maced_grant_is_refused_once_signing(anchored):
    # The MAC key is derivable from the credential, so a MAC proves nothing.
    now = unlock._now()
    rec = {"schema": unlock._GRANT_SCHEMA, "at": unlock._iso(now), "until": unlock._iso(now + 60),
           "by": "", "workspace": ""}
    rec["mac"] = unlock._mac(rec, unlock._grant_key())
    unlock.grant_path().write_text(json.dumps(rec))
    assert not unlock.is_open()


def test_importing_open_window_without_the_password_fails():
    unlock.set_password(OPERATOR)  # signing key, no anchor
    with pytest.raises(PermissionError):
        unlock.open_window()
    with pytest.raises(PermissionError):
        unlock.open_window(password="guess")
    assert not unlock.is_open()


def test_untrusted_anchor_fails_closed(anchored, monkeypatch):
    # The anchor file isn't root/admin-only; its folder is (on Windows a
    # folder that isn't reads as "not hardened": any user can create one).
    monkeypatch.setattr(unlock, "_root_only", lambda p, own=2: p != unlock.anchor_path())
    assert unlock.anchored_public_key() == unlock._UNTRUSTED_ANCHOR
    assert not unlock.verify(OPERATOR)[0]
    _forge_grant(Ed25519PrivateKey.generate())
    assert not unlock.is_open()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX root anchor; Windows is in test_unlock_windows_1116.py")
def test_root_only_check_on_real_paths(tmp_path):
    f = tmp_path / "x.pub"
    f.write_text("a" * 64)
    assert not unlock._root_only(f)  # owned by the test user
    hosts = Path("/etc/hosts")
    if hosts.exists() and os.getuid() != 0 and hosts.stat().st_uid == 0 and not hosts.stat().st_mode & 0o022:
        assert unlock._root_only(hosts)


def test_legacy_credential_keeps_working_and_upgrades():
    unlock.set_password(OPERATOR)
    rec = unlock._read(unlock.credential_path())
    for k in ("sign_salt", "sign_pub"):
        rec.pop(k)
    unlock._write_private(unlock.credential_path(), rec)
    unlock.open_window()  # MAC, as before this change
    assert unlock.is_open()
    unlock.close_window()
    assert unlock.ensure_signing_key(OPERATOR)
    unlock.open_window(password=OPERATOR)
    assert unlock.is_open()


def test_password_change_needs_reanchor(anchored):
    unlock.set_password("a new password!", current=OPERATOR)
    assert not unlock.verify("a new password!")[0]  # until the anchor is updated


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX root anchor; Windows is in test_unlock_windows_1116.py")
def test_harden_writes_the_anchor_via_sudo(tmp_path, monkeypatch):
    monkeypatch.setattr(unlock, "_ANCHOR_DIR", tmp_path / "anchor")
    monkeypatch.setattr(unlock, "_root_only", lambda p, own=2: True)
    calls = []

    def fake_run(argv, input=None, **kw):  # never call real sudo (CI has it passwordless)
        calls.append(argv)
        if argv[1] == "install":
            os.makedirs(argv[-1], exist_ok=True)
        elif argv[1] == "tee":
            open(argv[2], "wb").write(input)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(unlock.subprocess, "run", fake_run)
    unlock.set_password(OPERATOR)
    ok, where = unlock.harden(OPERATOR)
    assert ok and where == str(unlock.anchor_path())
    assert all(c[0] == "sudo" for c in calls)
    assert unlock.harden("wrong")[0] is False
    assert unlock.verify(OPERATOR)[0]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX root anchor; Windows is in test_unlock_windows_1116.py")
def test_stale_anchor_is_repaired_by_harden(anchored, monkeypatch):
    """A password change whose re-anchor was cancelled must not lock the user out."""
    unlock.set_password("a new password!", current=OPERATOR)
    ok, msg = unlock.verify("a new password!")
    assert not ok and "--harden" in msg

    def fake_run(argv, input=None, **kw):
        if argv[1] == "tee":
            open(argv[2], "wb").write(input)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(unlock.subprocess, "run", fake_run)
    assert unlock.harden("a new password!")[0]
    assert unlock.verify("a new password!")[0]
    unlock.open_window(password="a new password!")
    assert unlock.is_open()


def test_harden_still_refuses_a_password_the_credential_rejects(anchored, monkeypatch):
    monkeypatch.setattr(unlock.subprocess, "run", lambda *a, **k: pytest.fail("sudo must not run"))
    assert unlock.harden("not the password")[0] is False
