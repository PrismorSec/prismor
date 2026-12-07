"""Sweep reads agent transcripts and UTF-16 files, writes a private vault, and
refuses a too-short passphrase for a new vault from the environment."""
import os
import stat
import sys

import pytest

from prismor.runtime import sweep

GH = "ghp_" + "Ab3" * 12   # 36 chars after the prefix


def test_fallback_reads_jsonl_and_extensionless(tmp_path):
    (tmp_path / "s.jsonl").write_text(f'{{"m":"token {GH}"}}\n')
    (tmp_path / "history").write_text(f"export GH={GH}\n")
    (tmp_path / "blob").write_bytes(b"\0\1\2" + GH.encode())   # binary: skipped
    found = {os.path.basename(f["File"]) for f in sweep._fallback_scan(tmp_path)}
    assert found == {"s.jsonl", "history"}


def test_utf16_only_pass(tmp_path):
    (tmp_path / "u.txt").write_bytes(f"key {GH}\n".encode("utf-16"))
    (tmp_path / "plain.txt").write_text(f"key {GH}\n")
    found = [os.path.basename(f["File"]) for f in sweep._fallback_scan(tmp_path, only_utf16=True)]
    assert found == ["u.txt"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
def test_vault_is_private(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(sweep, "PRISMOR_HOME", home)
    monkeypatch.setattr(sweep, "VAULT_PATH", home / "vault.enc")
    monkeypatch.setattr(sweep, "VAULT_SALT_PATH", home / "vault.salt")
    old = os.umask(0o002)
    try:
        sweep._write_vault([{"secret": "x"}], "pw-12345678")
    finally:
        os.umask(old)
    assert stat.S_IMODE((home / "vault.enc").stat().st_mode) == 0o600


def test_env_passphrase_floor_for_new_vault(monkeypatch):
    monkeypatch.setattr(sweep, "is_console", lambda _s: False)
    monkeypatch.setenv("PRISMOR_SWEEP_PASS", "x")
    with pytest.raises(RuntimeError):
        sweep._prompt_passphrase(confirm=True)
    assert sweep._prompt_passphrase(confirm=False) == "x"   # an existing vault still opens
    monkeypatch.setenv("PRISMOR_SWEEP_PASS", "long-enough-pass")
    assert sweep._prompt_passphrase(confirm=True) == "long-enough-pass"
