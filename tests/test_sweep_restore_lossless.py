"""Sweep redact -> restore gives back the original bytes.

Before: one vault entry per distinct secret and a shared mask (first 4 chars +
stars). A secret repeated in a file stayed masked after restore, two
same-length keys of one type could be restored into each other's lines after
an edit, and restored entries piled up in the vault.
"""
from pathlib import Path

from prismor.runtime import sweep

A1 = "sk-ant-api03-" + "a1B2c3D4e5" * 9 + "AA"
A2 = "sk-ant-api03-" + "z9Y8x7W6v5" * 9 + "AA"
G1 = "ghp_" + "Q" * 18 + "r" * 18


def _setup(tmp_path, monkeypatch):
    home = tmp_path / "home"
    monkeypatch.setattr(sweep, "PRISMOR_HOME", home)
    monkeypatch.setattr(sweep, "VAULT_PATH", home / "vault.enc")
    monkeypatch.setattr(sweep, "VAULT_SALT_PATH", home / "vault.salt")


def _finding(path: Path, secret: str, line: int) -> dict:
    return {"File": str(path), "RuleID": "test-rule", "Secret": secret,
            "StartLine": line, "StartColumn": 0, "EndColumn": len(secret)}


def test_repeated_secret_restores_every_copy(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    f = tmp_path / "dup.jsonl"
    original = f'{{"m":"first {G1}"}}\n{{"m":"again {G1} and {G1}"}}\n'
    f.write_text(original)
    assert sweep.redact([_finding(f, G1, 1), _finding(f, G1, 2)], "pw-1234") == 3
    assert G1 not in f.read_text()
    assert len(sweep._read_vault("pw-1234")) == 3
    assert sweep.restore("pw-1234", all_entries=True) == 3
    assert f.read_text() == original
    assert sweep._read_vault("pw-1234") == []   # restored entries are pruned


def test_same_shape_keys_go_back_to_their_own_lines_after_an_edit(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    f = tmp_path / "two.jsonl"
    f.write_text(f'{{"m":"one {A1}"}}\n{{"m":"two {A2}"}}\n')
    sweep.redact([_finding(f, A1, 1), _finding(f, A2, 2)], "pw-1234")
    lines = f.read_text().splitlines()
    f.write_text(lines[1] + "\n")              # the user drops line one
    sweep.restore("pw-1234", all_entries=True)
    assert f.read_text() == f'{{"m":"two {A2}"}}\n'
    left = sweep._read_vault("pw-1234")
    assert [e["secret"] for e in left] == [A1]  # its line is gone; still recoverable


def test_purge_masks_without_a_vault(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    f = tmp_path / "p.txt"
    f.write_text(f"{G1} {G1}\n")
    assert sweep.redact([_finding(f, G1, 1)], "", purge=True) == 2
    assert G1 not in f.read_text()
    assert not sweep._vault_exists()


def test_legacy_mask_entries_still_restore(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    f = tmp_path / "old.txt"
    mask = G1[:4] + "*" * (len(G1) - 4)
    f.write_text(f"x {mask}\n")
    sweep._write_vault([{"file": str(f), "line": 1, "col": 2, "end_col": 2 + len(G1), "secret": G1,
                         "mask": mask, "rule": "r", "redacted_at": "2026-01-01"}], "pw-1234")
    assert sweep.restore("pw-1234", all_entries=True) == 1
    assert f.read_text() == f"x {G1}\n"
