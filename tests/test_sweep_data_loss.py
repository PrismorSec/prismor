"""Sweep must not lose data, and must not say "clean" when it is not.

Fake keys are built at run time. The gitleaks cases run the real binary and are
skipped without it. Their folder avoids tmp_path, whose name contains "test":
the old path rule skipped exactly that, so tmp_path hid the bug.
"""
import json
import os
import shutil
import sqlite3
import string
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from random import Random

import pytest

from prismor.runtime import sweep

PW = "correct horse 42"
_R = Random(11)


def _rand(n):
    return "".join(_R.choice(string.ascii_letters + string.digits) for _ in range(n))


def _ant(kind="api03"):
    return f"sk-ant-{kind}-" + _rand(93) + "AA"


def _gh():
    return "gh" + "p_" + _rand(36)


@pytest.fixture
def box(monkeypatch):
    root = Path(tempfile.mkdtemp(prefix="swp")).resolve()
    monkeypatch.setattr(sweep, "PRISMOR_HOME", root / "home")
    monkeypatch.setattr(sweep, "VAULT_PATH", root / "home" / "vault.enc")
    monkeypatch.setattr(sweep, "VAULT_SALT_PATH", root / "home" / "vault.salt")
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: None)
    (root / "data").mkdir()
    yield root / "data"
    shutil.rmtree(root, ignore_errors=True)


gitleaks = pytest.mark.skipif(not shutil.which("gitleaks"), reason="needs gitleaks")


def _redact(folder):
    return sweep.redact(sweep.scan([str(folder)]), PW)


# ── data loss ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("n", [8, 12, 16, 20, 31, 32, 40, 108])
def test_mask_is_as_long_as_the_secret_and_unique(n):
    secret = _rand(n)
    masks = {sweep._unique_mask(secret) for _ in range(20)}
    assert {len(m) for m in masks} == {n}
    assert len(masks) > 15 and secret not in masks


def test_bytes_that_are_not_utf8_survive(box):
    f = box / "s.txt"
    before = b"caf\xe9 x\nkey " + _ant().encode() + b"\n"
    f.write_bytes(before)
    assert _redact(box) == 1
    assert f.read_bytes().startswith(b"caf\xe9 x\n")
    sweep.restore(PW, all_entries=True)
    assert f.read_bytes() == before


def test_lines_appended_during_redact_are_kept(box, monkeypatch):
    f = box / "s.jsonl"
    key = _ant()
    f.write_text(key + "\n")
    findings = sweep.scan([str(box)])
    write_vault = sweep._write_vault

    def append_meanwhile(*args):        # after the file is read, before it is written
        write_vault(*args)
        with open(f, "a") as fh:
            fh.write("LIVE\n")

    monkeypatch.setattr(sweep, "_write_vault", append_meanwhile)
    assert sweep.redact(findings, PW) == 1
    assert f.read_text().endswith("\nLIVE\n") and key not in f.read_text()


def test_two_redacts_at_once_keep_both_entries(box, monkeypatch):
    files = [box / n / "s.jsonl" for n in "ab"]
    for f in files:
        f.parent.mkdir()
        f.write_text(_ant() + "\n")
    before = [f.read_bytes() for f in files]
    found = [sweep.scan([str(f.parent)]) for f in files]
    read_vault = sweep._read_vault

    def slow(pw):
        entries = read_vault(pw)
        time.sleep(0.2)
        return entries

    monkeypatch.setattr(sweep, "_read_vault", slow)
    sweep._write_vault([], PW)
    threads = [threading.Thread(target=sweep.redact, args=(x, PW)) for x in found]
    [t.start() for t in threads]
    [t.join() for t in threads]
    sweep.restore(PW, all_entries=True)
    assert [f.read_bytes() for f in files] == before


@pytest.mark.parametrize("name", ["config.toml", "mcp.json", "mcp_config.json",
                                  "settings.local.json", ".credentials.json"])
def test_live_configs_are_left_alone(box, name):
    f = box / name
    f.write_text(f'GITHUB_TOKEN = "{_gh()}"\n')
    before = f.read_bytes()
    findings = sweep._fallback_scan(box)
    assert findings
    sweep.redact(findings, PW)
    sweep.clean(findings, PW)
    assert f.read_bytes() == before


@pytest.mark.skipif(os.name == "nt" or getattr(os, "geteuid", lambda: 1)() == 0, reason="needs POSIX modes")
def test_read_only_file_is_reported_and_does_not_stop_the_rest(box, capsys):
    a, b = box / "a.jsonl", box / "b.jsonl"
    a.write_text(_ant() + "\n")
    b.write_text(_ant() + "\n")
    before = a.read_bytes(), b.read_bytes()
    a.chmod(0o444)
    with pytest.raises(SystemExit) as stop:
        _redact(box)
    assert stop.value.code == 1 and "still hold secrets" in capsys.readouterr().err
    assert a.read_bytes() == before[0] and b.read_bytes() != before[1]

    a.chmod(0o644)
    _redact(box)
    a.chmod(0o444)
    with pytest.raises(SystemExit):
        sweep.restore(PW, all_entries=True)
    assert b.read_bytes() == before[1]
    a.chmod(0o644)
    assert sweep.restore(PW, all_entries=True) == 1     # still in the vault
    assert a.read_bytes() == before[0]


# ── missed keys ─────────────────────────────────────────────────────────

def test_basic_mode_finds_every_key_on_a_line(box):
    keys = [_ant(), _ant()]
    (box / "s.jsonl").write_text(json.dumps({"t": " and ".join(keys)}) + "\n")
    assert [f["Secret"] for f in sweep.scan([str(box)])] == keys


@gitleaks
@pytest.mark.parametrize("folder", ["latest-app", "inspector", "fixtures", "hammock"])
def test_gitleaks_does_not_skip_paths_by_word(box, monkeypatch, folder):
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: shutil.which("gitleaks"))
    (box / folder).mkdir()
    (box / folder / "s.jsonl").write_text(json.dumps({"t": _ant()}) + "\n")
    assert len(sweep.scan([str(box)])) == 1


@gitleaks
@pytest.mark.parametrize("kind", ["oat01", "ort01"])
def test_gitleaks_finds_claude_login_tokens(box, monkeypatch, kind):
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: shutil.which("gitleaks"))
    token = _ant(kind)
    (box / "s.jsonl").write_text(json.dumps({"t": f"use {token} ok"}) + "\n")
    assert [f["Secret"] for f in sweep.scan([str(box)])] == [token]


@pytest.mark.skipif(os.name == "nt", reason="symlinks need rights on Windows")
@pytest.mark.parametrize("binary", [None, pytest.param("gitleaks", marks=gitleaks)])
def test_symlinked_tool_folder(box, monkeypatch, binary):
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: binary and shutil.which(binary))
    (box / "real").mkdir()
    link = box / "link"
    link.symlink_to(box / "real")
    f = link / "s.jsonl"
    f.write_text(_ant() + "\n")
    before = f.read_bytes()
    monkeypatch.setattr(sweep, "TOOL_DIRS", {"claude": link})
    assert sweep.redact(sweep.scan(), PW) == 1
    assert sweep.restore(PW, target_file=str(f)) == 1
    assert f.read_bytes() == before


def test_missing_path_fails_and_single_file_is_scanned(box):
    with pytest.raises(SystemExit) as stop:
        sweep.scan([str(box / "nope")])
    assert stop.value.code == 1
    f = box / "s.jsonl"
    f.write_text(_ant() + "\n")
    assert len(sweep.scan([str(f)])) == 1


def test_failing_gitleaks_falls_back_to_basic_mode(box, monkeypatch, capsys):
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: sys.executable)    # exits non-zero on "dir"
    monkeypatch.setattr(sweep, "_check_gitleaks_version", lambda path: None)
    (box / "s.jsonl").write_text(_ant() + "\n")
    assert len(sweep.scan([str(box)])) == 1
    assert "gitleaks failed" in capsys.readouterr().out


def test_database_keys_are_reported_and_never_changed(box, monkeypatch):
    monkeypatch.setattr(sweep, "_DB_CHUNK", 1000)       # keys land on chunk edges
    keys = {_ant() for _ in range(30)}
    f = box / "state.vscdb"
    db = sqlite3.connect(f)
    db.execute("create table m(t text)")
    db.executemany("insert into m values(?)", [(f"use {k} ok",) for k in keys])
    db.commit()
    db.close()
    before = f.read_bytes()
    findings = sweep.scan([str(box)])
    assert {x["Secret"] for x in findings} == keys
    assert sweep.redact(findings, PW) == 0 and sweep.clean(findings, PW) == 0
    assert f.read_bytes() == before


def test_encoded_secret_is_not_counted_as_redacted(box, capsys):
    f = box / "s.txt"
    f.write_text("encoded\n")
    finding = {"File": str(f), "RuleID": "r", "Secret": _gh(), "StartLine": 1, "StartColumn": 0, "EndColumn": 1}
    with pytest.raises(SystemExit):
        sweep.redact([finding], PW)
    assert "encoded form" in capsys.readouterr().out


# ── passphrase ──────────────────────────────────────────────────────────

def test_wrong_passphrase_that_unpads_cleanly(box, monkeypatch, capsys):
    sweep._write_vault([{"secret": "x"}], PW)
    monkeypatch.setattr(sweep, "_vault_decrypt", lambda *a: b"\xc1\x02garbage")
    with pytest.raises(SystemExit) as stop:
        sweep._read_vault("wrong")
    assert stop.value.code == 1 and "Wrong passphrase" in capsys.readouterr().err


@pytest.mark.skipif(os.name == "nt", reason="needs POSIX modes")
def test_opening_an_old_vault_makes_it_private(box):
    sweep._write_vault([], PW)
    sweep.VAULT_PATH.chmod(0o644)
    sweep._read_vault(PW)
    assert sweep.VAULT_PATH.stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize("flag", ["--restore", "--show-vault"])
def test_no_vault_is_said_before_asking_for_a_passphrase(tmp_path, flag):
    env = {**os.environ, "HOME": str(tmp_path), "USERPROFILE": str(tmp_path), "PRISMOR_HOME": str(tmp_path / "p")}
    env.pop("PRISMOR_SWEEP_PASS", None)
    p = subprocess.run([sys.executable, "-m", "prismor.runtime.cli", "sweep", flag],
                       env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True)
    assert p.returncode == 1 and "No vault found" in p.stderr


# ── tiers ───────────────────────────────────────────────────────────────

def _f(path, secret, rule="generic-api-key"):
    return {"File": str(path), "RuleID": rule, "Secret": secret, "StartLine": 1, "StartColumn": 0, "EndColumn": 1}


@pytest.mark.parametrize("make", [
    _ant, lambda: _ant("oat01"), _gh, lambda: "AK" + "IA" + _rand(16).upper(), lambda: "sk" + "_live_" + _rand(24),
    lambda: "xo" + "xb-" + _rand(30), lambda: "gl" + "pat-" + _rand(20), lambda: "AI" + "za" + _rand(35),
    lambda: "eyJ" + _rand(30) + ".eyJ" + _rand(40) + "." + _rand(43), lambda: "-----BEGIN RSA " + "PRIVATE KEY-----"])
def test_vendor_keys_are_recognised(make):
    f = _f("x", make())
    assert sweep._is_vendor_key(f) and not sweep._is_noise(f)


@pytest.mark.parametrize("value", [
    "interleaved-thinking-2025-05-14", "chromeRanOnTab", "pastedContents", "COHERE_API_KEY",
    "123e4567-e89b-12d3-a456-426614174000", "2026-12-24T10:11:12.345Z", "expiry=2026-12-24", "a" * 39 + "1", "@@" + "SECRET:some_name" + "@@"])
def test_names_ids_and_dates_are_noise(value):
    assert sweep._is_noise(_f("x", value))


def test_random_values_and_specific_rules_are_still_reported():
    assert not sweep._is_noise(_f("x", _rand(38) + "a1"))
    assert not sweep._is_noise(_f("x", "PASSWORD=hunter2-2026"))
    # Heroku keys are UUIDs, so a vendor's own rule is not second-guessed.
    assert not sweep._is_noise(_f("x", "123e4567-e89b-12d3-a456-426614174000", "heroku-api-key"))


def test_weak_matches_need_the_flag(box, capsys):
    f = box / "s.jsonl"
    vendor, weak = _gh(), _rand(38) + "a1"
    f.write_text(f'{{"note": "api_key={weak}", "t": "{vendor}"}}\n')
    before = f.read_bytes()
    findings = sweep.scan([str(box)])
    sweep.report_findings(findings)
    assert "--include-weak" in capsys.readouterr().out
    assert sweep.redact(findings, PW) == 1
    assert vendor not in f.read_text() and weak in f.read_text()
    weak_only = sweep.scan([str(box)])
    assert sweep.clean(weak_only, PW) == 0 and f.exists()
    assert sweep.redact(weak_only, PW, include_weak=True) == 1
    assert weak not in f.read_text()
    assert sweep.restore(PW, all_entries=True) == 2 and f.read_bytes() == before


def test_a_weak_match_never_renames_a_json_field(box):
    f = box / "history.jsonl"
    name = _rand(20) + "a1"
    f.write_text(f'{{"{name}": 1, "v": "{name}"}}\n{{"s": "{{\\"{name}\\": 2}}"}}\n')
    assert sweep.redact([_f(f, name)], PW, include_weak=True) == 1
    first, second = map(json.loads, f.read_text().splitlines())
    assert first[name] == 1 and first["v"] != name and name in second["s"]


@gitleaks
def test_gitleaks_rules_skip_public_ids_and_keep_real_keys(box, monkeypatch):
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: shutil.which("gitleaks"))
    sha = "".join(_R.choice("0123456789abcdef") for _ in range(40))
    token, cohere, bare = sha[::-1], _rand(40), "co" + "-" + _rand(40)
    (box / "false.jsonl").write_text("\n".join([
        'linkedin: "abcd1234efgh56"',
        f'sourcegraph {{"reviewed_commit": "{sha}"}}',
        json.dumps({"out": f'sourcegraph {{"reviewed_commit": "{sha}"}}'}),
        json.dumps({"out": f"sourcegraph\ncommit {sha}\nAuthor: x"}),
        f"cohere blob {_rand(9)}-CO-{_rand(40)}-{_rand(9)}",
    ]) + "\n")
    (box / "real.jsonl").write_text(
        f"sourcegraph {token}\ncohere_api_key: {cohere}\ncohere uses {bare} here\n")
    found = {(Path(f["File"]).name, f["Secret"]) for f in sweep.scan([str(box)])}
    assert found == {("real.jsonl", s) for s in (token, cohere, bare)}
