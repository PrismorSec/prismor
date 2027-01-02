"""Sweep finds the password in a connection address, changes only that, and does
not call keys in config files intentional. Every value here is made up, and the
addresses are joined at run time so no scanner takes this file for a leak."""
import json
import shutil
import sqlite3
import tempfile
from pathlib import Path

import pytest

from prismor.runtime import sweep

PW = "correct horse 42"
HOST = "db.acme-corp.io:5432/prod"


def _url(scheme, user, password, host=HOST):
    return scheme + "://" + user + ":" + password + "@" + host


@pytest.fixture(params=["basic", pytest.param("gitleaks", marks=pytest.mark.skipif(
    not shutil.which("gitleaks"), reason="needs gitleaks"))])
def box(request, monkeypatch):
    root = Path(tempfile.mkdtemp(prefix="swp")).resolve()
    monkeypatch.setattr(sweep, "PRISMOR_HOME", root / "home")
    monkeypatch.setattr(sweep, "VAULT_PATH", root / "home" / "vault.enc")
    monkeypatch.setattr(sweep, "VAULT_SALT_PATH", root / "home" / "vault.salt")
    binary = shutil.which("gitleaks") if request.param == "gitleaks" else None
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: binary)
    (root / "data").mkdir()
    yield root / "data"
    shutil.rmtree(root, ignore_errors=True)


def _secrets(folder):
    return [f["Secret"] for f in sweep.scan([str(folder)])]


@pytest.mark.parametrize("scheme,user,password", [
    ("postgres", "app", "Zq7vLm2xRt9"),
    ("postgresql+asyncpg", "app", "p%40ss%2Fw0rd%21x"),
    ("mysql", "root", "Kd8sWq1zPn"),
    ("mongodb+srv", "svc", "Hy6tBv3cMx"),
    ("redis", "", "Ue5rNj8kLw"),
    ("postgres", "user", "onlyletters"),
    ("postgres", "app", "password"),
    ("postgres", "app", "$uper-Secret1"),
])
def test_password_is_found_redacted_and_restored(box, scheme, user, password):
    f = box / "s.jsonl"
    f.write_text(json.dumps({"t": "first line"}) + "\n"
                 + json.dumps({"t": "DATABASE_URL=" + _url(scheme, user, password)}) + "\n")
    before = f.read_bytes()
    findings = sweep.scan([str(box)])
    assert [(x["Secret"], x["StartLine"]) for x in findings] == [(password, 2)]
    assert sweep.redact(findings, PW) == 0                      # a possible secret: needs the flag
    assert sweep.redact(findings, PW, include_weak=True) == 1
    after = f.read_bytes()
    at = before.index((":" + password + "@").encode()) + 1
    assert after[:at] == before[:at] and after[at + len(password):] == before[at + len(password):]
    assert after != before and _secrets(box) == []              # the mask is not a finding
    assert sweep.restore(PW, all_entries=True) == 1 and f.read_bytes() == before


@pytest.mark.parametrize("text", [
    _url("postgres", "user", "password", "localhost:5432/db"),
    _url("postgres", "app", "Zq7vLm2xRt9", "127.0.0.1/db"),
    _url("postgres", "app", "Zq7vLm2xRt9", "db.example.com/db"),
    _url("postgres", "user", "password", "host:5432/db"),
    _url("postgres", "app", "${DB_PASSWORD}"),
    _url("postgres", "app", "${db_password}"),
    _url("postgres", "app", "$DB_PASSWORD"),
    _url("postgres", "app", "{settings.db_pw}"),
    _url("postgres", "app", "%s"),
    _url("postgres", "app", "\u2022" * 8),
    _url("postgres", "app", "Zq7v\u2026"),
    _url("postgres", "app", "([^"),
    _url("postgres", "app", "@@" + "SECRET:db_pw" + "@@"),
    "postgres://db.acme-corp.io:5432/prod",
    '{"url":"http://app.acme-corp.io:3000","by":"someone@acme-corp.io"}',
    "http://app.acme-corp.io:3000,someone@acme-corp.io",
])
def test_examples_references_and_plain_addresses_are_not_listed(box, text):
    (box / "s.jsonl").write_text(text + "\n", encoding="utf-8")
    (box / "t.jsonl").write_text(json.dumps({"t": text}) + "\n")
    assert _secrets(box) == []


def test_only_the_password_part_changes(box):
    """The password is also the scheme, the user, the database and a plain word."""
    f = box / "s.txt"
    f.write_text("postgres is up, mailto:postgres@acme-corp.io, "
                 + _url("postgres", "postgres", "postgres", "db:5432/postgres") + "\n")
    before = f.read_text()
    assert sweep.redact(sweep.scan([str(box)]), PW, include_weak=True) == 1
    assert f.read_text().count("postgres") == before.count("postgres") - 1
    assert sweep.restore(PW, all_entries=True) == 1 and f.read_text() == before


def test_many_short_passwords_go_back_to_their_own_place(box):
    f = box / "s.txt"
    f.write_text("".join(_url("mysql", f"u{n}", f"{n:04d}") + "\n" for n in range(150)))
    before = f.read_bytes()
    assert sweep.redact(sweep.scan([str(box)]), PW, include_weak=True) == 150
    assert sweep.restore(PW, all_entries=True) == 150 and f.read_bytes() == before


def test_utf16_file(box):
    f = box / "s.txt"
    f.write_bytes(("x\n" + _url("mysql", "root", "Kd8sWq1zPn") + "\n").encode("utf-16"))
    before = f.read_bytes()
    assert sweep.redact(sweep.scan([str(box)]), PW, include_weak=True) == 1
    assert "Kd8sWq1zPn" not in f.read_bytes().decode("utf-16")
    assert sweep.restore(PW, all_entries=True) == 1 and f.read_bytes() == before


def test_files_without_a_known_extension_and_databases(box):
    (box / ".env.local").write_text("DATABASE_URL=" + _url("mysql", "root", "Kd8sWq1zPn") + "\n")
    db = sqlite3.connect(box / "state.vscdb")
    db.execute("create table m(t text)")
    db.execute("insert into m values(?)", (_url("redis", "", "Ue5rNj8kLw"),))
    db.commit()
    db.close()
    found = sweep.scan([str(box)])
    assert {(f["Secret"], bool(f.get("Database"))) for f in found} == {("Kd8sWq1zPn", False), ("Ue5rNj8kLw", True)}


def test_a_token_used_as_the_password_is_listed_once(box):
    token = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    (box / "s.txt").write_text(_url("https", "x-access-token", token, "github.com/a/b") + "\n")
    assert _secrets(box) == [token]


def test_a_hex_password_also_seen_as_a_plain_value_is_listed(box):
    """The loose rules report the other copy, and it is then ignored as a hash."""
    password = "3f9a1c7e5b2d8046" * 4
    (box / "s.txt").write_text(f"SECRET_KEY={password}\n" + _url("postgres", "app", password) + "\n")
    assert [(f["Secret"], f["StartLine"]) for f in sweep.scan([str(box)])] == [(password, 2)]


def test_address_with_a_socket_and_no_host(box):
    (box / "s.txt").write_text(_url("postgresql", "app", "Zq7vLm2xRt9", "/db?host=/cloudsql/p:r:i") + "\n")
    assert _secrets(box) == ["Zq7vLm2xRt9"]


def test_every_config_key_is_listed(box, capsys):
    for n in range(6):
        (box / str(n)).mkdir()
        (box / str(n) / "settings.json").write_text("gh" + "p_" + f"{n}1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8" + "\n")
    sweep.report_findings(sweep.scan([str(box)]))
    out = capsys.readouterr().out
    assert all(f"{box / str(n) / 'settings.json'}:1" in out for n in range(6)) and "more" not in out


def test_config_keys_are_not_called_intentional(box, capsys):
    token = "gh" + "p_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    f = box / "settings.local.json"
    f.write_text(json.dumps({"permissions": {"allow": [f"Bash(GH_TOKEN={token} gh pr list)"]}}))
    before = f.read_bytes()
    findings = sweep.scan([str(box)])
    sweep.report_findings(findings)
    out = capsys.readouterr().out
    assert "intentional" not in out and token not in out
    assert "left unchanged" in out and "replace the key at its provider" in out
    assert "settings.local.json:1" in out and "github-pat" in out
    sweep.redact(findings, PW, include_weak=True)
    sweep.clean(findings, PW, include_weak=True)
    assert f.read_bytes() == before
