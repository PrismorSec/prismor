"""`cloak add --env-file` skips blank entries instead of refusing the file.

The env-guard block tells the agent to run that command, so one `KEY=` line
anywhere in the file left the suggested fix impossible to apply.
"""
from __future__ import annotations

from prismor.runtime import cli
from prismor.runtime.cloaking.secrets_store import parse_env_file, secrets_dir
from prismor.runtime.discover import _dotenv_is_vaulted

_ENV = (
    "API_KEY=made-up-value-0123456789\n"
    "SOURCES_DIR=\n"
    'QUOTED=""\n'
    "export COMMENTED=\n"
    "LATER=\n"
    "DB_PASS=made-up-password-42\n"
    "LATER=made-up-later-value\n"
)


def test_blank_entries_are_skipped_and_named(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path / "vault"))
    env = tmp_path / ".env"
    env.write_text(_ENV, encoding="utf-8")

    cli.main(["cloak", "add", "--env-file", str(env)])

    out = capsys.readouterr().out
    assert {p.name for p in secrets_dir().iterdir() if p.is_file()} == {"API_KEY", "DB_PASS", "LATER"}
    assert "Skipped 3 entry(ies) with an empty value: SOURCES_DIR, QUOTED, COMMENTED" in out
    assert "made-up" not in out
    # discover parses the same file: a blank line must not read as exposure.
    assert _dotenv_is_vaulted(env, {"api_key", "db_pass", "later"})


def test_file_with_only_blank_entries_names_them(tmp_path):
    env = tmp_path / ".env"
    env.write_text("A_DIR=\nB_DIR=\n", encoding="utf-8")
    try:
        parse_env_file(env)
    except ValueError as exc:
        assert "A_DIR, B_DIR" in str(exc)
    else:
        raise AssertionError("a file with nothing to import must not succeed")
