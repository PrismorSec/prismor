"""Regressions for the 2026-12-04 invariant audit cloak findings CK-7, CK-14, CK-16.

Every secret here is a fake written to a tmp vault.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
from pathlib import Path

import pytest

HOOKS = Path(__file__).resolve().parent.parent / "prismor" / "runtime" / "cloaking" / "hooks"
FAKE = "Zq7fake0123456789abcdef"


@pytest.fixture()
def vault(tmp_path, monkeypatch):
    v = tmp_path / "vault"
    v.mkdir()
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(v))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    return v


def hook(script: str, payload: dict, cwd) -> str:
    out = subprocess.run(["bash", str(HOOKS / script)], input=json.dumps({"session_id": "s", "cwd": str(cwd), **payload}),
                         capture_output=True, text=True, cwd=cwd).stdout.strip()
    return json.loads(out)["hookSpecificOutput"].get("permissionDecision", "allow") if out else "allow"


# ── CK-14: secret-guard sees a vaulted value with JSON-escaped characters ────

@pytest.mark.parametrize("value", [
    FAKE + " plain", 'Zq7"q' + FAKE, "Zq7\\b" + FAKE, "Zq7aa\nbb" + FAKE, "Zq7\tt" + FAKE, "Zq7\x01c" + FAKE,
])
@pytest.mark.parametrize("tool", ["Write", "mcp__x__y"])
def test_secret_guard_denies_vaulted_value_with_escaped_chars(vault, tmp_path, value, tool):
    (vault / "k").write_text(value, encoding="utf-8")
    ti = {"file_path": str(tmp_path / "a"), "content": "pw=" + value} if tool == "Write" else {"body": value}
    assert hook("secret-guard.sh", {"tool_name": tool, "tool_input": ti}, tmp_path) == "deny"


def test_secret_guard_still_allows_unrelated_write(vault, tmp_path):
    (vault / "k").write_text('Zq7"q' + FAKE, encoding="utf-8")
    ti = {"file_path": str(tmp_path / "a"), "content": 'nothing "secret" \\ here\n'}
    assert hook("secret-guard.sh", {"tool_name": "Write", "tool_input": ti}, tmp_path) == "allow"


# ── CK-16: env-guard fails closed on lines it cannot parse ───────────────────

@pytest.mark.parametrize("body", [
    f"my.pw={FAKE}\n".encode(), f'PW="{FAKE}\n'.encode(), f"# caf\xe9\nPW={FAKE}\n".encode("latin1"),
    f'PW="\\x{FAKE}"\n'.encode(), f"PW: {FAKE}\n".encode(), f"PW={FAKE}\n".encode(), f"{FAKE}\n".encode(),
])
@pytest.mark.parametrize("tool", ["Bash", "Read"])
def test_env_guard_denies_unparseable_dotenv(vault, tmp_path, body, tool):
    (tmp_path / ".env").write_bytes(body)
    ti = {"command": "cat .env"} if tool == "Bash" else {"file_path": str(tmp_path / ".env")}
    assert hook("env-guard.sh", {"tool_name": tool, "tool_input": ti}, tmp_path) == "deny"


@pytest.mark.parametrize("name,body", [
    (".env", f"PW: {FAKE}\n# just a comment\nOPTIONAL=\nEMPTY=\"\"\n"),
    (".envrc", f"use flake\nlayout python3\nsource_up\nexport PW={FAKE}\n"),
])
def test_env_guard_allows_unparseable_lines_without_new_values(vault, tmp_path, name, body):
    (tmp_path / name).write_text(body)
    (vault / "PW").write_text(FAKE, encoding="utf-8")
    assert hook("env-guard.sh", {"tool_name": "Read", "tool_input": {"file_path": str(tmp_path / name)}}, tmp_path) == "allow"


# ── CK-7: a non-UTF-8 vault file does not disable encoded scrubbing ──────────

def test_non_utf8_vault_file_keeps_encoded_scrubbing(vault, tmp_path):
    (vault / "k").write_text(FAKE, encoding="utf-8")
    (vault / "bin").write_bytes(b"\xff\xfe\x80binarykey123456")
    b64 = base64.b64encode(FAKE.encode()).decode()
    out = subprocess.run(["bash", str(HOOKS / "scrub-stream.sh")], input=f"x {b64} y\n", capture_output=True, text=True,
                         env={**os.environ, "PRISMOR_SECRETS_DIR": str(vault)}).stdout
    assert b64 not in out and "@@SECRET:k@@" in out


def test_non_utf8_vault_file_python_scrub(vault):
    from prismor.runtime.cloaking.runtime import scrub_text
    (vault / "k").write_text(FAKE, encoding="utf-8")
    (vault / "bin").write_bytes(b"\xff\xfe\x80binarykey123456")
    assert FAKE not in scrub_text("x " + FAKE + " " + base64.b64encode(FAKE.encode()).decode())
