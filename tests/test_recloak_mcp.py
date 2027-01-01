"""recloak-mcp.sh: literal scrub of MCP tool output, fast on multi-MB responses.

The old bash ${var//"$real"/...} loop was quadratic in response size and pinned
the hook for minutes per secret on browser screenshots; its jq --arg output
overflowed ARG_MAX on large responses. Uses a throwaway secrets dir.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

_HOOK = Path(__file__).resolve().parent.parent / "prismor/runtime/cloaking/hooks/recloak-mcp.sh"

_SECRETS = {
    "A_KEY": "sk-test-abc123\n",            # trailing newline is stripped, like $(cat)
    "RE_KEY": "a.b*c[d]$x\\1/@@",           # regex/glob metacharacters stay literal
    "PEM": "-----BEGIN-----\nline2\nline3",  # multi-line
    "EMPTY": "",
}


def _run(tmp_path: Path, response: str) -> str:
    d = tmp_path / "secrets dir"
    d.mkdir(exist_ok=True)
    for name, value in _SECRETS.items():
        (d / name).write_text(value)
    payload = json.dumps({"tool_name": "mcp__x__y", "tool_response": response})
    out = subprocess.run(["bash", str(_HOOK)], input=payload, text=True, capture_output=True,
                         env={**os.environ, "PRISMOR_SECRETS_DIR": str(d)}, timeout=60).stdout
    return json.loads(out)["hookSpecificOutput"]["updatedMCPToolOutput"] if out else ""


def test_scrubs_literally(tmp_path):
    got = _run(tmp_path, "x sk-test-abc123 a.b*c[d]$x\\1/@@ aXb*c[d]$x\\1/@@ -----BEGIN-----\nline2\nline3 é✓")
    assert got == "x @@SECRET:A_KEY@@ @@SECRET:RE_KEY@@ aXb*c[d]$x\\1/@@ @@SECRET:PEM@@ é✓"


def test_word_like_values_are_not_masked(tmp_path):
    d = tmp_path / "secrets dir"
    d.mkdir()
    (d / "EMAIL_PROVIDER").write_text("ses")
    (d / "FLAG").write_text("false")
    (d / "LONGWORD").write_text("abcdefgh")
    got = _run(tmp_path, "session false abcdefgh sk-test-abc123")
    assert got == "session false abcdefgh @@SECRET:A_KEY@@"


def test_no_secret_is_noop(tmp_path):
    assert _run(tmp_path, "nothing here") == ""


def test_large_response_is_fast(tmp_path):
    big = base64.b64encode(os.urandom(3_000_000)).decode() + " sk-test-abc123"
    t = time.time()
    got = _run(tmp_path, big)
    assert got.endswith(" @@SECRET:A_KEY@@") and time.time() - t < 15


_GOOGLE = ["AIza" + "Sy" + "aB3" * 11, "1//" + "0g" + "aB3" * 30]


@pytest.mark.parametrize("key", _GOOGLE)
def test_key_shape_inside_a_base64_blob_is_left_alone(tmp_path, key):
    blob = "aB3+" * 100 + key + "/9Zz" * 100
    assert _run(tmp_path, f"img {blob}") == ""
    assert not list((tmp_path / "secrets dir").glob("auto_*"))


@pytest.mark.parametrize("key", _GOOGLE)
@pytest.mark.parametrize("before", ["", "key=", '{"k":"', "\n", "https://x.example/v1/maps/", "aB3+" * 100 + "== "])
def test_real_google_key_is_still_masked(tmp_path, key, before):
    got = _run(tmp_path, f"{before}{key} end")
    assert key not in got and "@@SECRET:auto_" in got


def test_unvaulted_pattern_is_vaulted_and_scrubbed(tmp_path):
    # A key the vault never saw (the MCP server read it from its own store).
    tok = "ghp_" + "A1b2" * 9
    got = _run(tmp_path, f"token={tok}")
    assert tok not in got and got.startswith("token=@@SECRET:auto_")
    names = [p.name for p in (tmp_path / "secrets dir").iterdir()]
    assert any(n.startswith("auto_") for n in names)
