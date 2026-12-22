"""Unregistered, vendor-shaped credentials in Claude tool output are masked.

Values are built at runtime so no literal credential sits in the source.
"""
import json

import pytest

from prismor.runtime import claude_output
from prismor.runtime.cloaking.patterns import mask_credentials
from prismor.runtime.policy_engine import PolicyEngine

A = "aB3dE5fG7hJ9kL2mN4pQ6rS8tU0vW1xY"  # 32 mixed chars


def _post(tool, response, ws):
    return {"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": {},
            "tool_response": response, "cwd": str(ws)}


def _bash(text):
    return {"stdout": text, "stderr": "", "interrupted": False, "isImage": False}


SECRETS = {
    "aws": "AK" + "IA" + "QX7Z2M4N8P6R3T5V",
    "github": "gh" + "p_" + A + "a1B2",
    "openai": "sk-" + "proj-" + A + A[:16],
    "anthropic": "sk-" + "ant-api03-" + (A * 3)[:90],
    "stripe": "sk_" + "live_" + A[:24],
    "slack": "xo" + "xb-42718368469-239890636444-" + A[:24],
    "groq": "gs" + "k_" + (A * 2)[:52],
    "vault": "hv" + "s." + A,
    "pinecone": "pc" + "sk_" + A + "abcd",
    "vercel": "vc" + "p_" + A,
    "newrelic": "NR" + "AK-" + "Q" * 27,
    "bearer": "Bearer " + A + "Zq9",
    "jwt": "ey" + "JhbGciOiJIUzI1NiJ9.ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0." + A,
}


@pytest.mark.parametrize("kind", sorted(SECRETS))
def test_bash_output_credential_is_masked(tmp_path, kind):
    value = SECRETS[kind]
    resp = _bash(f"config:\n  key = {value}\nok\n")
    out = claude_output.rewrite(_post("Bash", resp, tmp_path), tmp_path,
                                PolicyEngine(workspace=tmp_path), enforce=True)
    assert out is not None, kind
    assert value not in json.dumps(out)
    assert set(out) == set(resp) and out["stdout"].endswith("ok\n")


@pytest.mark.parametrize("tool", ["WebFetch", "BashOutput", "mcp__x__y", "Task"])
def test_other_tools_are_masked_too(tmp_path, tool):
    resp = {"result": "token " + SECRETS["github"]}
    out = claude_output.rewrite(_post(tool, resp, tmp_path), tmp_path,
                                PolicyEngine(workspace=tmp_path), enforce=False)
    assert SECRETS["github"] not in json.dumps(out)


BENIGN = [
    "commit 3f1c2e9a7b8d4c5e6f708192a3b4c5d6e7f80912\nAuthor: Jane Dev <jane.dev@acme.io>",
    "uuid 123e4567-e89b-12d3-a456-426614174000",
    "integrity sha512-" + "Zm9vYmFy" * 11 + "==",
    "image@sha256:" + "a1" * 32,
    "tx 0x" + "ab" * 32,
    "pip install scikit-learn; sk-learn-intro; task-runner-" + A,
    "url.parse('http://abc:xyz@example.com:8080/p')",
    "export OPENAI_API_KEY=${OPENAI_API_KEY}",
    "foo_vcp_" + A + " my_hvs." + A,
    "Module" + "x" * 20 + ".method.some_attribute_name_that_is_long",
    "curl -H 'Authorization: Bearer YOUR_API_KEY_GOES_HERE_1' -H 'Authorization: Bearer $GITHUB_TOKEN_VALUE_X'",
    # split so scripts/check_oss_safe.py does not read this as a key
    "-----BEGIN RSA " "PRIVATE KEY-----\n...\n-----END RSA PRIVATE KEY-----",
]


@pytest.mark.parametrize("text", BENIGN)
def test_benign_output_is_left_alone(tmp_path, text):
    resp = _bash(text)
    assert claude_output.rewrite(_post("Bash", resp, tmp_path), tmp_path,
                                 PolicyEngine(workspace=tmp_path), enforce=True) is None


def test_read_is_not_rewritten_but_gets_a_notice(tmp_path):
    resp = {"type": "text", "file": {"filePath": str(tmp_path / "config.py"),
                                     "content": f"KEY = '{SECRETS['openai']}'\n"}}
    p = _post("Read", resp, tmp_path)
    assert claude_output.rewrite(p, tmp_path, PolicyEngine(workspace=tmp_path), enforce=True) is None
    note = claude_output.read_notice(p)
    assert note and "openai" in note and SECRETS["openai"] not in note


def test_benign_read_gets_no_notice(tmp_path):
    resp = {"type": "text", "file": {"filePath": "x.py", "content": BENIGN[0] + "\n" + BENIGN[6]}}
    assert claude_output.read_notice(_post("Read", resp, tmp_path)) is None


def _pre(tool, tool_input, ws):
    return {"hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input,
            "cwd": str(ws)}


def test_write_back_of_a_masked_value_is_refused(tmp_path):
    f = tmp_path / "config.py"
    f.write_text(f"KEY = '{SECRETS['openai']}'\nDEBUG = 1\n")
    masked = "KEY = '[REDACTED:secret]'\nDEBUG = 0\n"
    write = _pre("Write", {"file_path": str(f), "content": masked}, tmp_path)
    edit = _pre("Edit", {"file_path": "config.py", "old_string": f.read_text(),
                         "new_string": masked}, tmp_path)
    adds = _pre("Edit", {"file_path": "config.py", "old_string": "DEBUG = 1",
                         "new_string": masked}, tmp_path)
    assert claude_output.marker_write(write)
    assert claude_output.marker_write(edit)
    assert claude_output.marker_write(adds) is None  # the real key is still there


def test_marker_next_to_a_kept_fixture_key_is_allowed(tmp_path):
    f = tmp_path / "test_fixture.py"
    body = f"KEY = '{SECRETS['openai']}'\n\ndef test_a():\n    pass\n"
    f.write_text(body)
    line = "    assert out == '[REDACTED:secret]'"
    edit = _pre("Edit", {"file_path": str(f), "old_string": "    pass", "new_string": line}, tmp_path)
    write = _pre("Write", {"file_path": str(f), "content": body.replace("    pass", line)}, tmp_path)
    assert claude_output.marker_write(edit) is None
    assert claude_output.marker_write(write) is None


def test_marker_in_a_file_with_no_credential_is_allowed(tmp_path):
    f = tmp_path / "test_x.py"
    f.write_text("x = 1\n")
    p = _pre("Write", {"file_path": str(f), "content": "assert out == '[REDACTED:secret]'\n"}, tmp_path)
    assert claude_output.marker_write(p) is None
    new = _pre("Write", {"file_path": str(tmp_path / "new.py"), "content": "[REDACTED:secret]"}, tmp_path)
    assert claude_output.marker_write(new) is None


def test_weak_password_on_a_real_host_is_still_masked():
    from prismor.runtime.redaction import redact_text
    out, _ = redact_text("postgres://user:" + "hun" + "ter2@db.acme.internal/x")
    assert "[REDACTED:secret]" in out


def test_mask_credentials_counts():
    text, n = mask_credentials(f"{SECRETS['vault']} and {SECRETS['pinecone']}")
    assert n == 2 and "hvs." not in text
