"""Secrets pasted into a prompt that have no vendor prefix, and private keys over
several lines. Every sample goes through both guards: the bash one Claude Code
runs and the Python one the other agents run. What counts is that no part of the
value is left in the stash, which is what the model gets on the next message.

Samples are made at run time so no key-shaped string lives in the repo.
"""
from __future__ import annotations

import json
import os
import random
import subprocess
import time
from pathlib import Path

import pytest

from prismor.runtime.cloaking import patterns
from prismor.runtime.cloaking import runtime as cloak_rt

_HOOKS = Path(patterns.__file__).parent / "hooks"
_R = random.Random(7)
_AN = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_REF = "@@SECRET" + ":"   # split, so the decloak hook does not read this file as a reference


_HEADER = "-----BEGIN " + "PRIVATE KEY-----"   # split, or the leak scan in CI takes this file for a key


def an(n):
    return "".join(_R.choice(_AN) for _ in range(n - 4)) + "aZ47"


def hx(n):
    return "".join(_R.choice("0123456789abcdef") for _ in range(n))


HEX32, MIXED32, MIXED40, MIXED84, DEEPSEEK = hx(32), an(32), an(40), an(84), "sk-" + hx(32)
LOWER32 = an(32).lower() + "85"
HEX40, HEX64 = hx(40), hx(64)
BODY = [an(64) for _ in range(6)] + [an(30) + "=="]
PASSWORD = "Tr0ub4dor" + "&3x"


def pem(label="PRIVATE KEY", nl="\n", body=None):
    return nl.join([f"-----BEGIN {label}-----", *(body or BODY), f"-----END {label}-----"])


# name -> (prompt, the parts that must not survive)
CAUGHT = {
    "elevenlabs": (f"use my key {HEX32} to call the api", [HEX32]),
    "elevenlabs header": (f'curl -H "xi-api-key: {HEX32}" https://api.example.com', [HEX32]),
    "mistral": (f"MISTRAL_API_KEY={MIXED32}", [MIXED32]),
    "cohere": (f"here is the api key for cohere: {MIXED40}.", [MIXED40]),
    "aws secret": (f"aws_secret_access_key = {MIXED40}", [MIXED40]),
    "datadog": (f"export DD_API_KEY='{HEX32}' DD_APP_KEY='{HEX40}'", [HEX32, HEX40]),
    "azure openai": (f"AZURE_OPENAI_KEY={MIXED84}", [MIXED84]),
    "cloudflare old": (f"cloudflare api token is {MIXED40}", [MIXED40]),
    "deepseek alone": (f"call deepseek with {DEEPSEEK} please", [DEEPSEEK]),
    "next line": (f"my ElevenLabs API key:\n\n{HEX32}\nuse it", [HEX32]),
    "next line in a code block": (f"the api token:\r\n```text\r\n  {MIXED40}\r\n```", [MIXED40]),
    "crlf env file": (f"A_API_KEY={HEX32}\r\nDB_PASSWORD={PASSWORD}\r\n", [HEX32, PASSWORD]),
    "tab after": (f"api key: {MIXED40}\tproduction", [MIXED40]),
    "lower case and digits": (f"api key: {LOWER32}", [LOWER32]),
    "base64 padding": (f"client secret: {MIXED40}xY==", [MIXED40]),
    "own service": (f"MY_SERVICE_TOKEN={MIXED32} ./run.sh", [MIXED32]),
    "json": (f'{{"clientSecret": "{MIXED40}", "port": 1}}', [MIXED40]),
    "password": (f"DB_PASSWORD={PASSWORD}", [PASSWORD]),
    "hugging face": (f"hf_{MIXED32}a4", [MIXED32]),
    "cloudflare": (f"cfut_{MIXED40}{HEX32[:8]}", [MIXED40]),
    "prismor": (f"prism_agent_{HEX64}", [HEX64]),
    "pem": (f"deploy with\n{pem()}\nplease", BODY),
    "pem rsa crlf": (pem("RSA PRIVATE KEY", "\r\n"), BODY),
    "pem quoted": ("> " + pem(nl="\n> "), BODY),
    "pem in json": (json.dumps({"private_key": pem() + "\n", "client": "x"}), BODY),
    "pem cut off": ("fix this\n" + pem().rsplit("\n", 2)[0] + "\nplease deploy it", BODY[:6]),
    "pem headers": (pem("RSA PRIVATE KEY", body=["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,AB12", "", *BODY]), BODY),
    "pem cut off, headers": (pem(body=["Proc-Type: 4,ENCRYPTED", "DEK-Info: AES-128-CBC,AB12", "", *BODY]).rsplit("\n", 2)[0], BODY[:6]),
    "pem cut off, quoted": ("> " + pem(nl="\n> ").rsplit("\n", 2)[0], BODY[:6]),
    "pgp": (pem("PGP PRIVATE KEY BLOCK", body=["Version: GnuPG v2", "", *BODY, "=aB3d"]), BODY),
    "two pems": (pem() + "\nand\n" + pem("EC PRIVATE KEY", body=[MIXED84, MIXED40]), [*BODY, MIXED84, MIXED40]),
}

# Ordinary prompts. A stop here costs the person a prompt they have to send again.
CLEAN = [
    f"CACHE_KEY={HEX32}", f"revert commit {HEX40}", f"the file's md5 is {HEX32}",
    f"tokenizer_sha256: {HEX64}", f"secret_scan_commit={HEX40}", f"token hash: {HEX64}", f"token_id={HEX32}",
    "prismor secrets MY_LONG_SESSION_NAME=1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed", "secrets SOME_AGENT_SESSION_ID=Ab12Cd34Ef56",
    f"API_KEY=\nCOMMIT={HEX40}", f"set the api key:\ncommit {HEX40}",
    f"task-{HEX32} failed", f"look in disk-{HEX32}", "max_tokens: 4096, token limit is 200000",
    "API_KEY=$OPENAI_API_KEY", "token = get_token_v2_from_Server(url, 20)", "API_KEY=<your-api-key-goes-here-123>",
    "secret_key: /Users/me/Project12/keys/prod", 'token = os.environ["GITHUB_TOKEN_V2"]',
    f"api key for elevenlabs: {_REF}ELEVENLABS@@", f"DB_PASSWORD={_REF}DB1@@ ./run.sh",
    "why is the api key authentication-middleware-v22 slow",
    "the token is internationalizationsettings2026", "password: Password123!", "password is at least 8 characters", "PASSWORD=${DB_PASS1}", "password=args.password2",
    f"a file with {_HEADER} in it", f"{_HEADER}\n...\n-----END PRIVATE KEY-----",
    "-----BEGIN PUBLIC KEY-----\n" + "\n".join(BODY) + "\n-----END PUBLIC KEY-----",
]


@pytest.fixture(params=["bash", "python"])
def guard(request, tmp_path, monkeypatch):
    """prompt -> what the model would get next, or None when it went through."""
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path / "secrets"))
    monkeypatch.setenv("PRISMOR_CLOAK_PATTERNS", str(tmp_path / "none.txt"))

    def bash(prompt):
        r = subprocess.run(["bash", str(_HOOKS / "userprompt-guard.sh")], capture_output=True, text=True,
                           env=dict(os.environ), input=json.dumps({"session_id": "t", "prompt": prompt}))
        assert r.returncode == 0 and not r.stderr, r.stderr
        if not r.stdout:
            return None
        out = json.loads(r.stdout)
        assert out["decision"] == "block"
        assert "`prismor cloak run --`" in out["reason"]   # what a `!` command needs
        return r.stdout + (tmp_path / "prompt_stash" / "t").read_bytes().decode()

    def python(prompt):
        names, sanitized = cloak_rt.auto_cloak_prompt_with_sanitized(prompt)
        return "".join(names) + sanitized if names else None

    return bash if request.param == "bash" else python


@pytest.mark.parametrize("name", sorted(CAUGHT))
def test_pasted_secret_leaves_nothing_behind(guard, name):
    prompt, gone = CAUGHT[name]
    left = guard(prompt)
    assert left is not None and _REF + "auto_" in left
    assert not [i for i, part in enumerate(gone) if part in left]


@pytest.mark.parametrize("prompt", CLEAN)
def test_ordinary_prompt_goes_through(guard, prompt):
    assert guard(prompt) is None


def test_the_rest_of_the_prompt_is_kept(guard):
    left = guard(f"deploy with\n{pem()}\nthen use the api key {MIXED32}, please")
    assert f"deploy with\n{_REF}auto_" in left and ", please" in left


@pytest.mark.parametrize("order", [1, -1])
def test_a_cut_off_copy_next_to_the_whole_key(guard, order):
    copies = [pem().split("\n" + BODY[n])[0] for n in (2, 4)] + [pem()]
    left = guard("\nand this one,\n".join(copies[::order]))
    assert not [i for i, line in enumerate(BODY) if line in left]


def test_a_long_prompt_full_of_keys_is_quick(guard):
    """bash 3.2 took over 12 seconds here, past the hook's time limit."""
    cut_off = pem().rsplit("\n", 1)[0]
    prompt = "\n".join([f"  see café {i}\n{cut_off}" for i in range(200)] + ["words " * 5000, pem(), "end\n\n"])
    start = time.monotonic()
    left = guard(prompt)
    assert time.monotonic() - start < 6   # under 1 s on a laptop
    assert not [i for i, line in enumerate(BODY[:6]) if line in left]
    assert "  see café 199\n" in left and "end" in left[-8:]


def test_private_key_is_vaulted_as_typed_under_one_name(guard, tmp_path):
    guard(f"key:\n{pem()}")
    (stored,) = [p for p in (tmp_path / "secrets").iterdir() if p.is_file()]
    assert stored.read_text() == pem()
    stored.rename(stored.with_name("DEPLOY_KEY"))
    assert f"{_REF}DEPLOY_KEY@@" in guard(f"again {pem()}")


def test_a_first_line_vaulted_earlier_does_not_split_the_key(guard, tmp_path):
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "auto_old").write_text("\n".join(pem().split("\n")[:2]))
    left = guard(pem())
    assert not [i for i, line in enumerate(BODY) if line in left]


@pytest.mark.parametrize("text", [f"see\n{_HEADER}\n...\n", "a\n\nb\n", "Proc-Type: 4,ENCRYPTED\n"])
def test_a_vaulted_key_does_not_lock_unrelated_files(tmp_path, text):
    """The BEGIN line and blank lines of a stored key are in other files too."""
    vault, ws = tmp_path / "secrets", tmp_path / "ws"
    vault.mkdir()
    ws.mkdir()
    (vault / "KEY").write_text(pem(body=["Proc-Type: 4,ENCRYPTED", "", *BODY]))
    doc = ws / "doc.md"
    env = {**os.environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_SECRETS_DIR": str(vault)}

    def says(script, payload):
        return subprocess.run(["bash", str(_HOOKS / script)], capture_output=True, text=True, env=env,
                              input=json.dumps({"session_id": "t", "cwd": str(ws), **payload})).stdout

    mention = {"prompt": "explain @doc.md"}
    grep = {"tool_name": "Grep", "tool_input": {"pattern": "x", "path": str(ws), "output_mode": "content"}}
    doc.write_text(text)
    assert not says("userprompt-guard.sh", mention) and not says("read-guard.sh", grep)
    doc.write_text(text + BODY[3])   # a line of the key itself still counts
    assert "block" in says("userprompt-guard.sh", mention) and "deny" in says("read-guard.sh", grep)
