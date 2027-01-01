"""Four masking gaps: the Stop hook that did nothing, masking errors that were
swallowed, personal data that could not be told apart, and encoded forms the
scrubbers missed."""
import base64
import html
import json
import os
import shutil
import subprocess
import urllib.parse
from pathlib import Path

import pytest

from prismor.runtime import pii, redaction, sweep
from prismor.runtime.cloaking import encoded, installer
from prismor.runtime.cloaking.runtime import scrub_text
from tests.test_proxy_coverage import FAKE_KEY, rig  # noqa: F401  (fixture)

_REPO = Path(__file__).resolve().parents[1]
_HOOKS = _REPO / "prismor" / "runtime" / "cloaking" / "hooks"
VAL = "dummy&Secret<77>'ab\"cd+ef99"
PH = "@@SECRET" ":K@@"

# ── encoded forms ───────────────────────────────────────────────────────────

FORMS = {
    **{f"base32 offset {k}": (lambda v, k=k: base64.b32encode(b"x" * k + v.encode() + b"tail").decode())
       for k in range(5)},
    "base32 lower": lambda v: base64.b32encode(v.encode()).decode().lower(),
    "html": html.escape,
    "html &#39;": lambda v: html.escape(v).replace("&#x27;", "&#39;"),
    "html decimal": lambda v: "".join(f"&#{ord(c)};" for c in v),
    "html hex": lambda v: "".join(f"&#x{ord(c):x};" for c in v),
    "json": lambda v: json.dumps(v),
    "\\u all": lambda v: "".join(f"\\u{ord(c):04x}" for c in v),
    "\\u all upper": lambda v: "".join(f"\\u{ord(c):04X}" for c in v),
    "go json": lambda v: json.dumps(v).replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e"),
    "url": lambda v: urllib.parse.quote(v, safe=""),
}


@pytest.mark.parametrize("form", FORMS)
def test_python_scrubber_masks_the_form(form):
    text = FORMS[form](VAL)
    assert PH in scrub_text(f"got {text} back", secrets={"K": VAL})
    if " " not in text:                                     # and wrapped, as `base32` prints it
        assert PH in scrub_text("\n".join(text[i:i + 20] for i in range(0, len(text), 20)), secrets={"K": VAL})


def test_u_escape_of_a_character_outside_the_bmp():
    assert PH in scrub_text(json.dumps("pass\U0001f511word77"), secrets={"K": "pass\U0001f511word77"})


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("padding", ["", "ordinary output line\n" * 400])   # below and above the grep pre-check
def test_shell_scrubber_masks_every_form(tmp_path, padding):
    vault = tmp_path / "secrets"
    (vault / ".meta").mkdir(parents=True)
    (vault / "K").write_text(VAL + "\n")
    # A cache an older version wrote: same names, newer than the secret, fewer forms.
    (vault / ".meta" / "encoded").write_text("#names K\nK\t" + VAL.encode().hex() + "\n")
    env = {**os.environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_SECRETS_DIR": str(vault)}
    for form, encode in FORMS.items():
        out = subprocess.run(["bash", str(_HOOKS / "scrub-stream.sh")], input=f"{padding}got {encode(VAL)} back",
                             capture_output=True, text=True, env=env).stdout
        assert PH in out and out.startswith(padding) and out.endswith(" back"), form


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_shell_scrubber_when_the_quick_check_cannot_run(tmp_path):
    """The quick check only ever skips work when it ran and found nothing."""
    vault = tmp_path / "secrets"
    (vault / ".meta").mkdir(parents=True)
    (vault / "K").write_text(VAL)
    encoded.write_cache(str(vault))
    fake = vault / ".meta" / "python"
    broken = tmp_path / "broken-python"
    broken.write_text("#!/bin/sh\ncat >/dev/null\nexit 1\n")
    broken.chmod(0o755)
    fake.write_text(str(broken))
    env = {**os.environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_SECRETS_DIR": str(vault)}
    out = subprocess.run(["bash", str(_HOOKS / "scrub-stream.sh")], input=FORMS["base32 offset 0"](VAL),
                         capture_output=True, text=True, env=env).stdout
    assert PH in out


def test_text_without_a_secret_is_untouched():
    text = "a \\u0041 &amp; b " * 50
    assert scrub_text(text, secrets={"K": VAL}) == text
    assert all(len(v) >= encoded._MIN_VARIANT for v in encoded.variants("abcd1234"))


# ── masking errors ──────────────────────────────────────────────────────────

def _boom(*_a, **_k):
    raise RuntimeError("SENSITIVE")


BROKEN = {
    "scrubber": ("prismor.runtime.cloaking.runtime.scrub_text", _boom),
    "classifier": ("prismor.runtime.data_boundary.redact_payload", _boom),
}
CHAT = {"model": "gpt-5", "messages": [{"role": "user", "content": f"key {FAKE_KEY}"}]}


@pytest.mark.parametrize("broken", BROKEN)
@pytest.mark.parametrize("path,body,headers", [
    ("/v1/chat/completions", CHAT, {}),
    ("/v1/chat/completions", {**CHAT, "stream": True}, {"x-prismor-screening": "parallel"}),
    ("/v1/embeddings", {"model": "e", "input": f"key {FAKE_KEY}"}, {}),
])
def test_enforce_does_not_send_what_it_could_not_mask(rig, monkeypatch, broken, path, body, headers):  # noqa: F811
    r = rig()
    monkeypatch.setattr(*BROKEN[broken])
    status, out, sent = r.post(path, body, **headers)
    assert sent is None
    assert b"could not be masked" in out and b"SENSITIVE" not in out


def test_observe_forwards_and_says_so(rig, monkeypatch, capsys):  # noqa: F811
    r = rig(mode="observe")
    monkeypatch.setattr(redaction, "_WARNED", set())
    monkeypatch.setattr(*BROKEN["scrubber"])
    status, _, sent = r.post("/v1/chat/completions", CHAT)
    assert status == 200 and sent is not None
    err = capsys.readouterr().err
    assert err.count("registered secrets could not be masked") == 1 and "SENSITIVE" not in err


def test_tool_output_masking_still_never_raises(monkeypatch):
    monkeypatch.setattr(*BROKEN["scrubber"])
    assert redaction.redact_text("plain") == ("plain", False)
    with pytest.raises(redaction.MaskingError):
        redaction.redact_text("plain", strict=True)


# ── keyed personal-data tokens ──────────────────────────────────────────────

@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path / "secrets"))
    pii._token_key.cache_clear()
    yield tmp_path
    pii._token_key.cache_clear()


def _settings(**extra):
    s = pii.PiiSettings.from_mapping({"enabled": True, "backend": "regex", "action": "redact", "mode": "enforce",
                                      "mask_style": "token", "entities": ["EMAIL_ADDRESS", "PHONE_NUMBER"], **extra})
    assert not s.errors
    return s


def test_token_tells_people_apart_and_stays_the_same(home):
    out = pii.redact_text("ana@corp.io wrote to bob@corp.io, cc Ana@corp.io", _settings())
    first, *_, second, _, third = [w.strip(",") for w in out.split()]
    assert first.startswith("<EMAIL_ADDRESS_") and first == third != second
    pii._token_key.cache_clear()                # a new process reads the same key
    assert pii.redact_text("ana@corp.io", _settings()) == first
    assert pii.redact_text(out, _settings()) == out     # a token is not masked again
    key = home / "secrets" / ".meta" / "pii-token.key"
    assert len(key.read_bytes()) == 32
    if os.name != "nt":
        assert key.stat().st_mode & 0o077 == 0


def test_token_depends_on_the_key(home, tmp_path, monkeypatch):
    one = pii.redact_text("ana@corp.io", _settings())
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path / "other"))
    assert pii.redact_text("ana@corp.io", _settings()) != one


def test_without_a_key_the_value_is_still_masked(home):
    (home / "secrets").write_text("a file where the folder should be")
    assert pii.redact_text("mail ana@corp.io", _settings()) == "mail <EMAIL_ADDRESS>"


# ── Stop hook ───────────────────────────────────────────────────────────────

@pytest.fixture
def session(home, monkeypatch):
    monkeypatch.setattr(sweep, "PRISMOR_HOME", home)
    monkeypatch.setattr(sweep, "_find_gitleaks", lambda: None)
    (home / "secrets").mkdir()
    (home / "secrets" / "DB").write_text(VAL)
    path = home / "proj dir" / "s1.jsonl"
    path.parent.mkdir()
    path.write_text(json.dumps({"text": "hello"}) + "\n")
    return path


def _add(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as fh:
        fh.write(json.dumps({"text": text}) + "\n")


def test_stop_hook_reports_each_leak_once_by_name(session):
    payload = {"transcript_path": str(session)}
    assert sweep.stop_hook_message(payload) is None
    _add(session, f"the password is {VAL}")
    message = sweep.stop_hook_message(payload)
    assert ": DB." in message and VAL not in message and "dummy" not in message
    assert "sweep --redact" not in message      # sweep does not know the vault, so it would not help
    assert sweep.stop_hook_message(payload) is None
    _add(session, f"again {VAL}, @@SECRET" ":DB@@ and api_key: 0123456789abcdef0123456789abcdef")
    assert sweep.stop_hook_message(payload) is None     # named once; placeholders and hashes are not leaks
    _add(session.with_suffix("") / "subagents" / "agent-1.jsonl", "ghp_" + "a1B2" * 9)
    message = sweep.stop_hook_message(payload)
    assert "github-pat" in message and "a1B2" not in message and "sweep --redact" in message


def test_stop_hook_goes_on_where_it_stopped(session, monkeypatch):
    monkeypatch.setattr(sweep, "_STOP_MAX_BYTES", 40)
    assert sweep.stop_hook_message({"transcript_path": str(session)}) is None
    for _ in range(3):
        _add(session, "x" * 60)
    _add(session, VAL)
    seen = [sweep.stop_hook_message({"transcript_path": str(session)}) for _ in range(8)]
    assert sum(m is not None for m in seen) == 1


def test_stop_hook_starts_near_the_end_of_a_long_transcript(session, monkeypatch):
    for _ in range(50):
        _add(session, "x" * 60)
    _add(session, VAL)
    monkeypatch.setattr(sweep, "_STOP_MAX_BYTES", 200)
    assert "DB" in sweep.stop_hook_message({"transcript_path": str(session)})


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_installed_hook_warns_end_to_end(session, home, monkeypatch):
    # An install run by an agent ignores PRISMOR_SECRETS_DIR (pinned_secrets_dir).
    monkeypatch.setattr("prismor.runtime.agent_env.running_under_agent", lambda: False)
    _add(session, VAL)
    (home / "ws").mkdir()
    installer.install(workspace=home / "ws", scope="project", enable_sweep_on_stop=True,
                      config_path=home / "settings.json")
    command = json.loads((home / "settings.json").read_text())["hooks"]["Stop"][0]["hooks"][0]["command"]
    project = home / "project"
    (project / "prismor").mkdir(parents=True)       # must not be imported instead of ours
    (project / "prismor" / "__init__.py").write_text("raise SystemExit('hijacked')")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PRISMOR_NO_UPDATE_CHECK")}

    def run(**extra):
        return subprocess.run(["bash", "-c", command], input=json.dumps({"transcript_path": str(session)}),
                              capture_output=True, text=True, cwd=project, env={**env, **extra}, timeout=60)
    r = run()
    assert r.returncode == 0 and ": DB." in json.loads(r.stdout)["systemMessage"] and VAL not in r.stdout
    assert run().stdout == ""
    # No interpreter and no `prismor` on PATH: say so rather than look clean.
    (home / "secrets" / ".meta" / "sweep-python").unlink()
    assert "not checked" in json.loads(run(PATH="/usr/bin:/bin").stdout)["systemMessage"]
