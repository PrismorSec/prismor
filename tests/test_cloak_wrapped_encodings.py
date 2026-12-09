"""Encoded secrets split by line wraps or spacing are scrubbed.

`base64` wraps at 76 columns, `xxd -p` at 60 and `od -tx1` spaces every byte;
the scrubbers used to match each encoded form only as one contiguous string,
so the default output of those tools printed the secret.
"""
import base64
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from prismor.runtime.cloaking.encoded import scrub_wrapped
from prismor.runtime.cloaking.runtime import scrub_text

_REPO = Path(__file__).resolve().parents[1]
_SCRUB = _REPO / "prismor" / "runtime" / "cloaking" / "hooks" / "scrub-stream.sh"
_LONG = "sk-proj-" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Yz5" * 4   # 168 chars, like a real key
_SHORT = "sk-live-0123456789abcdefWXYZ"


def _wrap(s: str, width: int) -> str:
    return "\n".join(s[i:i + width] for i in range(0, len(s), width)) + "\n"


def _forms(value: str):
    raw = value.encode()
    return {
        "base64 (76 cols)": _wrap(base64.b64encode(raw).decode(), 76),
        "base64 -w 20": _wrap(base64.b64encode(raw).decode(), 20),
        "xxd -p (60 cols)": _wrap(raw.hex(), 60),
        "od -tx1": _wrap(" ".join(f"{b:02x}" for b in raw), 48),
        "fold -w 30": _wrap(value, 30),
    }


@pytest.mark.parametrize("value", [_LONG, _SHORT])
def test_python_scrub_text(value):
    for label, text in _forms(value).items():
        out = scrub_text(text, secrets={"KEY": value})
        flat = "".join(out.split())
        assert "@@SECRET:KEY@@" in out, label
        for form in [value, base64.b64encode(value.encode()).decode().rstrip("="), value.encode().hex()]:
            assert form[8:40] not in flat, label


def test_ordinary_text_untouched():
    text = "line one\nline two with 0123 456\n"
    assert scrub_wrapped(text, [("0123456789abcdefgh", "K")]) == text
    assert scrub_text(text, secrets={"KEY": _LONG}) == text


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
@pytest.mark.parametrize("value", [_LONG, _SHORT])
def test_shell_scrub_stream(tmp_path, value):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "KEY").write_text(value)
    env = {**os.environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_SECRETS_DIR": str(secrets)}
    for label, text in _forms(value).items():
        out = subprocess.run(["bash", str(_SCRUB)], input=text, capture_output=True, text=True, env=env).stdout
        flat = "".join(out.split())
        assert "@@SECRET:KEY@@" in out, (label, out[:200])
        assert value.encode().hex()[10:40] not in flat, label
        assert base64.b64encode(value.encode()).decode()[10:40] not in flat, label
    # Output with no secret passes through byte for byte.
    plain = "a b\nc\td\n\n"
    assert subprocess.run(["bash", str(_SCRUB)], input=plain, capture_output=True,
                          text=True, env=env).stdout == plain


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")
def test_shell_scrub_stream_large_output_is_linear(tmp_path):
    """A big command log with spaces, plus a wrapped secret at its end, is
    scrubbed in seconds. macOS bash 3.2 ran the whitespace check in quadratic
    time (87 s for 20 KB) and left scrubbers running for hours (12-09)."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    for i in range(40):  # a vault with many keys, each also expanded to encoded forms
        (secrets / f"K{i}").write_text(f"tok-{i:02d}-" + "Zq9Xw8Vy7Ut6Sr5" * 3 + "\n")
    (secrets / "KEY").write_text(_LONG)
    env = {**os.environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_SECRETS_DIR": str(secrets)}
    text = "build step ok with some words\n" * 7000 + _wrap(base64.b64encode(_LONG.encode()).decode(), 76)
    import time
    t = time.monotonic()
    out = subprocess.run(["bash", str(_SCRUB)], input=text, capture_output=True, text=True, env=env).stdout
    assert time.monotonic() - t < 30
    assert "@@SECRET:KEY@@" in out
    assert base64.b64encode(_LONG.encode()).decode()[10:40] not in "".join(out.split())
