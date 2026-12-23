"""A grep or tr that fails must not read as "no secret here".

macOS grep exits 2 when any one `-F` pattern is over 5117 bytes, and in a UTF-8
locale both it and tr stop at an invalid byte. The cloak hooks took that as "not
found", so one long secret, or one stray byte in the output, let secrets through.

GNU grep and tr have neither limit, so the hooks run here against stand-ins that
fail the same way. All values are synthetic.
"""
import base64
import json
import os
import random
import shutil
import string
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not (shutil.which("bash") and shutil.which("jq")), reason="needs bash and jq")

_HOOKS = Path(__file__).resolve().parents[1] / "prismor" / "runtime" / "cloaking" / "hooks"
_rng = random.Random(7)


def _value(n: int) -> str:
    return "".join(_rng.choices(string.ascii_letters + string.digits, k=n))


SHORT, LONG = _value(90), _value(6000)
MULTI = _value(40) + "\n" + _value(40)
BAD_BYTES = b"abcdefgh\xff\xfe12345678"

_SHIM = """#!{python}
import os, subprocess, sys
tool, args = {tool!r}, sys.argv[1:]
def bad(b):
    try: b.decode("utf-8")
    except UnicodeDecodeError: return os.environ.get("LC_ALL") != "C"
    return False
stdin = None
if tool.endswith("/tr"):
    stdin = sys.stdin.buffer.read()
    if bad(stdin): sys.exit("tr: Illegal byte sequence")
elif "-f" in args or any(a.startswith("-") and "F" in a for a in args):
    if "-f" in args:
        i = args.index("-f") + 1
        pats = open(args[i], "rb").read()
        r, w = os.pipe(); args[i] = "/dev/fd/%d" % r; os.set_inheritable(r, True)
        if os.fork() == 0:
            os.close(r); os.write(w, pats) if len(pats) < 60000 else open(w, "wb").write(pats); os._exit(0)
        os.close(w)
    else:
        pats = os.fsencode(args[args.index("--") + 1])
    if bad(pats) or any(len(p) > 5117 for p in pats.split(b"\\n")):
        sys.stderr.write("grep: out of memory\\n"); sys.exit(2)
if stdin is None: os.execv(tool, [tool] + args)
sys.exit(subprocess.run([tool] + args, input=stdin).returncode)
"""


@pytest.fixture
def run(tmp_path):
    bindir, vault, proj = tmp_path / "bin", tmp_path / "vault", tmp_path / "proj"
    for d in (bindir, vault, proj):
        d.mkdir()
    for name in ("grep", "tr"):
        shim = bindir / name
        shim.write_text(_SHIM.format(python=sys.executable, tool=shutil.which(name)))
        shim.chmod(0o755)
    env = {**os.environ, "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}", "HOME": str(tmp_path),
           "PRISMOR_HOME": str(tmp_path / "ph"), "PRISMOR_SECRETS_DIR": str(vault)}
    env.pop("LC_ALL", None)

    def _run(hook, payload):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        return subprocess.run(["bash", str(_HOOKS / hook)], input=data, capture_output=True, env=env).stdout

    _run.vault, _run.proj = vault, proj
    return _run


# (other secrets in the vault, bytes printed before the value)
_CASES = {"long secret": ({"LONG": LONG.encode()}, b""),
          "invalid byte in the text": ({}, b"caf\xe9 \xff log\n"),
          "invalid byte in another secret": ({"BAD": BAD_BYTES}, b"")}


def _wrap(s: str, width: int = 30) -> bytes:
    return "\n".join(s[i:i + width] for i in range(0, len(s), width)).encode() + b"\n"


def _setup(run, case, **secrets):
    extra, prefix = _CASES[case]
    for name, value in {**extra, **{k: v.encode() for k, v in secrets.items()}}.items():
        (run.vault / name).write_bytes(value)
    return prefix


@pytest.mark.parametrize("case", _CASES)
@pytest.mark.parametrize("form", ["split", "wrapped base64", "wrapped hex"])
def test_output_scrubber(run, case, form):
    prefix = _setup(run, case, KEY=SHORT)
    encoded = {"split": SHORT, "wrapped base64": base64.b64encode(SHORT.encode()).decode(),
               "wrapped hex": SHORT.encode().hex()}[form]
    out = run("scrub-stream.sh", prefix + _wrap(encoded))
    assert b"@@SECRET:KEY@@" in out
    assert encoded[10:40].encode() not in b"".join(out.split())
    assert out.startswith(prefix)


def test_output_scrubber_masks_the_whole_long_value(run):
    """The search uses a prefix; the replacement must still cover the tail."""
    _setup(run, "long secret")
    for encoded in (LONG, LONG.encode().hex()):
        out = run("scrub-stream.sh", _wrap(encoded, 76))
        assert out.strip() == b"@@SECRET:LONG@@"


def test_output_holding_only_a_prefix_is_unchanged(run):
    """A prefix hit without the full value is not a secret: pass it through."""
    _setup(run, "long secret")
    text = _wrap(LONG[:1500]) + b"plain caf\xe9 text\n\n"
    assert run("scrub-stream.sh", text) == text
    ledger = run.vault.parent / "ph" / "cloak_events.jsonl"
    assert not ledger.exists()                       # nothing masked, nothing counted
    run("scrub-stream.sh", _wrap(LONG))
    assert '"output"' in ledger.read_text()


@pytest.mark.parametrize("case", _CASES)
@pytest.mark.parametrize("value", [SHORT, MULTI, LONG], ids=["short", "multi-line", "long"])
def test_file_guards(run, case, value):
    prefix = _setup(run, case, KEY=value)
    held, clean = run.proj / "held.txt", run.proj / "clean.txt"
    held.write_bytes(prefix + b"key=" + value.encode() + b"\n")
    clean.write_bytes(prefix + b"key=nothing here\n")

    def answers(f):
        return (b'"deny"' in run("read-guard.sh", {"tool_name": "Read", "tool_input": {"file_path": str(f)}}),
                b'"deny"' in run("read-guard.sh", {"tool_name": "Grep", "tool_input": {
                    "path": str(f), "pattern": "key", "output_mode": "content"}}),
                b'"block"' in run("userprompt-guard.sh", {
                    "prompt": f"see @{f.name} ok", "cwd": str(run.proj), "session_id": "s"}))

    assert answers(held) == (True, True, True)      # Read, content Grep, @file mention
    assert answers(clean) == (False, False, False)
