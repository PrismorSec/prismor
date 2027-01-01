"""`prismor unlock --set-password` checks the current password first and names a
lockout; the prompt guard blocks a prompt holding a registered vault value."""
import json
import os
import shutil
import subprocess
import types
from pathlib import Path
from unittest import mock

import pytest

from prismor.runtime import cli, unlock

OLD = "correct horse battery"
NEW = "another long password"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(unlock, "_org_self_edit", lambda: {})
    monkeypatch.setattr(cli, "_offer_harden", lambda _pw: None)
    monkeypatch.setattr(unlock, "anchored_public_key", lambda: None)   # never touch /etc
    unlock.set_password(OLD)
    return tmp_path


def _change(ws, answers):
    args = types.SimpleNamespace(command="unlock", status=False, forget=False, set_password=True,
                                 system_password=False, harden=False, duration=None)
    asked = []

    def fake_getpass(prompt=""):
        asked.append(prompt)
        return answers.pop(0)
    with mock.patch("getpass.getpass", fake_getpass), mock.patch("sys.stdin.isatty", lambda: True):
        rc = cli._unlock_cmd(args, ws)
    return rc, asked


def test_wrong_current_is_refused_before_asking_for_a_new_one(home, capsys):
    rc, asked = _change(home, ["not-the-password"])
    assert rc == 1 and len(asked) == 1
    assert "Nothing changed" in capsys.readouterr().out
    assert unlock.verify(OLD)[0]


def test_lockout_is_named(home, capsys):
    for _ in range(6):
        unlock.verify("bad")
    rc, asked = _change(home, [OLD, NEW, NEW])
    assert rc == 1 and asked == []
    assert "Too many failed attempts" in capsys.readouterr().out


def test_change_still_works(home):
    rc, _ = _change(home, [OLD, NEW, NEW])
    assert rc == 0
    assert unlock.verify(NEW)[0] and not unlock.verify(OLD)[0]


_GUARD = Path(__file__).resolve().parents[1] / "prismor" / "runtime" / "cloaking" / "hooks" / "userprompt-guard.sh"


@pytest.mark.skipif(shutil.which("jq") is None or shutil.which("bash") is None,
                    reason="the hook is a bash script that parses its payload with jq")
def test_prompt_with_registered_value_is_blocked(tmp_path):
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    value = "pg-pass-7Qx2LmZr9TwK"          # no known key shape
    (secrets / "DB_PASSWORD").write_text(value)
    env = {**os.environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_SECRETS_DIR": str(secrets)}

    def run(prompt):
        payload = {"hook_event_name": "UserPromptSubmit", "session_id": "t", "prompt": prompt,
                   "cwd": str(tmp_path), "transcript_path": "/dev/null"}
        out = subprocess.run(["bash", str(_GUARD)], input=json.dumps(payload), capture_output=True,
                             text=True, env=env).stdout.strip()
        return json.loads(out) if out else {}

    got = run(f"connect with {value} please")
    assert got.get("decision") == "block"
    assert value not in got["reason"] and "DB_PASSWORD" in got["reason"]
    assert run("connect to the database please").get("decision") != "block"


def test_leading_workspace_flag_is_carried_to_the_command(monkeypatch):
    from prismor.runtime import immunity_cli
    seen = []
    monkeypatch.setattr(cli, "main", lambda argv=None: seen.append(argv))
    monkeypatch.setattr(immunity_cli, "_update_notice", lambda: None)
    immunity_cli.main(["--workspace", "/tmp/ws", "sandbox", "status"])
    immunity_cli.main(["--workspace=/tmp/ws", "status"])
    assert seen == [["--workspace", "/tmp/ws", "sandbox", "status"], ["--workspace=/tmp/ws", "status"]]
