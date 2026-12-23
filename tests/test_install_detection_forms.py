"""An install is checked however it is written: flags first, wrappers, subgroups."""
from __future__ import annotations

import shlex

import pytest

from prismor.runtime.policy_engine import _iter_install_argvs
from prismor.runtime.runtime import evaluate_tool_call
from supplychain.ecosystems.detector import detect_install

PIP = "mistralai==2.4.6"  # both are on the bundled malware list
NPM = "@mistralai/mistralai@2.2.0"


def _names(command):
    events = [detect_install(a) for a in _iter_install_argvs(command)]
    return [p.name for e in events if e for p in e.packages]


@pytest.mark.parametrize("command", [
    "pip install foo", "pip -q install foo", "pip --no-cache-dir install foo",
    "pip --log out.txt install foo", "pip3.12 -q install foo", "pip.exe -q install foo",
    "python3 -m pip -q install foo", "python3 -I -m pip install foo", "python -Im pip install foo",
    "python -mpip install foo", "python -W ignore -m pip install foo", "py -3 -m pip install foo",
    "npm -g install foo", "npm --silent install foo", "npm --prefix web install foo",
    "npm --registry https://r.example install foo", "npm.cmd -g install foo",
    "pnpm --filter web add foo", "pnpm -r add foo", "pnpm add -r foo", "pnpm -C web add foo",
    "yarn global add foo", "yarn --cwd web add foo", "yarn workspace web add foo",
    "uv -q pip install foo", "uv --project web add foo", "uv tool install foo",
    "cargo +nightly install foo", "cargo -q add foo", "go -C sub get foo", "go get -t foo",
    "gem --quiet install foo", "poetry -n add foo", "bun --cwd web add foo",
    "sudo pip install foo", "sudo -u me -H pip install foo", "sudo -- pip install foo",
    "env A=1 pip install foo", "env -u B A=1 pip install foo", "/usr/bin/env pip install foo",
    "timeout 60 pip install foo", "nohup pip install foo", "time npm i foo",
    "if true; then pip install foo; fi", "(pip install foo)", "( pip install foo )", "(cd web && npm install foo)",
])
def test_the_package_is_found(command):
    assert _names(command) == ["foo"]


@pytest.mark.parametrize("command", [
    "pip -q list", "pip --version", "pip -q uninstall foo", "pip download foo",
    "npm run install foo", "npm --version", "npm -g ls foo", "yarn global list", "yarn workspace web run build",
    "uv python install 3.12", "uv -q python install 3.12", "uv run pip", "cargo +nightly build", "go build ./...",
    "bundle install", "composer global show", "python3 -m pytest install", "python -c pass -m pip install foo",
    "python script.py -m pip install foo", "echo pip install foo", "sudo ls", "env", "sudo", "timeout 5",
])
def test_other_commands_are_not_installs(command):
    assert _names(command) == []


@pytest.mark.parametrize("command", [
    "npm --registry https://r.example install foo", "npm --registry=https://r.example install foo",
])
def test_registry_before_the_subcommand_is_read(command):
    event = detect_install(shlex.split(command))
    assert event.custom_registry == "https://r.example"


@pytest.mark.parametrize("command", [
    f"pip install {PIP}", f"pip -q install {PIP}", f"sudo pip install {PIP}", f"env A=1 pip install {PIP}",
    f"python3 -m pip -q install {PIP}", f"npm -g install {NPM}", f"yarn global add {NPM}",
    f"pnpm --filter web add {NPM}",
])
def test_known_malware_is_blocked(command, tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda *a, **k: [])
    monkeypatch.setattr("supplychain.ecosystems.metadata._http_get", lambda *a, **k: None)
    monkeypatch.setattr("supplychain.scoring.safe_version.recommend_safe_version", lambda *a, **k: None)
    event = {"type": "shell", "command": command, "agent": "claude", "agent_event": "PreToolUse",
             "session_id": "s", "metadata": {"tool_name": "Bash"}}
    decision = evaluate_tool_call(event=event, workspace=tmp_path, agent="claude", mode="enforce",
                                  session_id="s", persist=False)
    assert decision.blocking, decision.findings


@pytest.mark.parametrize("argv", [["pip", "-q", "install", PIP], ["npm", "--silent", "install", NPM]])
def test_the_wrapper_does_not_run_known_malware(argv, monkeypatch, tmp_path):
    from supplychain import cli

    ran = []
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(cli, "_exec", lambda *a, **k: ran.append(a))
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda *a, **k: [])
    monkeypatch.setattr("supplychain.ecosystems.metadata._http_get", lambda *a, **k: None)
    monkeypatch.setattr("supplychain.scoring.safe_version.recommend_safe_version", lambda *a, **k: None)
    with pytest.raises(SystemExit) as stop:
        cli.run_supply(argv)
    assert stop.value.code == 1 and not ran
