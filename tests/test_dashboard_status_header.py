"""The top bar says what is true on this computer: paused, unlocked, or the mode.

It showed "Blocking" beside "All paused", and an open unlock window not at all.
"""
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from prismor.runtime import pause, server, unlock

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    monkeypatch.setattr("prismor.runtime.version_check.latest_known_version", lambda: None)
    unlock.set_password("correct horse battery")
    return tmp_path


def test_runtime_reports_the_unlock_window(home, monkeypatch):
    assert server._runtime_state()["unlocked"] is False
    unlock.open_window(password="correct horse battery", duration_seconds=120, workspace=home)
    state = server._runtime_state()
    assert state["unlocked"] is True
    assert 0 < state["unlocked_until"] - time.time() <= 120  # epoch seconds, like paused_until
    assert state["unlocked_workspace"] == str(home.resolve())
    later = time.time() + 121
    monkeypatch.setattr(unlock, "_now", lambda: later)
    assert server._runtime_state()["unlocked"] is False


def test_runtime_pause_note_says_whether_the_floor_still_blocks(home):
    assert server._runtime_state()["pause_note"] == ""
    pause.set_paused(password="correct horse battery")
    assert server._runtime_state()["pause_note"] == pause.FLOOR_NOTE
    pause.set_paused(password="correct horse battery", floor=True)
    assert server._runtime_state()["pause_note"] == pause.SELF_EDIT_WARNING


def test_hidden_unlock_chip_stays_hidden():
    # .mode-chip sets display with !important, which beats the hidden attribute.
    assert "#unlockChip[hidden] { display: none !important; }" in HTML


def _fn(name):
    return re.search(r"^function " + name + r"\(.*?^}\n", HTML, re.S | re.M).group(0)


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_chip_says_paused_whichever_request_lands_last():
    script = """
const els = {}, el = id => els[id] = els[id] || {id};
const document = {getElementById: el};
const safe = x => String(x), safeAttr = safe, syncNavCounts = () => {}, _modeIn = () => null;
let _navMode, _navRules, _chipPolicy = null, _runtime = {};
""" + _fn("updateModeChip") + _fn("timeLeft") + _fn("renderRuntime") + """
const assert = require('assert'), chip = () => el('modeChipLabel').textContent;
const policy = {effective: {mode: 'enforce', agentsBlocking: 1, agentsCovered: 1}};
const paused = {version: '1', paused: true, paused_until: Date.now() / 1000 + 7200, pause_note: 'N'};
renderRuntime(paused);          assert.strictEqual(chip(), 'Paused, 2h left');
updateModeChip(policy);         assert.strictEqual(chip(), 'Paused, 2h left');
assert(/Resume/.test(el('rtPause').innerHTML));
renderRuntime({version: '1'});  assert.strictEqual(chip(), 'Blocking');
assert.strictEqual(el('unlockChip').hidden, true);
renderRuntime({version: '1', unlocked: true, unlocked_until: Date.now() / 1000 + 170});
assert.strictEqual(el('unlockChip').hidden, false);
assert.strictEqual(el('unlockLabel').textContent, 'Unlocked, 3m left');
assert.strictEqual(chip(), 'Blocking');
renderRuntime({version: '1', paused: true, paused_by_org: true});
assert.strictEqual(chip(), 'Paused by org');
assert.strictEqual(el('rtPause').innerHTML, '');
"""
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert r.returncode == 0, r.stderr
