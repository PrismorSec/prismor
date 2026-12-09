"""Issue 1217: a CLI judge that keeps timing out is paused instead of stalling every tool call."""
import subprocess
import time

import pytest

from prismor.runtime import semantic_guard_v2 as g


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))


def test_repeated_timeouts_pause_the_cli_judge():
    for _ in range(g.BREAKER_FAILS):
        g._breaker_record(False)
    assert g.judge_breaker()["until"] > time.time()
    with pytest.raises(subprocess.TimeoutExpired):
        g._cli_timeout("claude", None)          # nothing is spawned


def test_one_timeout_does_not_pause():
    g._breaker_record(False)
    assert g._cli_timeout("claude", 3.0) == 3.0


def test_a_success_resets_the_count():
    g._breaker_record(False)
    g._breaker_record(True)
    g._breaker_record(False)
    assert g.judge_breaker()["until"] == 0


def test_the_pause_ends(monkeypatch):
    for _ in range(g.BREAKER_FAILS):
        g._breaker_record(False)
    monkeypatch.setattr(g, "BREAKER_COOLDOWN", 0)
    state = g.judge_breaker()
    state["until"] = time.time() - 1
    g._breaker_path().write_text(__import__("json").dumps(state))
    assert g._cli_timeout("claude", 3.0) == 3.0
