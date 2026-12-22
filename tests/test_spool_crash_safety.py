"""A hook killed in the middle of an upload must not lose the batch."""
import json
import os
import subprocess
import sys
import time
import urllib.error
from pathlib import Path

import pytest

import prismor.runtime.enterprise.identity as ident
import prismor.runtime.enterprise.telemetry_spool as spool
import prismor.runtime.sinks as sinks

ROOT = Path(__file__).resolve().parents[1]


class _Resp:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return b"{}"


def _rec(i, **extra):
    return {"event_id": f"evt_{i}", "ts": f"2099-01-01T00:00:{i:02d}Z", "verdict": "observed", **extra}


def _ids(records):
    return [r["event_id"] for r in records]


def _inflight(home):
    return sorted(home.glob("telemetry-inflight*"))


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    ident.save_identity({
        "device_id": "d", "org_id": "o", "user_id": "u",
        "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1",
    })
    return tmp_path


@pytest.fixture
def posts(monkeypatch):
    sent = []

    def ok(req, timeout=None):
        sent.append(json.loads(req.data)["events"])
        return _Resp()

    monkeypatch.setattr("urllib.request.urlopen", ok)
    return sent


def _age(path, seconds):
    then = time.time() - seconds
    os.utime(path, (then, then))


def test_killed_mid_upload_is_resent(home, posts):
    """os._exit inside the POST is what the hook watchdog does."""
    script = (
        "import os, urllib.request\n"
        "import prismor.runtime.sinks as sinks\n"
        "import prismor.runtime.enterprise.telemetry_spool as spool\n"
        "sinks._own_tests_on_real_home = lambda: False\n"
        "urllib.request.urlopen = lambda *a, **k: os._exit(7)\n"
        "spool.append([{'event_id': 'evt_1', 'ts': '2099-01-01T00:00:01Z'}])\n"
        "sinks.upload_telemetry([{'event_id': 'evt_2', 'ts': '2099-01-01T00:00:02Z', 'verdict': 'blocked'}])\n"
    )
    env = {**os.environ, "PRISMOR_HOME": str(home), "PYTHONPATH": str(ROOT)}
    assert subprocess.run([sys.executable, "-c", script], env=env, cwd=home).returncode == 7

    left = _inflight(home)
    assert len(left) == 1

    # Still young: it may belong to an upload that is running right now.
    sinks.upload_telemetry([_rec(3)])
    assert _ids(posts[0]) == ["evt_3"] and _inflight(home) == left

    _age(left[0], spool.INFLIGHT_STALE_SECONDS + 5)
    sinks.upload_telemetry([])
    assert _ids(posts[1]) == ["evt_1", "evt_2"]
    assert not _inflight(home) and spool.pending_count() == 0


def test_success_leaves_nothing_behind(home, posts):
    spool.append([_rec(1)])
    sinks.upload_telemetry([_rec(2)])
    assert _ids(posts[0]) == ["evt_1", "evt_2"]
    assert not _inflight(home) and spool.pending_count() == 0


@pytest.mark.parametrize("code,kept", [(503, 2), (402, 2), (401, 0)])
def test_failed_upload_keeps_one_copy(home, monkeypatch, code, kept):
    def fail(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, code, "no", {}, None)

    monkeypatch.setattr("urllib.request.urlopen", fail)
    spool.append([_rec(1)])
    try:
        sinks.upload_telemetry([_rec(2, verdict="blocked")])
    except urllib.error.HTTPError:
        pass
    assert spool.pending_count() == kept  # a rejected key keeps nothing, as before
    assert not _inflight(home)


def test_claim_that_cannot_write_leaves_the_spool_alone(home, monkeypatch):
    spool.append([_rec(1)])

    def full(path, records):
        raise OSError("disk full")

    with monkeypatch.context() as m:
        m.setattr(spool, "_write_records", full)
        batch, token = spool.claim(10, [_rec(2)])
    assert _ids(batch) == ["evt_2"] and token is None
    assert spool.pending_count() == 1


def test_clear_removes_spool_and_inflight(home):
    spool.append([_rec(1), _rec(2)])
    spool.claim(1)
    assert _inflight(home) and spool.pending_count() == 1
    spool.clear()
    assert not _inflight(home) and spool.pending_count() == 0
