"""Blind-spot session counts in the discover report."""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from prismor.runtime import discover
from prismor.runtime.transcripts import driver


@pytest.fixture()
def host(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path / ".claude"))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    monkeypatch.setattr(discover, "_gateway_servers", lambda: {})
    ws = tmp_path / "ws"
    ws.mkdir()
    return tmp_path, ws


def _session(root: Path, name: str, age_days: float = 0) -> None:
    path = root / ".claude" / "projects" / "-proj" / f"{name}.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("{}\n", encoding="utf-8")
    stamp = time.time() - age_days * 86400
    os.utime(path, (stamp, stamp))


def test_counts_recent_sessions_without_a_live_capture(host, monkeypatch):
    root, ws = host
    _session(root, "watched")
    _session(root, "unwatched")
    _session(root, "ancient", age_days=90)  # outside the window
    monkeypatch.setattr(driver, "_live_session_ids", lambda _w, **_: {"watched"})
    assert discover.blind_spot_counts(ws) == {"sessions_on_disk": 2, "sessions_ungoverned": 1}


def test_subagent_transcripts_are_not_sessions_of_their_own(host, monkeypatch):
    root, ws = host
    _session(root, "parent")
    sub = root / ".claude" / "projects" / "-proj" / "parent" / "subagents" / "agent-1.jsonl"
    sub.parent.mkdir(parents=True)
    sub.write_text("{}\n", encoding="utf-8")
    monkeypatch.setattr(driver, "_live_session_ids", lambda _w, **_: {"parent"})
    assert discover.blind_spot_counts(ws) == {"sessions_on_disk": 1, "sessions_ungoverned": 0}


def test_no_transcripts_is_zero_not_unknown(host, monkeypatch):
    _, ws = host
    monkeypatch.setattr(driver, "_live_session_ids", lambda _w, **_: set())
    assert discover.blind_spot_counts(ws) == {"sessions_on_disk": 0, "sessions_ungoverned": 0}


def test_failure_reads_as_not_measured(host, monkeypatch):
    _, ws = host

    def boom(_w, **_):
        raise RuntimeError("store unreadable")

    monkeypatch.setattr(driver, "_live_session_ids", boom)
    assert discover.blind_spot_counts(ws) is None


def test_report_only_carries_counts_when_asked(host, monkeypatch):
    root, ws = host
    _session(root, "unwatched")
    monkeypatch.setattr(driver, "_live_session_ids", lambda _w, **_: set())
    assert "sessions_ungoverned" not in discover.build_report(ws)["summary"]
    report = discover.build_report(ws, blind_spots=True)
    assert report["summary"]["sessions_ungoverned"] == 1
    assert discover.report_payload(report)["summary"]["sessions_on_disk"] == 1


def test_an_unreadable_store_is_not_measured(host):
    """The real lookup, not a stub: it used to swallow the error and flag every session."""
    root, ws = host
    _session(root, "a")
    from prismor.runtime.store import get_db_path
    db = get_db_path(ws)
    db.parent.mkdir(parents=True, exist_ok=True)
    db.write_bytes(b"not a database" * 100)
    assert discover.blind_spot_counts(ws) is None


def test_window_uses_the_last_record_not_the_file_date(host, monkeypatch):
    root, ws = host
    _session(root, "touched")
    path = root / ".claude" / "projects" / "-proj" / "touched.jsonl"
    path.write_text('{"timestamp":"2020-01-01T00:00:00.000Z"}\n{"type":"ai-title"}\n', encoding="utf-8")
    monkeypatch.setattr(driver, "_live_session_ids", lambda _w, **_: set())
    assert discover.blind_spot_counts(ws) == {"sessions_on_disk": 0, "sessions_ungoverned": 0}


def test_an_inventory_report_carries_the_counts_too(host, monkeypatch):
    """Leaving them out made the console fall back to "not measured"."""
    _, ws = host
    from prismor.runtime import inventory_cli
    sent = []
    monkeypatch.setattr(driver, "_live_session_ids", lambda _w, **_: set())
    monkeypatch.setattr(discover, "send_report", sent.append)
    inventory_cli._emit([], [], {}, report=True, workspace=ws)
    assert sent[0]["summary"]["sessions_on_disk"] == 0
