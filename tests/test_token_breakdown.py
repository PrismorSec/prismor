"""prismor tokens --by: usage grouped by period/model/project, and turns
recorded at Stop so a reply with no tool call is still counted."""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from prismor.runtime import store  # noqa: E402
from prismor.runtime import token_usage as tu  # noqa: E402


def _turn(mid: str, ts: str, model: str = "claude-sonnet-4-5", out: int = 100) -> dict:
    return {"message_id": mid, "ts": ts, "model": model, "input_tokens": 10, "output_tokens": out,
            "cache_read_tokens": 1000, "cache_creation_tokens": 0, "cache_1h_tokens": 0}


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_PRICING_OFFLINE", "1")
    monkeypatch.setattr(store, "get_active_sessions", lambda hours: [])  # no transcripts to backfill
    return tmp_path


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def test_groups_by_local_day_and_sums_to_total(home):
    ws_a, ws_b = home / "a", home / "b"
    ws_a.mkdir(); ws_b.mkdir()
    now = datetime.now().astimezone().replace(hour=12, minute=0, second=0, microsecond=0)
    yesterday = now - timedelta(days=1)
    store.record_token_usages(ws_a, "s1", [_turn("m1", _iso(now)), _turn("m2", _iso(now))])
    store.record_token_usages(ws_b, "s2", [_turn("m3", _iso(yesterday), model="claude-opus-4-5")])
    store.record_token_usages(ws_b, "s3", [_turn("m4", _iso(now - timedelta(days=60)))])  # out of range

    by_day = tu.token_breakdown("day")
    assert [r["key"] for r in by_day["rows"]] == [yesterday.strftime("%Y-%m-%d"), now.strftime("%Y-%m-%d")]
    assert [r["turns"] for r in by_day["rows"]] == [1, 2]
    assert by_day["usd"] == pytest.approx(sum(r["usd"] for r in by_day["rows"]))

    by_model = tu.token_breakdown("model")
    assert {r["key"] for r in by_model["rows"]} == {"claude-sonnet-4-5", "claude-opus-4-5"}
    assert by_model["usd"] == pytest.approx(by_day["usd"])

    only_a = tu.token_breakdown("project", workspace=ws_a)
    assert [r["turns"] for r in only_a["rows"]] == [2]

    since = tu.token_breakdown("day", since=(now - timedelta(days=90)).strftime("%Y-%m-%d"))
    assert since["turns"] == 4


def test_unknown_model_is_unpriced_not_free(home):
    store.record_token_usages(home, "s", [_turn("m1", _iso(datetime.now(timezone.utc)), model="made-up-model-x")])
    out = tu.token_breakdown("model")
    assert out["rows"][0]["usd"] is None
    assert out["usd"] is None
    assert out["unpriced"] == ["made-up-model-x"]


def test_bad_arguments():
    with pytest.raises(ValueError):
        tu.token_breakdown("hour")
    with pytest.raises(ValueError):
        tu.token_breakdown("day", since="2026-11-30", until="2026-11-01")


def test_stop_records_text_only_turns(home, monkeypatch):
    """PostToolUse records only the turn before a tool call; Stop picks up the
    rest of the tail, including a subagent's own transcript."""
    stored = []
    monkeypatch.setattr(tu, "_record_many", lambda ws, sid, agent, rows, agent_name="": stored.extend(rows))
    main, sub = home / "main.jsonl", home / "agent-1.jsonl"

    def line(mid, out):
        return json.dumps({"timestamp": "2026-11-29T10:00:00Z", "message": {
            "id": mid, "model": "claude-sonnet-4-5",
            "usage": {"input_tokens": 3, "output_tokens": out, "cache_read_input_tokens": 50}}})
    # one response spans two lines with output still growing: keep the max
    main.write_text("\n".join([line("a", 5), line("b", 7), line("b", 9)]) + "\n")
    sub.write_text(line("c", 4) + "\n")

    tu.record_turn_end(home, "sess", "claude", {"transcript_path": str(main), "agent_transcript_path": str(sub)})
    assert {r["message_id"]: r["output_tokens"] for r in stored} == {"a": 5, "b": 9, "c": 4}

    stored.clear()
    tu.record_turn_end(home, "sess", "codex", {"transcript_path": str(main)})
    tu.record_turn_end(home, "sess", "claude", {"transcript_path": str(home / "missing.jsonl")})
    assert stored == []


def test_sessions_page_rows_carry_cost(home):
    """/api/sessions rows: costUsd for a metered session; costKnown False
    (shown as "–", never $0) for one with no usage on this machine."""
    from prismor.runtime import server
    store.record_token_usages(home, "metered", [_turn("m1", _iso(datetime.now(timezone.utc)))])
    items = [{"sessionId": "metered", "workspace": str(home)}, {"sessionId": "gateway-1", "workspace": str(home)}]
    server._add_session_costs(items)
    assert items[0]["costKnown"] is True and items[0]["costUsd"] > 0 and items[0]["costTurns"] == 1
    assert items[1]["costKnown"] is False and items[1]["costUsd"] is None


def test_backfill_session_does_not_stamp_on_transient_sqlite_error(home, monkeypatch):
    """A transient SQLite write failure during backfill must not mark the
    transcript as scanned, so a subsequent backfill recovers the session usage."""
    import sqlite3

    ws = home / "ws"
    ws.mkdir()
    transcript = home / "s1.jsonl"
    transcript.write_text(
        json.dumps({
            "timestamp": "2026-11-29T10:00:00Z",
            "message": {
                "id": "m-lock-1",
                "model": "claude-sonnet-4-5",
                "usage": {"input_tokens": 100, "output_tokens": 20},
            },
        }) + "\n",
        encoding="utf-8",
    )

    # Clear cached scan stamps for isolation and shrink SQLite lock timeout for fast test.
    tu._scan_state.update({"path": None, "stamps": {}, "dirty": False})
    db_path = store.initialize_database(ws)
    real_connect = sqlite3.connect
    monkeypatch.setattr(
        store.sqlite3,
        "connect",
        lambda *a, **kw: real_connect(*a, **{**kw, "timeout": 0.05}),
    )

    locker = real_connect(db_path, isolation_level=None)
    try:
        locker.execute("BEGIN IMMEDIATE")
        assert tu.backfill_session(ws, "s1", str(transcript)) is False
        assert str(transcript) not in tu._scan_stamps()
        assert store.get_sessions_token_usage(["s1"]) == {}
    finally:
        locker.execute("ROLLBACK")
        locker.close()

    # Once the lock clears, retrying backfill_session persists the usage.
    assert tu.backfill_session(ws, "s1", str(transcript)) is True
    assert str(transcript) in tu._scan_stamps()
    usage = store.get_sessions_token_usage(["s1"])["s1"]
    assert usage["turns"] == 1
    assert usage["by_model"]["claude-sonnet-4-5"]["input"] == 100
    assert usage["by_model"]["claude-sonnet-4-5"]["output"] == 20


def test_backfill_survives_a_count_sqlite_cannot_store(home):
    """A token count past SQLite's 64-bit INTEGER fails every retry the same
    way: backfill stays fail-open, so one bad transcript can't break a report."""
    ws = home / "ws"
    ws.mkdir()
    transcript = home / "s2.jsonl"
    transcript.write_text(json.dumps({"timestamp": "2026-11-29T10:00:00Z", "message": {
        "id": "m-huge", "model": "claude-sonnet-4-5",
        "usage": {"input_tokens": 10 ** 20, "output_tokens": 1}}}) + "\n", encoding="utf-8")
    assert tu.backfill_session(ws, "s2", str(transcript)) is True
    assert tu.sessions_cost(ws, ["s2"], backfill=False)["s2"]["known"] is False
