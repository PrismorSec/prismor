"""Copilot CLI, Gemini CLI and OpenCode usage read from their own local files."""
from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

from prismor.runtime import agent_usage as au  # noqa: E402
from prismor.runtime import store  # noqa: E402


def _rows(batches):
    return [r for _sid, _ws, rows in batches for r in rows]


def test_copilot_usage_records_and_credits(tmp_path):
    f = tmp_path / "s1" / "events.jsonl"
    f.parent.mkdir()
    ev = [
        {"type": "session.start", "data": {"sessionId": "s1", "context": {"cwd": "/work/app"}}},
        {"type": "session.usage_record", "timestamp": "2026-11-03T19:39:27Z", "data": {"usage": {
            "model": "gpt-5-mini", "apiCallId": "call-1", "inputTokens": 16526, "outputTokens": 6,
            "cacheReadTokens": 1280, "cacheWriteTokens": 0, "copilotUsage": {"totalNanoAiu": 308200000}}}},
        # a shutdown after usage records must not add its totals again
        {"type": "session.shutdown", "data": {"modelMetrics": {"gpt-5-mini": {"usage": {"inputTokens": 16526}}}}},
    ]
    f.write_text("\n".join(json.dumps(e) for e in ev))
    [(sid, ws, rows)] = list(au.read_copilot(f))
    assert (sid, ws) == ("s1", Path("/work/app"))
    [r] = rows
    assert (r["input_tokens"], r["cache_read_tokens"], r["output_tokens"]) == (15246, 1280, 6)
    assert r["reported_cost_usd"] == pytest.approx(0.003082)  # 0.3082 AI credits at $0.01


def test_copilot_older_sessions_use_last_shutdown(tmp_path):
    f = tmp_path / "s2" / "events.jsonl"
    f.parent.mkdir()
    shut = lambda n: {"type": "session.shutdown", "timestamp": "2026-11-01T10:00:00Z", "data": {"modelMetrics": {
        "claude-haiku-4.5": {"usage": {"inputTokens": n, "outputTokens": 10, "cacheReadTokens": 50}}}}}
    f.write_text(json.dumps(shut(100)) + "\n" + json.dumps(shut(300)) + "\n")  # resumed: totals grew
    [r] = _rows(au.read_copilot(f))
    assert (r["message_id"], r["input_tokens"], r["cache_read_tokens"]) == ("copilot:s2:session:claude-haiku-4.5", 250, 50)


def test_gemini_chat_messages(tmp_path):
    chat = tmp_path / "proj" / "chats" / "session-1.json"
    chat.parent.mkdir(parents=True)
    (tmp_path / "proj" / ".project_root").write_text("/work/g\n")
    chat.write_text(json.dumps({"sessionId": "g1", "messages": [
        {"id": "u1", "type": "user", "content": "hi"},
        # input includes the cache here: total = input + output + thoughts
        {"id": "m1", "type": "gemini", "model": "gemini-2.5-pro", "timestamp": "2026-11-02T08:00:00Z",
         "tokens": {"input": 1000, "output": 50, "cached": 400, "thoughts": 20, "tool": 0, "total": 1070}},
        # input excludes the cache: total counts it separately
        {"id": "m2", "type": "gemini", "model": "gemini-2.5-pro", "timestamp": "2026-11-02T08:01:00Z",
         "tokens": {"input": 600, "output": 5, "cached": 400, "thoughts": 0, "tool": 0, "total": 1005}},
    ]}))
    [(sid, ws, rows)] = list(au.read_gemini(chat))
    assert (sid, ws) == ("g1", Path("/work/g"))
    assert [(r["input_tokens"], r["output_tokens"], r["cache_read_tokens"]) for r in rows] == [(600, 70, 400), (600, 5, 400)]


def test_opencode_v1_and_v2_tables(tmp_path):
    db = tmp_path / "opencode.db"
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE session (id TEXT, directory TEXT)")
    c.execute("CREATE TABLE message (id TEXT, session_id TEXT, data TEXT)")
    c.execute("CREATE TABLE session_message (id TEXT, session_id TEXT, type TEXT, data TEXT)")
    c.execute("INSERT INTO session VALUES ('o1', '/work/o')")
    msg = lambda **kw: json.dumps({"role": "assistant", "time": {"created": 1767312000000}, **kw})
    c.execute("INSERT INTO message VALUES ('a', 'o1', ?)", (msg(modelID="gpt-5", providerID="openai", cost=0.02,
              tokens={"input": 10, "output": 3, "reasoning": 2, "cache": {"read": 7, "write": 1}}),))
    c.execute("INSERT INTO message VALUES ('u', 'o1', ?)", (json.dumps({"role": "user"}),))
    c.execute("INSERT INTO message VALUES ('z', 'o1', ?)", (msg(modelID="m", tokens={"input": 0, "output": 0}),))
    c.execute("INSERT INTO session_message VALUES ('b', 'o1', 'assistant', ?)",
              (msg(model={"id": "claude-sonnet-4-5", "providerID": "anthropic"}, tokens={"input": 5, "output": 1}),))
    # Claude Code's own transcript already holds claude-agent calls
    c.execute("INSERT INTO session_message VALUES ('c', 'o1', 'assistant', ?)",
              (msg(model={"id": "opus", "providerID": "claude-agent"}, tokens={"input": 9, "output": 9}),))
    c.commit(); c.close()
    [(sid, ws, rows)] = list(au.read_opencode(db))
    assert (sid, ws) == ("o1", Path("/work/o"))
    got = {r["message_id"]: (r["model"], r["input_tokens"], r["output_tokens"], r["cache_read_tokens"],
                              r["cache_creation_tokens"], r["reported_cost_usd"]) for r in rows}
    assert got == {"opencode:a": ("gpt-5", 10, 5, 7, 1, 0.02),
                   "opencode:b": ("claude-sonnet-4-5", 5, 1, 0, 0, None)}
    assert rows[0]["ts"].startswith("2026-01-02T")


def test_import_all_stores_once_and_skips_unchanged(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path / "copilot"))
    monkeypatch.setenv("GEMINI_DATA_DIR", str(tmp_path / "none"))
    monkeypatch.setenv("OPENCODE_DATA_DIR", str(tmp_path / "none"))
    f = tmp_path / "copilot" / "session-state" / "s9" / "events.jsonl"
    f.parent.mkdir(parents=True)
    f.write_text(json.dumps({"type": "session.usage_record", "timestamp": "2026-11-03T19:39:27Z", "data": {
        "usage": {"model": "gpt-5-mini", "apiCallId": "x", "inputTokens": 10, "outputTokens": 2}}}) + "\n")
    assert au.import_all() == {"copilot": 1}
    assert au.import_all() == {}  # unchanged file: not read again
    usage = store.get_sessions_token_usage(["s9"])["s9"]
    assert usage["turns"] == 1 and usage["by_model"]["gpt-5-mini"]["input"] == 10


def test_import_all_does_not_stamp_on_transient_sqlite_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("COPILOT_HOME", str(tmp_path / "copilot"))
    monkeypatch.setenv("GEMINI_DATA_DIR", str(tmp_path / "none"))
    monkeypatch.setenv("OPENCODE_DATA_DIR", str(tmp_path / "none"))
    ws = tmp_path / "ws"
    ws.mkdir()
    f = tmp_path / "copilot" / "session-state" / "s10" / "events.jsonl"
    f.parent.mkdir(parents=True)
    f.write_text(
        json.dumps({"type": "session.start", "data": {"sessionId": "s10", "context": {"cwd": str(ws)}}}) + "\n"
        + json.dumps({"type": "session.usage_record", "timestamp": "2026-11-03T19:39:27Z", "data": {
            "usage": {"model": "gpt-5-mini", "apiCallId": "lock-1", "inputTokens": 40, "outputTokens": 8}}}) + "\n",
        encoding="utf-8",
    )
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
        assert au.import_all() == {}
        assert store.get_sessions_token_usage(["s10"]) == {}
    finally:
        locker.execute("ROLLBACK")
        locker.close()

    assert au.import_all() == {"copilot": 1}
    usage = store.get_sessions_token_usage(["s10"])["s10"]
    assert usage["turns"] == 1 and usage["by_model"]["gpt-5-mini"]["input"] == 40
