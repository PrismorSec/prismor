"""get_sessions_token_usage() looks rows up by session_id in the shared home DB,
which every workspace writes to. Without an index on token_usage(session_id) that
is a full-table scan that grows with all stored turn history (#1318).

Asserts the query plan, not timings, so it does not depend on the machine.
"""
from __future__ import annotations

import sqlite3

from prismor.runtime import store

_LOOKUP = (
    "SELECT session_id, model FROM token_usage WHERE session_id IN (?) "
    "AND COALESCE(input_tokens,0) + COALESCE(output_tokens,0) > 0"
)


def _seed(db, sessions=50, turns=4):
    conn = sqlite3.connect(db)
    conn.executemany(
        "INSERT INTO token_usage (message_id, session_id, model, input_tokens, output_tokens, "
        "cache_read_tokens, cache_creation_tokens) VALUES (?, ?, 'claude-sonnet-4-5', 10, 5, 0, 0)",
        [(f"m-{s}-{t}", f"s{s}") for s in range(sessions) for t in range(turns)],
    )
    conn.commit()
    conn.close()


def test_token_usage_has_session_id_index(tmp_path):
    db = store.initialize_database(tmp_path)
    conn = sqlite3.connect(db)
    try:
        indexed = {
            tuple(c[2] for c in conn.execute(f"PRAGMA index_info({r[1]})"))
            for r in conn.execute("PRAGMA index_list(token_usage)")
        }
        assert ("session_id",) in indexed
        plan = " ".join(r[3] for r in conn.execute("EXPLAIN QUERY PLAN " + _LOOKUP, ["s1"]))
        assert "idx_token_usage_session_id" in plan
        assert "SCAN" not in plan
    finally:
        conn.close()


def test_existing_database_gets_the_index(tmp_path):
    db = store.initialize_database(tmp_path)
    conn = sqlite3.connect(db)
    conn.execute("DROP INDEX idx_token_usage_session_id")  # a DB created before the index existed
    conn.commit()
    conn.close()
    store.initialize_database(tmp_path)
    conn = sqlite3.connect(db)
    try:
        names = {r[1] for r in conn.execute("PRAGMA index_list(token_usage)")}
    finally:
        conn.close()
    assert "idx_token_usage_session_id" in names


def test_get_sessions_token_usage_totals_unchanged(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    db = store.initialize_database(tmp_path)
    _seed(db)
    out = store.get_sessions_token_usage(["s1", "s2", "missing"])
    assert set(out) == {"s1", "s2"}
    assert out["s1"]["turns"] == 4
    assert out["s1"]["by_model"]["claude-sonnet-4-5"]["input"] == 40
    assert out["s1"]["by_model"]["claude-sonnet-4-5"]["output"] == 20