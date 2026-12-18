"""Pricing and metering fixes from the Langfuse comparison (2026-12-17)."""
import json

import pytest

from prismor.runtime import pricing


@pytest.fixture(autouse=True)
def offline(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_PRICING_OFFLINE", "1")
    pricing._table.cache_clear()
    yield
    pricing._table.cache_clear()


CALL = {"input": 1200, "output": 350, "cache_read": 8000, "cache_5m": 1500, "cache_1h": 500}


def test_fast_mode_bills_double():
    std = pricing.cost_usd(CALL, "claude-opus-5-5", fetch=False)
    fast = pricing.cost_usd({**CALL, "tier": "fast"}, "claude-opus-5-5", fetch=False)
    assert fast == pytest.approx(2 * std)


def test_openai_priority_uses_priority_rates():
    t = {"input": 1_000_000, "output": 0}
    assert pricing.cost_usd(t, "gpt-5", fetch=False) == pytest.approx(1.25)
    assert pricing.cost_usd({**t, "tier": "priority"}, "gpt-5", fetch=False) == pytest.approx(2.5)
    # a tier the model has no rate for keeps list price
    assert pricing.cost_usd({**t, "tier": "flex"}, "gpt-5", fetch=False) == pytest.approx(1.25)


def test_sonnet_45_long_context_tier():
    # 250k prompt: Anthropic bills $6 in / $22.50 out per 1M above 200k
    cost = pricing.cost_usd({"input": 250_000, "output": 1000}, "claude-sonnet-4-5", fetch=False)
    assert cost == pytest.approx((250_000 * 6 + 1000 * 22.5) / 1e6)
    small = pricing.cost_usd({"input": 150_000, "output": 1000}, "claude-sonnet-4-5", fetch=False)
    assert small == pytest.approx((150_000 * 3 + 1000 * 15) / 1e6)


def test_long_context_fill_applies_to_feed_rates(tmp_path, monkeypatch):
    # A feed entry without a tier (as LiteLLM has today) still gets one.
    (tmp_path / "pricing-cache-v2.json").write_text(json.dumps(
        {"claude-sonnet-4-5": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75, "cache_1h": 6.0}}))
    pricing._table.cache_clear()
    rate = pricing.price_for("claude-sonnet-4-5-20250929", fetch=False)
    assert rate["source"] == "litellm" and rate["long_context_threshold"] == 200000
    assert rate["cache_1h_long_context"] == 12.0


def test_claude_transcript_speed_sets_tier():
    from prismor.runtime.token_usage import _claude_usage
    row = _claude_usage({"timestamp": "t", "message": {"id": "m", "model": "claude-opus-5-5",
                         "usage": {"input_tokens": 1, "output_tokens": 2, "speed": "fast"}}})
    assert row["tier"] == "fast"
    row = _claude_usage({"message": {"id": "m", "usage": {"input_tokens": 1, "speed": "standard"}}})
    assert row["tier"] is None


def test_fast_turn_stored_and_repriced(tmp_path):
    from prismor.runtime import store, token_usage
    for mid, speed in (("a", "fast"), ("b", "standard")):
        token_usage.record_llm_usage(workspace=tmp_path, session_id="s1", agent="claude", model="claude-opus-5-5",
                                     usage={"input_tokens": 1000, "output_tokens": 100, "speed": speed},
                                     message_id=mid, ts="2026-12-17T00:00:00Z")
    reqs = store.get_sessions_token_usage(["s1"])["s1"]["requests"]["claude-opus-5-5"]
    assert sorted(r["tier"] or "" for r in reqs) == ["", "fast"]
    usd = token_usage.sessions_cost(tmp_path, ["s1"], backfill=False)["s1"]["usd"]
    one = (1000 * 4 + 100 * 20) / 1e6
    assert usd == pytest.approx(3 * one)


def test_reasoning_tokens_stored_locally(tmp_path):
    import sqlite3
    from prismor.runtime import store, token_usage
    token_usage.record_llm_usage(workspace=tmp_path, session_id="s2", agent="x", model="o3",
                                 usage={"prompt_tokens": 10, "completion_tokens": 50,
                                        "completion_tokens_details": {"reasoning_tokens": 40}},
                                 message_id="r1")
    conn = sqlite3.connect(store.prismor_home() / "prismor.db")
    assert conn.execute("SELECT reasoning_tokens FROM token_usage WHERE message_id='r1'").fetchone()[0] == 40


def test_proxy_prices_served_model():
    from prismor.runtime.proxy import _billed_model, _served_fields
    assert _billed_model("claude-opus-5-5", "made-up-model-xyz") == "claude-opus-5-5"
    assert _billed_model("x", None) == "x"
    assert _served_fields({"model": "gpt-5", "service_tier": "priority"}) == {"model": "gpt-5", "service_tier": "priority"}
    assert _served_fields({"modelVersion": "gemini-2.5-pro"}) == {"model": "gemini-2.5-pro"}


def test_heartbeat_counts_per_session():
    from prismor.runtime.enterprise.heartbeat import _session_counts
    assert sorted(_session_counts({"count": 5, "session_id": "b", "sessions": {"a": 2, "b": 3}})) == [("a", 2), ("b", 3)]
    assert _session_counts({"count": 4, "session_id": "x"}) == [("x", 4)]


def test_redacted_context_rejects_paths():
    from prismor.runtime.enterprise.telemetry import assert_redacted
    ok = {"redacted": True, "title": "Model turn metered",
          "context": {"parts": [{"items": [{"name": "CLAUDE.md"}, {"name": "Bash"}]}]}}
    assert_redacted(ok)
    bad = {"redacted": True, "title": "Model turn metered",
           "context": {"parts": [{"items": [{"name": "~/work/acme/CLAUDE.md"}]}]}}
    with pytest.raises(AssertionError):
        assert_redacted(bad)


@pytest.mark.parametrize("model,std_in,std_out", [
    ("claude-opus-5-5", 4.0, 20.0), ("claude-opus-5", 5.0, 25.0),
    ("claude-fable-5-2", 8.0, 40.0), ("claude-mythos-5-2", 8.0, 40.0),
])
def test_fast_mode_matches_published_prices(model, std_in, std_out):
    # platform.claude.com fast mode table: every listed model is 2x standard
    t = {"input": 1_000_000, "output": 1_000_000}
    assert pricing.cost_usd(t, model, fetch=False) == pytest.approx(std_in + std_out)
    assert pricing.cost_usd({**t, "tier": "fast"}, model, fetch=False) == pytest.approx(2 * (std_in + std_out))


def test_priced_request_id_wins_over_served():
    from prismor.runtime.proxy import _billed_model
    bedrock = "us.anthropic.claude-sonnet-4-5-20250929-v1:0"
    assert _billed_model(bedrock, "claude-sonnet-4-5-20250929") == bedrock
    assert _billed_model("gpt-4o", "gpt-4o-2024-08-06") == "gpt-4o"
    assert _billed_model("my-azure-deployment", "gpt-4o-2024-08-06") == "gpt-4o-2024-08-06"


def test_refresh_child_is_isolated(tmp_path, monkeypatch):
    import subprocess
    calls = []
    monkeypatch.delenv("PRISMOR_PRICING_OFFLINE")
    monkeypatch.delenv("PYTEST_CURRENT_TEST", raising=False)
    monkeypatch.setattr(subprocess, "Popen", lambda argv, **kw: calls.append((argv, kw)))
    pricing._refresh_in_background(tmp_path)
    pricing._refresh_in_background(tmp_path)  # second call inside the window: no second child
    assert len(calls) == 1
    argv, kw = calls[0]
    assert argv[1] == "-I" and "-m" not in argv and kw["cwd"] == str(tmp_path)


def test_tier_backfills_onto_existing_row(tmp_path):
    from prismor.runtime import store, token_usage
    for speed in ("standard", "fast"):  # same message, tier learned later
        token_usage.record_llm_usage(workspace=tmp_path, session_id="s3", agent="claude", model="claude-opus-5-5",
                                     usage={"input_tokens": 1000, "output_tokens": 100, "speed": speed},
                                     message_id="same", ts="2026-12-17T00:00:00Z")
    reqs = store.get_sessions_token_usage(["s3"])["s3"]["requests"]["claude-opus-5-5"]
    assert [r["tier"] for r in reqs] == ["fast"]


def test_failed_migration_is_retried(tmp_path, monkeypatch):
    from prismor.runtime import store
    db = tmp_path / "x.db"
    import sqlite3
    sqlite3.connect(db).close()
    monkeypatch.setattr(store, "_migrate_schema", lambda c: False)
    store._connect_ro(db).close()
    assert str(db) not in store._MIGRATED_PATHS
    monkeypatch.setattr(store, "_migrate_schema", lambda c: True)
    store._connect_ro(db).close()
    assert str(db) in store._MIGRATED_PATHS


def test_context_names_never_paths():
    from prismor.runtime import token_usage
    import inspect
    src = inspect.getsource(token_usage._wire_context)
    assert 'rsplit("/", 1)[-1]' in src


def test_heartbeat_corrupt_counts_do_not_raise():
    from prismor.runtime.enterprise.heartbeat import _session_counts
    assert _session_counts({"count": 3, "session_id": "a", "sessions": {"a": "x"}}) == [("a", 3)]


def test_subagent_turns_carry_id_and_persona(tmp_path, monkeypatch):
    from prismor.runtime import token_usage
    from prismor.runtime.enterprise import identity, telemetry_spool
    sent = []
    monkeypatch.setattr(identity, "is_enrolled", lambda: True)
    monkeypatch.setattr(telemetry_spool, "append", lambda recs: sent.extend(recs))
    main = tmp_path / "s1.jsonl"
    sub_dir = tmp_path / "s1" / "subagents"
    sub_dir.mkdir(parents=True)

    def line(mid, **extra):
        return json.dumps({"timestamp": "2026-12-18T00:00:00Z", **extra, "message": {
            "id": mid, "model": "claude-opus-5-5", "usage": {"input_tokens": 10, "output_tokens": 5}}}) + "\n"
    main.write_text(line("m-main"))
    (sub_dir / "agent-a1.jsonl").write_text(line("m-sub", isSidechain=True, agentId="a1"))
    (sub_dir / "agent-a1.meta.json").write_text(json.dumps({"agentType": "Explore"}))
    assert token_usage.backfill_session(tmp_path, "s1", str(main), agent="claude")
    by_id = {r["event_id"]: r for r in sent}
    assert by_id["evt_usage_m-main"]["subagent_id"] is None
    assert (by_id["evt_usage_m-sub"]["subagent_id"], by_id["evt_usage_m-sub"]["subagent_type"]) == ("a1", "Explore")

    # SubagentStop reads the subagent's own transcript and tags the same way
    sent.clear()
    (sub_dir / "agent-a1.jsonl").write_text(line("m-sub2", isSidechain=True, agentId="a1"))
    token_usage.record_turn_end(tmp_path, "s1", "claude", {"agent_transcript_path": str(sub_dir / "agent-a1.jsonl")})
    assert [(r["subagent_id"], r["subagent_type"]) for r in sent] == [("a1", "Explore")]
