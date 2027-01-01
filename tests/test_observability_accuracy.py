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
    assert _billed_model("gpt-4o", "gpt-4o-2024-08-06") == "gpt-4o-2024-08-06"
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
