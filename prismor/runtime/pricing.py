"""Static per-model prices (USD per 1M tokens) for session cost estimates.

``cache_write`` is the 5-minute cache-creation rate; ``cache_1h`` the 1-hour
rate (defaults to 2x input when absent). Unknown model -> ``None`` (never $0) so callers can show
"unpriced" instead of a misleading zero.

Rates refresh from LiteLLM's public price file at most once per 12 hours
(cached at ``$PRISMOR_HOME/pricing-cache-v2.json``; set ``PRISMOR_PRICING_OFFLINE=1``
to never fetch). OpenRouter's model list is a second feed (``openrouter-cache-v2.json``):
its rates price a provider-prefixed id (``moonshotai/kimi-k3``), the form
OpenRouter traffic carries, at what OpenRouter charges, and fill in models the
LiteLLM file does not list yet. Direct provider traffic keeps LiteLLM's list
price. Every rate carries ``source`` so a cost can say where it came from. Override or extend with ``$PRISMOR_HOME/pricing.json``
({model: {input, output, cache_read, cache_write, cache_1h}}, USD per 1M).
Long-context tiers: ``long_context_threshold`` plus ``<bucket>_long_context``
rates price a whole request when its input (cache reads and writes included)
exceeds the threshold, which comes from the feed's ``*_above_<N>k_tokens`` field.
"""

from __future__ import annotations

import json
import os
import re
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Optional

PRICING_URL = "https://raw.githubusercontent.com/BerriAI/litellm/main/model_prices_and_context_window.json"
OPENROUTER_URL = "https://openrouter.ai/api/v1/models"
PRICING_TTL_SECONDS = 12 * 3600
PRICING_TIMEOUT_SECONDS = 5

# Offline floor: a snapshot of LiteLLM's price file (USD per 1M, 2026-10-17).
# The live feed below overrides it; this only matters on a machine that never
# reaches the network.
PRICES: Dict[str, Dict[str, float]] = {
    "claude-opus-4": {"input": 15.0, "output": 75.0, "cache_read": 1.5, "cache_write": 18.75, "cache_1h": 30.0},
    "claude-opus-4-1": {"input": 15.0, "output": 75.0, "cache_read": 1.5, "cache_write": 18.75, "cache_1h": 30.0},
    "claude-opus-4-5": {"input": 5.0, "output": 25.0, "cache_read": 0.5, "cache_write": 6.25, "cache_1h": 10.0},
    "claude-opus-4-6": {"input": 5.0, "output": 25.0, "cache_read": 0.5, "cache_write": 6.25, "cache_1h": 10.0},
    "claude-opus-4-7": {"input": 5.0, "output": 25.0, "cache_read": 0.5, "cache_write": 6.25, "cache_1h": 10.0},
    "claude-opus-4-8": {"input": 5.0, "output": 25.0, "cache_read": 0.5, "cache_write": 6.25, "cache_1h": 10.0},
    "claude-opus-5": {"input": 5.0, "output": 25.0, "cache_read": 0.5, "cache_write": 6.25, "cache_1h": 10.0},
    "claude-opus-5-5": {"input": 4.0, "output": 20.0, "cache_read": 0.2, "cache_write": 5.0, "cache_1h": 8.0},
    "claude-fable-5-2": {"input": 8.0, "output": 40.0, "cache_read": 0.2, "cache_write": 10.0, "cache_1h": 16.0},
    "claude-mythos-5-2": {"input": 8.0, "output": 40.0, "cache_read": 0.2, "cache_write": 10.0, "cache_1h": 16.0},
    "claude-fable-5-1": {"input": 10.0, "output": 50.0, "cache_read": 0.25, "cache_write": 12.5, "cache_1h": 20.0},
    "claude-mythos-5-1": {"input": 10.0, "output": 50.0, "cache_read": 0.25, "cache_write": 12.5, "cache_1h": 20.0},
    "claude-fable-5": {"input": 10.0, "output": 50.0, "cache_read": 1.0, "cache_write": 12.5, "cache_1h": 20.0},
    "claude-mythos-5": {"input": 10.0, "output": 50.0, "cache_read": 1.0, "cache_write": 12.5, "cache_1h": 20.0},
    "claude-sonnet-4": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75, "cache_1h": 6.0},
    "claude-sonnet-4-5": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75, "cache_1h": 6.0},
    "claude-sonnet-4-6": {"input": 3.0, "output": 15.0, "cache_read": 0.3, "cache_write": 3.75, "cache_1h": 6.0},
    "claude-sonnet-5": {"input": 2.0, "output": 10.0, "cache_read": 0.2, "cache_write": 2.5, "cache_1h": 4.0},
    "claude-sonnet-5-5": {"input": 2.0, "output": 10.0, "cache_read": 0.1, "cache_write": 2.5, "cache_1h": 4.0},
    "claude-haiku-4-5": {"input": 1.0, "output": 5.0, "cache_read": 0.1, "cache_write": 1.25, "cache_1h": 2.0},
    "claude-haiku-5-5": {"input": 0.1, "output": 0.5, "cache_read": 0.01, "cache_write": 0.125, "cache_1h": 0.2, "long_context_threshold": 100000, "input_long_context": 0.5, "output_long_context": 2.5, "cache_write_long_context": 0.625, "cache_1h_long_context": 1.0, "cache_read_long_context": 0.05},
    "gpt-5": {"input": 1.25, "output": 10.0, "cache_read": 0.125, "cache_write": 0.0, "input_priority": 2.5, "output_priority": 20.0, "cache_read_priority": 0.25},
    "gpt-5-mini": {"input": 0.25, "output": 2.0, "cache_read": 0.025, "cache_write": 0.0},
    "gpt-5-nano": {"input": 0.05, "output": 0.4, "cache_read": 0.005, "cache_write": 0.0},
    "gpt-5.1": {"input": 1.25, "output": 10.0, "cache_read": 0.125, "cache_write": 0.0},
    "gpt-5.2": {"input": 1.75, "output": 14.0, "cache_read": 0.175, "cache_write": 0.0},
    "gpt-5.5": {"input": 5.0, "output": 30.0, "cache_read": 0.5, "cache_write": 0.0, "long_context_threshold": 272000,
                "input_long_context": 10.0, "output_long_context": 45.0, "cache_read_long_context": 1.0},
    "gpt-5.6": {"input": 4.0, "output": 20.0, "cache_read": 0.4, "cache_write": 5.0, "long_context_threshold": 272000, "cache_write_long_context": 10.0, "cache_read_long_context": 0.8, "input_long_context": 8.0, "output_long_context": 30.0},
    "gpt-6-astra": {"input": 10.0, "output": 50.0, "cache_read": 1.0, "cache_write": 12.5, "long_context_threshold": 272000, "cache_write_long_context": 25.0, "cache_read_long_context": 2.0, "input_long_context": 20.0, "output_long_context": 75.0},
    "gpt-6-sol": {"input": 2.0, "output": 10.0, "cache_read": 0.2, "cache_write": 2.5, "long_context_threshold": 272000, "cache_write_long_context": 5.0, "cache_read_long_context": 0.4, "input_long_context": 4.0, "output_long_context": 15.0},
    "gpt-6.1-sol": {"input": 2.0, "output": 10.0, "cache_read": 0.1, "cache_write": 2.5, "long_context_threshold": 272000, "cache_write_long_context": 5.0, "cache_read_long_context": 0.2, "input_long_context": 4.0, "output_long_context": 15.0},
    "gpt-6-luna": {"input": 0.1, "output": 0.5, "cache_read": 0.01, "cache_write": 0.125, "long_context_threshold": 272000, "cache_write_long_context": 0.25, "cache_read_long_context": 0.02, "input_long_context": 0.2, "output_long_context": 0.75},
    "gpt-4.1": {"input": 2.0, "output": 8.0, "cache_read": 0.5, "cache_write": 0.0},
    "gpt-4o": {"input": 2.5, "output": 10.0, "cache_read": 1.25, "cache_write": 0.0, "input_priority": 4.25, "output_priority": 17.0, "cache_read_priority": 2.125},
    "gpt-4o-mini": {"input": 0.15, "output": 0.6, "cache_read": 0.075, "cache_write": 0.0},
    "o3": {"input": 2.0, "output": 8.0, "cache_read": 0.5, "cache_write": 0.0, "input_priority": 3.5, "output_priority": 14.0, "cache_read_priority": 0.875},
    "o4-mini": {"input": 1.1, "output": 4.4, "cache_read": 0.275, "cache_write": 0.0},
    "gemini-2.5-pro": {"input": 1.25, "output": 10.0, "cache_read": 0.125, "cache_write": 0.0, "long_context_threshold": 200000,
                       "input_long_context": 2.5, "output_long_context": 15.0, "cache_read_long_context": 0.25,
                       "cache_write_long_context": 0.25},
    "gemini-2.5-flash": {"input": 0.3, "output": 2.5, "cache_read": 0.03, "cache_write": 0.0},
    "gemini-3.1-pro-preview": {"input": 2.0, "output": 12.0, "cache_read": 0.2, "cache_write": 0.0, "long_context_threshold": 200000, "cache_write_long_context": 0.25, "cache_read_long_context": 0.4, "input_long_context": 4.0, "output_long_context": 18.0},
    "gemini-3.5-flash": {"input": 1.5, "output": 9.0, "cache_read": 0.15, "cache_write": 0.0},
}

CACHE_1H_INPUT_MULTIPLIER = 2.0
# Anthropic fast mode (usage.speed == "fast") bills every bucket at 2x on every
# model that has it (platform.claude.com pricing, 2026-12: Opus 5.5 $8/$40,
# Opus 5 $10/$50, Fable/Mythos 5.2 $16/$80). Opus 4.6 has no fast mode: the API
# runs it at standard speed and reports usage.speed "standard".
# A rate's own "fast_multiplier" wins.
FAST_MULTIPLIER = 2.0
# Service tiers that have their own per-bucket rates (OpenAI service_tier).
SERVICE_TIERS = ("priority", "flex")

# Long-context tiers that neither feed carries (checked 2026-12-17: LiteLLM has
# no *_above_200k for claude-sonnet-4-5). Anthropic bills the whole request at
# 2x input/cache and 1.5x output once the prompt, cache included, passes 200k.
# ponytail: hand list; drop an entry once the feed carries the tier.
_LONG_CONTEXT_FILL = {"claude-sonnet-4": 200000, "claude-sonnet-4-5": 200000}


def _with_long_context(rate: Dict[str, Any], threshold: int) -> Dict[str, Any]:
    if "long_context_threshold" in rate:
        return rate
    out = {**rate, "long_context_threshold": threshold,
           "input_long_context": rate["input"] * 2, "output_long_context": rate["output"] * 1.5,
           "cache_read_long_context": rate.get("cache_read", 0) * 2,
           "cache_write_long_context": rate.get("cache_write", 0) * 2}
    if "cache_1h" in rate:
        out["cache_1h_long_context"] = rate["cache_1h"] * 2
    return out


# Long-context rates, e.g. input_cost_per_token_above_200k_tokens (Claude, Gemini),
# _above_272k_tokens (OpenAI), _above_100k_tokens. fullmatch skips the
# _priority/_batches/_flex service-tier variants.
_TIER_FIELD = re.compile(r"(\w+?)_above_(\d+)k_tokens")
_TIER_BUCKETS = {
    "input_cost_per_token": "input", "output_cost_per_token": "output",
    "cache_read_input_token_cost": "cache_read", "cache_creation_input_token_cost": "cache_write",
    "cache_creation_input_token_cost_above_1hr": "cache_1h",
}
_BUCKETS = ("input", "output", "cache_read", "cache_write", "cache_1h")


def _reduce_litellm(raw: Dict[str, Any]) -> Dict[str, Dict[str, float]]:
    """LiteLLM per-token USD -> our per-1M shape, keyed by normalized model id."""
    out: Dict[str, Dict[str, float]] = {}
    # Canonical ids first, then shortest: a bare "gpt-5.1" or "claude-sonnet-4-5"
    # must win over "azure/eu/gpt-5.1" or "au.anthropic.claude-sonnet-4-5-...",
    # which list earlier in the file at regional (higher) rates.
    for key in sorted(raw, key=lambda k: (normalize_model(k) != k.lower(), len(k))):
        v = raw[key]
        if not isinstance(v, dict) or v.get("input_cost_per_token") is None:
            continue
        per_m = lambda f: round(float(v.get(f) or 0) * 1_000_000, 6)
        rate = {
            "input": per_m("input_cost_per_token"), "output": per_m("output_cost_per_token"),
            "cache_read": per_m("cache_read_input_token_cost"), "cache_write": per_m("cache_creation_input_token_cost"),
        }
        if isinstance(v.get("max_input_tokens"), int) and v["max_input_tokens"] > 0:
            rate["max_input_tokens"] = v["max_input_tokens"]  # the model's context window
        if v.get("cache_creation_input_token_cost_above_1hr"):
            rate["cache_1h"] = per_m("cache_creation_input_token_cost_above_1hr")
        for svc in SERVICE_TIERS:  # OpenAI priority/flex processing rates
            for field, bucket in (("input_cost_per_token", "input"), ("output_cost_per_token", "output"),
                                  ("cache_read_input_token_cost", "cache_read")):
                if v.get(f"{field}_{svc}") is not None:
                    rate[f"{bucket}_{svc}"] = per_m(f"{field}_{svc}")
        for field, value in v.items():
            tier = _TIER_FIELD.fullmatch(field)
            if tier and tier.group(1) in _TIER_BUCKETS and value is not None:
                rate["long_context_threshold"] = int(tier.group(2)) * 1000
                rate[_TIER_BUCKETS[tier.group(1)] + "_long_context"] = per_m(field)
        out.setdefault(key.lower().split("/")[-1], rate)  # exact id, e.g. Bedrock's regional us.anthropic.* rate
        out.setdefault(normalize_model(key), rate)
    return out


_OR_FIELDS = {"prompt": "input", "completion": "output", "input_cache_read": "cache_read",
              "input_cache_write": "cache_write", "input_cache_write_1h": "cache_1h"}


def _reduce_openrouter(raw: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """OpenRouter /api/v1/models (USD per token, as strings) -> per-1M rates
    keyed by the lowercased ``vendor/model`` id and its dated canonical slug.
    A ``min_prompt_tokens`` override is the long-context tier."""
    out: Dict[str, Dict[str, Any]] = {}
    for model in (raw or {}).get("data") or []:
        pricing = (model or {}).get("pricing") or {}

        def per_m(block: Dict[str, Any], field: str) -> Optional[float]:
            try:
                value = float(block.get(field))
            except (TypeError, ValueError):
                return None
            return round(value * 1_000_000, 6) if value >= 0 else None  # -1: varies per route

        rate: Dict[str, Any] = {ours: per_m(pricing, theirs) for theirs, ours in _OR_FIELDS.items()}
        if rate["input"] is None or rate["output"] is None:
            continue
        rate = {k: (v or 0.0) for k, v in rate.items() if v is not None or k in ("cache_read", "cache_write")}
        for tier in pricing.get("overrides") or []:
            if isinstance(tier, dict) and tier.get("min_prompt_tokens"):
                rate["long_context_threshold"] = int(tier["min_prompt_tokens"]) - 1  # request_cost uses ">"
                for theirs, ours in _OR_FIELDS.items():
                    if per_m(tier, theirs) is not None:
                        rate[ours + "_long_context"] = per_m(tier, theirs)
                break
        if isinstance(model.get("context_length"), int) and model["context_length"] > 0:
            rate["max_input_tokens"] = model["context_length"]
        rate["source"] = "openrouter"
        for key in (model.get("id"), model.get("canonical_slug")):
            if key and "/" in key:
                out.setdefault(str(key).lower(), rate)
    return out


def _fetch_feed(url: str, cache: Path, reduce: Any) -> Dict[str, Dict[str, Any]]:
    """Cached fetch: reuse the cache while it is younger than the TTL, refetch
    otherwise, and keep serving a stale cache when the network is down."""
    fresh = cache.is_file() and time.time() - cache.stat().st_mtime < PRICING_TTL_SECONDS
    if not fresh and not os.environ.get("PRISMOR_PRICING_OFFLINE"):
        try:
            import urllib.request
            with urllib.request.urlopen(url, timeout=PRICING_TIMEOUT_SECONDS) as resp:  # fixed URL  # nosec B310
                table = reduce(json.loads(resp.read().decode("utf-8")))
            cache.parent.mkdir(parents=True, exist_ok=True)
            cache.write_text(json.dumps(table), encoding="utf-8")
            return table
        except Exception:
            pass
    try:
        return json.loads(cache.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _table(fetch: bool = True) -> Dict[str, Dict[str, Any]]:
    """The price table, rebuilt once per TTL window: a long-running process
    (the dashboard) used to keep the first table it loaded until restart."""
    return _load_table(fetch, int(time.time() // PRICING_TTL_SECONDS))


@lru_cache(maxsize=4)
def _load_table(fetch: bool, _window: int) -> Dict[str, Dict[str, Any]]:
    """snapshot < OpenRouter fill-ins < LiteLLM feed < OpenRouter vendor/model ids
    < $PRISMOR_HOME/pricing.json. Both feeds are cached for 12h.

    ``fetch=False`` reads the caches but never hits the network: for hook
    paths, where a tool call must not wait on a price refresh."""
    table: Dict[str, Dict[str, Any]] = {k: {**v, "source": "snapshot"} for k, v in PRICES.items()}
    try:
        from prismor.runtime.store import prismor_home
        home = prismor_home()
    except Exception:
        return table

    def feed(url: str, name: str, reduce: Any) -> Dict[str, Dict[str, Any]]:
        cache = home / name
        if fetch:
            return _fetch_feed(url, cache, reduce)
        try:
            return json.loads(cache.read_text(encoding="utf-8"))
        except Exception:
            return {}

    # -v2: the reduced cache now keeps each model's context window too.
    openrouter = feed(OPENROUTER_URL, "openrouter-cache-v2.json", _reduce_openrouter)
    for key, rate in openrouter.items():  # models LiteLLM does not list yet
        table.setdefault(normalize_model(key), rate)
    table.update({k: {"source": "litellm", **v} for k, v in
                  feed(PRICING_URL, "pricing-cache-v2.json", _reduce_litellm).items()})
    table.update(openrouter)              # vendor/model ids: what OpenRouter charges
    for key, rate in list(table.items()):
        threshold = _LONG_CONTEXT_FILL.get(normalize_model(key))
        if threshold and isinstance(rate, dict) and "input" in rate:
            table[key] = rate = _with_long_context(rate, threshold)
    if not fetch:
        _refresh_in_background(home)
    try:
        override = json.loads((home / "pricing.json").read_text(encoding="utf-8"))
        for k, v in override.items():
            if isinstance(v, dict):  # both forms, so an override also beats a vendor/model rate
                for key in {str(k).lower(), normalize_model(str(k))}:
                    table[key] = {**v, "source": "override"}
    except Exception:
        pass
    return table


def _refresh_in_background(home: Path) -> None:
    """Hook paths read the price caches but never fetch, so on a machine where
    nobody runs a report the cost sent to the console used prices of any age.
    When a cache is past its TTL, refresh it in a detached process (at most one
    attempt per 10 minutes); this call never waits on the network."""
    if os.environ.get("PRISMOR_PRICING_OFFLINE") or os.environ.get("PYTEST_CURRENT_TEST"):
        return
    try:
        now = time.time()
        stale = any(not (home / n).is_file() or now - (home / n).stat().st_mtime > PRICING_TTL_SECONDS
                    for n in ("pricing-cache-v2.json", "openrouter-cache-v2.json"))
        stamp = home / "pricing-refresh.stamp"
        if not stale or (stamp.is_file() and now - stamp.stat().st_mtime < 600):
            return
        try:  # one refresher per window even with parallel hooks
            stamp.unlink()
        except OSError:
            pass
        try:
            os.close(os.open(stamp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
        except OSError:
            return
        import subprocess
        import sys
        # -I and cwd=home: the hook's cwd is the agent's workspace, and a
        # prismor/ package there must never be imported. The parent's sys.path
        # keeps pipx/shim installs importable (same as hookd._spawn).
        code = f"import sys; sys.path[:] = {sys.path!r}; from prismor.runtime.pricing import _table; _table(fetch=True)"
        subprocess.Popen([sys.executable, "-I", "-c", code],  # nosec B603 - fixed argv
                         stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         start_new_session=True, close_fds=True, cwd=str(home),
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        pass


_table.cache_clear = _load_table.cache_clear  # type: ignore[attr-defined]  # tests reset prices


def normalize_model(model: str) -> str:
    m = model.lower().split("/")[-1]            # anthropic/claude-x, gemini/gemini-x
    m = re.sub(r"\[.*?\]$", "", m)              # claude-opus-5[1m]
    m = re.sub(r"^(?:[a-z]+(?:-gov)?\.)?anthropic\.", "", m)  # Bedrock (us.|eu.|apac.|global.)anthropic.claude-x
    m = re.sub(r"@.*$", "", m)                  # Vertex claude-x@20250929
    m = re.sub(r"(-\d{8})-v\d+:\d+$", r"\1", m)  # Bedrock -20250929-v1:0 (not claude-v2:1, that's Claude 2.1)
    m = re.sub(r"-\d{8}$", "", m)               # -20250514
    return m


# A suffix that names a different size/tier or version is a different price:
# "o3-pro" is not "o3", "gpt-4.1-mini" is not "gpt-4.1", "claude-opus-4-9" is not "claude-opus-4".
# ponytail: word list, not a model registry; unknown tiers still fall back to the base price.
_OTHER_MODEL = re.compile(r"(?:\d|(?:mini|nano|micro|lite|pro|max|turbo|ultra|plus|large|small|medium)\b)")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")    # gpt-4o-2024-08-06


def price_for(model: str, fetch: bool = True) -> Optional[Dict[str, float]]:
    table = _table(fetch)
    full = (model or "").lower()
    exact = full.split("/")[-1]
    m = normalize_model(model or "")
    for key in (full, exact, m):
        if key in table:
            return table[key]
    # Prefix fallback only at a "-" boundary and only for a same-model suffix
    # (gpt-5-codex -> gpt-5); anything else is unpriced rather than a guess.
    best = max((k for k in table if k and m.startswith(k + "-") and (
        _DATE.fullmatch(m[len(k) + 1:]) or not _OTHER_MODEL.match(m[len(k) + 1:]))), key=len, default=None)
    return table[best] if best else None


def cost_usd(tokens: Dict[str, Any], model: str, fetch: bool = True) -> Optional[float]:
    """Price one request, never a session's summed tokens (see request_cost)."""
    rate = price_for(model, fetch)
    return None if rate is None else request_cost(tokens, rate)


def request_cost(tokens: Dict[str, Any], rate: Dict[str, float]) -> float:
    """tokens: input, output, cache_read, cache_5m, cache_1h (missing -> 0),
    and optional ``tier``: "fast" bills 2x, "priority"/"flex" use that tier's rates.

    Input buckets are disjoint; cache_1h is not counted again in cache_5m.
    Above ``long_context_threshold`` input tokens (cache included; output never
    selects the tier) the whole request uses the long-context rates, as
    Anthropic, Google and OpenAI bill it. A missing tier rate keeps its base rate.
    """
    t = {k: int(tokens.get(k) or 0) for k in ("input", "output", "cache_read", "cache_5m", "cache_1h")}
    threshold = rate.get("long_context_threshold")
    if threshold and t["input"] + t["cache_read"] + t["cache_5m"] + t["cache_1h"] > threshold:
        rate = {**rate, **{b: rate[b + "_long_context"] for b in _BUCKETS if b + "_long_context" in rate}}
    # tokens["tier"]: "fast" (Anthropic usage.speed) or an OpenAI service_tier.
    # ponytail: a service tier replaces the long-context rate rather than
    # stacking on it; LiteLLM's *_above_272k_tokens_priority rates are ignored.
    tier = tokens.get("tier")
    if tier in SERVICE_TIERS:
        rate = {**rate, **{b: rate[f"{b}_{tier}"] for b in _BUCKETS if f"{b}_{tier}" in rate}}
    multiplier = rate.get("fast_multiplier", FAST_MULTIPLIER) if tier == "fast" else 1.0
    return multiplier * (
        t["input"] * rate["input"]
        + t["output"] * rate["output"]
        + t["cache_read"] * rate["cache_read"]
        + t["cache_5m"] * rate["cache_write"]
        + t["cache_1h"] * rate.get("cache_1h", rate["input"] * CACHE_1H_INPUT_MULTIPLIER)
    ) / 1_000_000


def fmt_usd(value: Optional[float]) -> str:
    if value is None:
        return "—"
    if value < 0.01:
        return "<$0.01"
    return f"${value:,.2f}"


if __name__ == "__main__":  # detached refresh, see _refresh_in_background
    _table(fetch=True)
