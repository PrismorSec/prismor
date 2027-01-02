"""Per-task proxy keys: expiry, budget, hot reload, the mint command, task tagging."""
from __future__ import annotations

import json
import stat
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prismor.runtime import proxy as proxy_mod  # noqa: E402
from prismor.runtime.proxy import (  # noqa: E402
    ProxyConfig, ProxyHandler, Screen, StreamScreen, TaskSubject, mint_task_key, parse_ttl,
)


def _cfg_file(tmp_path, keys):
    path = tmp_path / "proxy.json"
    path.write_text(json.dumps({"keys": keys}))
    return path


def _handler(cfg, key):
    h = ProxyHandler.__new__(ProxyHandler)
    h.config = cfg
    h.headers = {"x-api-key": key}
    h._key_meta = {}
    return h


def test_parse_ttl():
    assert parse_ttl("90") == 90 and parse_ttl("30m") == 1800 and parse_ttl("2h") == 7200
    assert parse_ttl("1d") == 86400
    for bad in ("0", "-5m", "soon"):
        with pytest.raises(ValueError):
            parse_ttl(bad)


def test_expired_and_unreadable_expiry_are_refused():
    cfg = ProxyConfig({"keys": {
        "live": {"expires": time.time() + 60},
        "old": {"expires": time.time() - 1},
        "iso": {"expires": "2001-01-01T00:00:00Z"},
        "junk": {"expires": "tomorrow-ish"},
        "forever": {"subject": "user:a"},
    }})
    assert cfg.resolve_key("live") is not None and cfg.resolve_key("forever") is not None
    assert cfg.denial("old", cfg.keys["old"]) == "Prismor key expired"
    assert cfg.resolve_key("iso") is None
    assert "unreadable" in cfg.denial("junk", cfg.keys["junk"])      # fails closed


def test_budget_stops_the_key_and_survives_a_restart(tmp_path):
    path = _cfg_file(tmp_path, {"k": {"max_usd": 1.0, "task": "t1"}})
    cfg = ProxyConfig.load(path)
    assert cfg.resolve_key("k") is not None
    cfg.charge("k", 0.6)
    assert cfg.resolve_key("k") is not None
    cfg.charge("k", 0.5)
    assert cfg.denial("k", cfg.keys["k"]) == "Prismor key budget spent"
    assert "k" not in (tmp_path / "proxy-spend.json").read_text()       # hashed, never the key
    assert ProxyConfig.load(path).resolve_key("k") is None               # a restart does not reset it


def test_minted_key_is_picked_up_by_a_running_proxy(tmp_path):
    path = _cfg_file(tmp_path, {"old": {"subject": "user:a"}})
    cfg = ProxyConfig.load(path)
    key, _ = mint_task_key(path, "t-42", "1h", 5)
    assert cfg.resolve_key(key) is None
    time.sleep(0.01)
    path.touch()
    cfg.refresh()
    assert cfg.resolve_key(key)["task"] == "t-42"


def test_mint_writes_a_private_entry_and_prunes_long_dead_keys(tmp_path):
    path = _cfg_file(tmp_path, {"dead": {"expires": time.time() - 2 * 86400},
                                "recent": {"expires": time.time() - 60}})
    key, entry = mint_task_key(path, "run-7", "2h", 10, upstream="openai")
    saved = json.loads(path.read_text())["keys"]
    assert key.startswith("psk_task_") and saved[key] == entry
    assert entry["subject"] == "task:run-7" and entry["max_usd"] == 10.0 and entry["upstream"] == "openai"
    assert 7100 < entry["expires"] - time.time() <= 7200
    assert "dead" not in saved and "recent" in saved
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(ValueError):
        mint_task_key(path, "bad task!", "1h")


def test_auth_returns_a_task_subject_and_the_right_refusals(tmp_path):
    cfg = ProxyConfig({"keys": {
        "ok": {"subject": "user:alice", "task": "t9", "upstream": "openai"},
        "dead": {"expires": 1},
        "poor": {"max_usd": 0.5},
    }})
    subject, upstream, err = _handler(cfg, "ok")._auth()
    assert (subject, upstream, err) == ("user:alice", "openai", None)
    assert isinstance(subject, TaskSubject) and subject.task == "t9"
    assert _handler(cfg, "dead")._auth()[2] == "Prismor key expired"
    cfg.charge("poor", 0.5)
    assert _handler(cfg, "poor")._auth()[2] == "Prismor key budget spent"
    assert _handler(cfg, "nope")._auth()[2] == "unknown or revoked Prismor key"


def test_task_lands_on_the_event_but_a_plain_subject_adds_nothing():
    fake = SimpleNamespace(session_id="s", workspace=Path("."), _cwd_of={}, _client_of={})
    tagged = TaskSubject("user:alice")
    tagged.task = "t9"
    assert Screen._base(fake, "PreToolUse", tagged)["metadata"]["task"] == "t9"
    meta = Screen._base(fake, "PreToolUse", "user:alice")["metadata"]
    assert "task" not in meta and meta["subject"] == "user:alice"


def test_turn_cost_reaches_the_charge_callback(monkeypatch):
    monkeypatch.setattr("prismor.runtime.token_usage.record_llm_usage", lambda **kw: 0.25)
    charged = []
    screen = SimpleNamespace(workspace=Path("."), session_id="s", agent_name="", hooked=set())
    proxy_mod._meter(screen, {"id": "m1", "usage": {"input_tokens": 1}}, "gpt-x", "", on_cost=charged.append)
    assert charged == [0.25]

    stream = StreamScreen.__new__(StreamScreen)
    stream.screen, stream.session_id, stream.model, stream.subject = screen, "s", "gpt-x", None
    stream._usage, stream._usage_id, stream.on_cost = {"input_tokens": 1}, "m2", charged.append
    stream.meter()
    assert charged == [0.25, 0.25]


def test_cli_mint_prints_the_key_and_works_after_config_flag(tmp_path, capsys):
    from prismor.runtime import cli
    cfg = tmp_path / "proxy.json"
    cfg.write_text(json.dumps({"keys": {}}))
    cli.main(["proxy", "--config", str(cfg), "mint", "--task", "t1", "--ttl", "1h", "--max-usd", "3"])
    key = capsys.readouterr().out.strip()
    assert key.startswith("psk_task_")
    assert json.loads(cfg.read_text())["keys"][key]["max_usd"] == 3.0
