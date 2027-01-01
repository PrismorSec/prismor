"""Tests for the opt-in Session Denial Breaker (Prismor Issue #1021).

Covers:
  1. Policy schema, validation, defaults, export, and non-weakening layer merge.
  2. Counter thresholds (consecutive & cumulative total), action=block, privacy,
     symlink canonicalization, and 24h TTL pruning.
  3. Exclusions (disabled, observe, pause + floor preservation, rate_limit/MCP
     limits, no self-feeding, read-only/replay/non-PreToolUse, self-protection/
     floor without downgrade, unlock_window & benign_settings_edit undo).
  4. Multi-threaded concurrency atomicity and PR #1065 dual-hook / PermissionRequest dedup.
  5. Subagent tree_session sharing, session isolation, and PR #1234 approvals_local
     retry & hold-open resets.
  6. Inline-ask resets on PostToolUse, PostToolUseFailure, unrelated PostToolUse
     non-reset, Cursor/no-tool_use_id fallback, Antigravity stepIdx, and Cloak recloak.
  7. Enterprise await_step_up / enqueue_step_up approval reset, recheck, and
     denied/timeout/revoked_after_approval fail-closed behavior.
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pytest
import yaml

from prismor.runtime import approvals_local, pause, ratelimit, store, subagent_context, unlock
from prismor.runtime.cli import main as cli_main
from prismor.runtime.enterprise import approvals as ent_approvals
from prismor.runtime.enterprise import remote_policy, workspace_scope
from prismor.runtime.hooks import normalize_payload
from prismor.runtime.policy_engine import PolicyEngine, export_effective_policy, validate_policy
from prismor.runtime.runtime import _is_breaker_countable_denial, evaluate_tool_call


# ── Helpers ──────────────────────────────────────────────────────────────────


_UNSET = object()


def _write_policy(
    workspace: Path,
    *,
    denial_breaker: Any = _UNSET,
    extra_settings: Optional[Dict[str, Any]] = None,
    extra_rules: Optional[List[Dict[str, Any]]] = None,
    include_canary_rule: bool = True,
    canary_mode: str = "enforce",
    canary_action: str = "block",
) -> Path:
    path = workspace / ".prismor" / "policy.yaml"
    path.parent.mkdir(parents=True, exist_ok=True)
    settings: Dict[str, Any] = dict(extra_settings or {})
    if denial_breaker is not _UNSET:
        settings["denial_breaker"] = denial_breaker
    rules: List[Dict[str, Any]] = []
    if include_canary_rule:
        rules.append({
            "id": "deny-canary",
            "severity": "high",
            "category": "custom",
            "title": "Blocked canary command",
            "event_types": ["shell"],
            "fields": ["command"],
            "patterns": ["deny-canary"],
            "action": canary_action,
            "mode": canary_mode,
        })
    if extra_rules:
        rules.extend(extra_rules)
    doc: Dict[str, Any] = {"version": "1.0", "rules": rules}
    if settings:
        doc["settings"] = settings
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


def _shell_event(
    command: str,
    *,
    tool_use_id: Optional[str] = None,
    agent_event: str = "PreToolUse",
    agent: str = "claude",
    extra_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"tool_name": "Bash"}
    if tool_use_id is not None:
        meta["tool_use_id"] = tool_use_id
    if extra_meta:
        meta.update(extra_meta)
    return {
        "type": "shell",
        "agent": agent,
        "agent_event": agent_event,
        "command": command,
        "metadata": meta,
    }


def _eval(
    workspace: Path,
    command: str = "echo harmless",
    *,
    session_id: str = "sess-1",
    tool_use_id: Optional[str] = None,
    event: Optional[Dict[str, Any]] = None,
    **kwargs: Any,
):
    ev = event if event is not None else _shell_event(command, tool_use_id=tool_use_id)
    return evaluate_tool_call(
        event=ev,
        workspace=workspace,
        agent=kwargs.pop("agent", "claude"),
        session_id=session_id,
        persist=kwargs.pop("persist", False),
        record=kwargs.pop("record", True),
        register_agent=False,
        flush_at_exit=False,
        **kwargs,
    )


def _dispatch(
    ws: Path,
    home: Path,
    agent: str,
    payload: Dict[str, Any],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    *,
    mode: str = "enforce",
    pin_workspace: bool = True,
) -> Tuple[int, str, str]:
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    argv = ["hook-dispatch", "--agent", agent, "--mode", mode]
    if pin_workspace:
        argv.extend(["--workspace", str(ws)])
    try:
        rc = cli_main(argv)
        out = capsys.readouterr()
        return (0 if rc is None else int(rc)), out.out, out.err
    except SystemExit as exc:
        out = capsys.readouterr()
        code = exc.code if isinstance(exc.code, int) else 1
        return code, out.out, out.err


def _breaker_tables() -> set:
    db_path = store.existing_db_path()
    if db_path is None:
        return set()
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name IN ('denial_breaker_state', 'denial_breaker_calls')"
        ).fetchall()
    return {r[0] for r in rows}


def _breaker_state(workspace: Path, session_scope: str) -> Dict[str, Any]:
    return ratelimit.check_or_clear_streak(workspace, session_scope, read_only=True)


# ── 6.1 Policy Schema, Validation & Multi-Layer Merge ────────────────────────


def test_policy_schema_denial_breaker_valid_and_invalid():
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = Path(__file__).parents[1] / "prismor" / "runtime" / "policy_schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))

    db_schema = schema["properties"]["settings"]["properties"]["denial_breaker"]
    assert db_schema["type"] == "object"
    assert db_schema["additionalProperties"] is False
    assert db_schema["properties"]["enabled"]["default"] is False
    assert db_schema["properties"]["consecutive"]["minimum"] == 1
    assert db_schema["properties"]["consecutive"]["default"] == 3
    assert db_schema["properties"]["total"]["minimum"] == 1
    assert db_schema["properties"]["total"]["default"] == 20
    assert db_schema["properties"]["action"]["enum"] == ["step_up", "block"]
    assert db_schema["properties"]["action"]["default"] == "step_up"

    for valid in (
        {},
        {"enabled": True},
        {"enabled": False, "consecutive": 5, "total": 50, "action": "block"},
        {"enabled": True, "consecutive": 1, "total": 1, "action": "step_up"},
    ):
        jsonschema.validate({"version": "1.0", "rules": [], "settings": {"denial_breaker": valid}}, schema)

    for invalid in (
        None,
        [],
        {"enabled": "true"},
        {"enabled": 1},
        {"consecutive": 0},
        {"consecutive": -1},
        {"consecutive": True},
        {"consecutive": 1.5},
        {"total": 0},
        {"total": False},
        {"action": "warn"},
        {"unknown_key": 1},
    ):
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate({"version": "1.0", "rules": [], "settings": {"denial_breaker": invalid}}, schema)


@pytest.mark.parametrize(
    "cfg",
    [
        {},
        {"enabled": True},
        {"enabled": False, "consecutive": 5, "total": 50, "action": "block"},
    ],
)
def test_validate_denial_breaker_valid(tmp_path: Path, cfg: Dict[str, Any]):
    assert ratelimit.validate_denial_breaker(cfg) == []
    path = _write_policy(tmp_path, denial_breaker=cfg)
    assert validate_policy(path) == []


@pytest.mark.parametrize(
    "bad",
    [
        None,
        [],
        {"enabled": "true"},
        {"enabled": 1},
        {"consecutive": 0},
        {"consecutive": -1},
        {"consecutive": True},
        {"consecutive": 1.5},
        {"total": 0},
        {"total": False},
        {"action": "warn"},
        {"unknown_key": 1},
    ],
)
def test_validate_denial_breaker_invalid(tmp_path: Path, bad: Any):
    assert ratelimit.validate_denial_breaker(bad)
    path = _write_policy(tmp_path, denial_breaker=bad)
    errors = validate_policy(path)
    assert any("denial_breaker" in err for err in errors)


def test_partial_override_fills_defaults_and_exports(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True})
    engine = PolicyEngine(workspace=tmp_path)
    expected = {"enabled": True, "consecutive": 3, "total": 20, "action": "step_up"}
    assert engine.denial_breaker == expected
    assert engine.denial_breaker_source == "project"
    assert engine.denial_breaker_error is None
    assert export_effective_policy(engine)["settings"]["denial_breaker"] == expected


def test_remote_policy_resets_over_defaults_and_ignores_looser_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    _write_policy(
        tmp_path,
        denial_breaker={"enabled": False, "consecutive": 999, "total": 9999, "action": "step_up"},
    )
    monkeypatch.setattr(workspace_scope, "is_managed", lambda w: True)
    monkeypatch.setattr(remote_policy, "check_and_refresh", lambda: False)
    monkeypatch.setattr(remote_policy, "verify_and_load", lambda: {
        "settings": {"denial_breaker": {"enabled": True}},
        "rules": [],
    })
    engine = PolicyEngine(workspace=tmp_path)
    assert engine.denial_breaker == {
        "enabled": True,
        "consecutive": 3,
        "total": 20,
        "action": "step_up",
    }
    assert engine.denial_breaker_source == "remote"
    assert engine.denial_breaker_error is None


def test_project_layer_cannot_weaken_user_layer_but_can_tighten(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    ws = tmp_path / "repo"

    # Case 1: user enables with block; project tries to disable & loosen -> ignored
    (home / "policy.yaml").write_text(
        yaml.safe_dump({
            "version": "1.0",
            "settings": {
                "denial_breaker": {
                    "enabled": True,
                    "consecutive": 3,
                    "total": 20,
                    "action": "block",
                },
            },
            "rules": [],
        }),
        encoding="utf-8",
    )
    _write_policy(
        ws,
        denial_breaker={"enabled": False, "consecutive": 100, "total": 500, "action": "step_up"},
    )
    engine = PolicyEngine(workspace=ws)
    assert engine.denial_breaker == {
        "enabled": True,
        "consecutive": 3,
        "total": 20,
        "action": "block",
    }

    # Case 2: user enables with step_up 5/30; project tightens to block 2/10 -> allowed
    (home / "policy.yaml").write_text(
        yaml.safe_dump({
            "version": "1.0",
            "settings": {
                "denial_breaker": {
                    "enabled": True,
                    "consecutive": 5,
                    "total": 30,
                    "action": "step_up",
                },
            },
            "rules": [],
        }),
        encoding="utf-8",
    )
    _write_policy(ws, denial_breaker={"consecutive": 2, "total": 10, "action": "block"})
    engine_tight = PolicyEngine(workspace=ws)
    assert engine_tight.denial_breaker == {
        "enabled": True,
        "consecutive": 2,
        "total": 10,
        "action": "block",
    }


def test_invalid_project_denial_breaker_preserves_last_good_and_does_not_weaken(tmp_path: Path):
    path = _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})
    good = PolicyEngine(workspace=tmp_path)
    assert good.denial_breaker == {"enabled": True, "consecutive": 2, "total": 10, "action": "step_up"}

    # Corrupt project denial_breaker -> must fall back to last-good without crashing
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    raw["settings"]["denial_breaker"] = {"consecutive": 0}
    path.write_text(yaml.safe_dump(raw), encoding="utf-8")

    fallback = PolicyEngine(workspace=tmp_path)
    assert fallback.project_policy_fallback
    assert fallback.denial_breaker == {"enabled": True, "consecutive": 2, "total": 10, "action": "step_up"}


def test_invalid_remote_denial_breaker_does_not_weaken_project_layer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 8})
    monkeypatch.setattr(workspace_scope, "is_managed", lambda w: True)
    monkeypatch.setattr(remote_policy, "check_and_refresh", lambda: False)
    monkeypatch.setattr(remote_policy, "verify_and_load", lambda: {
        "settings": {"denial_breaker": {"consecutive": False}},
        "rules": [],
    })
    engine = PolicyEngine(workspace=tmp_path)
    assert engine.denial_breaker_error is not None
    assert engine.denial_breaker == {"enabled": True, "consecutive": 2, "total": 8, "action": "step_up"}


# ── 6.2 Counter Thresholds & Core State Machine ──────────────────────────────


@pytest.mark.parametrize("breaker_cfg", [_UNSET, {"enabled": False}])
def test_disabled_by_default_zero_side_effects(tmp_path: Path, breaker_cfg: Any):
    _write_policy(tmp_path, denial_breaker=breaker_cfg)
    for i in range(5):
        dec = _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"c-{i}")
        assert not dec.allow
        assert dec.blocking["ruleId"] == "deny-canary"
    benign = _eval(tmp_path, "echo harmless", tool_use_id="c-ok")
    assert benign.allow
    assert _breaker_tables() == set()


def test_consecutive_threshold_trips_on_next_call_without_downgrading_nth(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True})

    # Denials 1, 2, 3 all keep their original hard block (never downgraded to step_up)
    for i in range(1, 4):
        dec = _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"d-{i}")
        assert not dec.allow
        assert dec.blocking["ruleId"] == "deny-canary"
        assert dec.blocking["action"] == "block"

    # 4th call (benign) is intercepted by denial-breaker
    fourth = _eval(tmp_path, "echo harmless", tool_use_id="d-4")
    assert not fourth.allow
    blk = fourth.blocking
    assert blk["ruleId"] == "denial-breaker"
    assert blk["action"] == "step_up"
    assert blk["category"] == "agent-control"
    assert blk["mode"] == "enforce"
    assert "(3 consecutive, 3 total)" in blk["title"]
    assert "deny-canary" in blk["evidence"]


def test_allowed_call_resets_consecutive_while_preserving_total(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    # 2 denials -> 1 allowed call resets consecutive to 0, keeps total=2
    for i in range(2):
        assert not _eval(tmp_path, f"echo deny-canary a{i}", tool_use_id=f"a-{i}").allow
    assert _eval(tmp_path, "echo harmless", tool_use_id="ok-1").allow
    st = _breaker_state(tmp_path, "sess-1")
    assert st["consecutive"] == 0
    assert st["total"] == 2
    assert st["tripped"] is False

    # 2 more denials -> still not tripped (consecutive=2, total=4)
    for i in range(2):
        assert not _eval(tmp_path, f"echo deny-canary b{i}", tool_use_id=f"b-{i}").allow
    assert _breaker_state(tmp_path, "sess-1")["tripped"] is False

    # 3rd consecutive denial -> trips; next benign call gets denial-breaker (3, 5)
    assert not _eval(tmp_path, "echo deny-canary b2", tool_use_id="b-2").allow
    tripped = _eval(tmp_path, "echo harmless", tool_use_id="ok-2")
    assert not tripped.allow
    assert tripped.blocking["ruleId"] == "denial-breaker"
    assert "(3 consecutive, 5 total)" in tripped.blocking["title"]


def test_cumulative_total_threshold_trips_without_consecutive_streak(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    # Alternate 1 denial + 1 allowed call so consecutive never exceeds 1
    for i in range(1, 20):
        assert not _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"deny-{i}").allow
        assert _eval(tmp_path, f"echo ok {i}", tool_use_id=f"ok-{i}").allow

    # 20th denial trips via total threshold; keeps original block on call #20
    twentieth = _eval(tmp_path, "echo deny-canary 20", tool_use_id="deny-20")
    assert not twentieth.allow
    assert twentieth.blocking["ruleId"] == "deny-canary"

    # Next benign call is tripped by denial-breaker
    after = _eval(tmp_path, "echo ok 20", tool_use_id="ok-20")
    assert not after.allow
    assert after.blocking["ruleId"] == "denial-breaker"
    assert "(1 consecutive, 20 total)" in after.blocking["title"]


def test_action_block_emits_hard_block_and_writes_no_held_row(tmp_path: Path):
    _write_policy(
        tmp_path,
        denial_breaker={"enabled": True, "consecutive": 2, "total": 10, "action": "block"},
    )
    for i in range(2):
        assert not _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"b-{i}").allow

    blocked = _eval(tmp_path, "echo harmless", tool_use_id="b-after")
    assert not blocked.allow
    assert blocked.blocking["ruleId"] == "denial-breaker"
    assert blocked.blocking["action"] == "block"
    assert blocked.on_approved is None

    with sqlite3.connect(store.existing_db_path()) as conn:
        held_count = conn.execute(
            "SELECT COUNT(*) FROM denial_breaker_calls WHERE kind='held'"
        ).fetchone()[0]
    assert held_count == 0


def test_long_session_below_thresholds_never_trips(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})
    deny_points = {5, 25, 50, 75, 95}
    for i in range(105):
        if i in deny_points:
            dec = _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"long-{i}")
            assert not dec.allow
            assert dec.blocking["ruleId"] == "deny-canary"
        else:
            dec = _eval(tmp_path, f"echo ok {i}", tool_use_id=f"long-{i}")
            assert dec.allow
    st = _breaker_state(tmp_path, "sess-1")
    assert st["consecutive"] == 0
    assert st["total"] == len(deny_points)
    assert st["tripped"] is False


def test_sqlite_privacy_and_ttl_pruning(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})
    secret_tok = "SECRET_CANARY_TOKEN_98765"
    secret_path = "/etc/private-vault-xyz/credentials"

    # Trigger 2 denials with secret-bearing arguments (both with and without tool_use_id)
    assert not _eval(
        tmp_path, f"echo deny-canary {secret_tok} {secret_path}", tool_use_id=None,
    ).allow
    assert not _eval(
        tmp_path, f"echo deny-canary {secret_tok} two", tool_use_id="raw-secret-call-id",
    ).allow
    tripped = _eval(tmp_path, f"echo benign {secret_tok}", tool_use_id=None)
    assert tripped.blocking["ruleId"] == "denial-breaker"

    # Verify zero raw secrets/commands/paths/call_ids in SQLite
    with sqlite3.connect(store.existing_db_path()) as conn:
        state_rows = conn.execute("SELECT * FROM denial_breaker_state").fetchall()
        call_rows = conn.execute("SELECT * FROM denial_breaker_calls").fetchall()
    dumped = repr(state_rows) + repr(call_rows)
    assert secret_tok not in dumped
    assert secret_path not in dumped
    assert "raw-secret-call-id" not in dumped
    assert "echo deny-canary" not in dumped

    # Verify 24h TTL pruning
    t0 = 1_700_000_000.0
    cfg = {"enabled": True, "consecutive": 2, "total": 10, "action": "step_up"}
    ratelimit.record_denial(tmp_path, "ttl-sess", "r1", cfg, call_key="k1", now=t0)
    ratelimit.record_denial(tmp_path, "ttl-sess", "r2", cfg, call_key="k2", now=t0 + 1)
    assert ratelimit.check_or_clear_streak(tmp_path, "ttl-sess", read_only=True, now=t0 + 100)["tripped"] is True

    # Past 24h -> read_only reports expired (not tripped), write prunes rows
    expired_ts = t0 + ratelimit.DENIAL_BREAKER_TTL_SECONDS + 10
    assert ratelimit.check_or_clear_streak(tmp_path, "ttl-sess", read_only=True, now=expired_ts)["tripped"] is False
    fresh = ratelimit.record_denial(tmp_path, "ttl-sess", "r3", cfg, call_key="k1", now=expired_ts)
    assert fresh["consecutive"] == 1
    assert fresh["total"] == 1
    assert fresh["tripped"] is False
    assert fresh["deduped"] is False


# ── 6.3 Exclusions & Non-Self-Feeding ────────────────────────────────────────


def test_observe_mode_does_not_count_or_trip(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 5})
    for i in range(5):
        dec = _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"obs-{i}", mode="observe")
        assert dec.allow
    assert _breaker_state(tmp_path, "sess-1")["total"] == 0
    assert _eval(tmp_path, "echo harmless", tool_use_id="obs-after", mode="enforce").allow


def test_pause_state_excludes_lifted_blocks_but_counts_floor_rules(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})
    pstate = {
        "schema": "prismor.runtime.pause.v1",
        "paused": True,
        "hard": False,
        "at": time.time(),
        "until": time.time() + 3600,
    }

    # 1. Normal rule lifted by pause -> does not count
    for i in range(4):
        _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"p-norm-{i}", pause_state=pstate)
    assert _breaker_state(tmp_path, "sess-1")["total"] == 0

    # 2. Floor / self-protection rule NOT lifted by pause -> still counts and keeps hard block
    for i in range(2):
        dec = _eval(tmp_path, "rm -rf /", tool_use_id=f"p-floor-{i}", pause_state=pstate)
        assert not dec.allow
        assert dec.blocking["ruleId"] != "denial-breaker"
        assert dec.blocking["action"] == "block"
        assert not pause.lifts_block(pstate, dec.blocking)

    st = _breaker_state(tmp_path, "sess-1")
    assert st["total"] == 2
    assert st["tripped"] is True

    # 3. While paused, benign call is NOT blocked by denial-breaker and does not clear streak
    during_pause = _eval(tmp_path, "echo harmless", tool_use_id="p-benign", pause_state=pstate)
    assert during_pause.allow
    assert _breaker_state(tmp_path, "sess-1")["tripped"] is True

    # 4. Once pause ends (pause_state=None), next benign call hits denial-breaker
    after_pause = _eval(tmp_path, "echo harmless", tool_use_id="p-resumed", pause_state=None)
    assert not after_pause.allow
    assert after_pause.blocking["ruleId"] == "denial-breaker"


def test_pause_counts_only_the_pinned_rule_on_a_mixed_call(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 1})
    # The canary matches first, but only the pinned finding survives the pause.
    pinned = {
        "ruleId": "remote-execution", "category": "agent-control", "floorRule": True,
        "mode": "enforce", "action": "block", "severity": "high",
    }
    decision = _eval(
        tmp_path, "echo deny-canary", tool_use_id="mixed",
        pause_state={"paused": True, "source": "local"}, extra_findings=[pinned],
    )
    assert decision.blocking["ruleId"] == "remote-execution"
    state = _breaker_state(tmp_path, "sess-1")
    assert state["total"] == 1
    assert state["last_rules"] == ["remote-execution"]
    assert state["tripped"] is True


def test_rate_limit_and_mcp_limit_denials_excluded(tmp_path: Path):
    # Unit-level check on _is_breaker_countable_denial
    assert not _is_breaker_countable_denial({"ruleId": "denial-breaker", "action": "step_up"})
    assert not _is_breaker_countable_denial({"ruleId": "rate-limit-exceeded", "category": "rate_limit"})
    assert not _is_breaker_countable_denial({"ruleId": "mcp-repeat-limit-exceeded", "rateLimit": {"retry_after": 10}})
    assert not _is_breaker_countable_denial({"ruleId": "mcp-session-tool-limit-exceeded", "category": "rate_limit"})

    # Integration: 3 rate-limit denials must not trip denial-breaker (consecutive=2)
    _write_policy(
        tmp_path,
        denial_breaker={"enabled": True, "consecutive": 2, "total": 5},
        extra_settings={"rate_limit": {"requests_per_minute": 1, "max_burst": 0}},
        extra_rules=[
            {"id": "rate-limit-exceeded", "mode": "enforce"},
            {"id": "rate-limit-unavailable", "mode": "enforce"},
        ],
    )
    assert _eval(tmp_path, "echo one", tool_use_id="rl-1").allow
    for i in range(3):
        dec = _eval(tmp_path, f"echo {i}", tool_use_id=f"rl-deny-{i}")
        assert not dec.allow
        assert dec.blocking["ruleId"] == "rate-limit-exceeded"

    st = _breaker_state(tmp_path, "sess-1")
    assert st["consecutive"] == 0
    assert st["total"] == 0
    assert st["tripped"] is False


def test_denial_breaker_does_not_self_feed(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})
    for i in range(2):
        assert not _eval(tmp_path, f"echo deny-canary {i}", tool_use_id=f"sf-{i}").allow

    for i in range(5):
        dec = _eval(tmp_path, f"echo benign {i}", tool_use_id=f"sf-tripped-{i}")
        assert not dec.allow
        assert dec.blocking["ruleId"] == "denial-breaker"

    st = _breaker_state(tmp_path, "sess-1")
    assert st["consecutive"] == 2
    assert st["total"] == 2
    assert st["tripped"] is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"record": False},
        {"rate_accounting": False},
        {"event": {"type": "shell", "agent_event": "PreCheck", "command": "echo deny-canary"}},
        {"event": {"type": "prompt", "agent_event": "UserPromptSubmit", "prompt": "deny-canary"}},
        {"event": {"type": "memory", "agent_event": "PreToolUse", "content": "deny-canary"}},
        {"event": {"type": "skill_manifest", "agent_event": "PreToolUse", "content": "deny-canary"}},
        {"event": {"type": "shell", "agent_event": "PostToolUse", "command": "echo deny-canary"}},
    ],
)
def test_readonly_replay_and_non_pre_tool_events_excluded(tmp_path: Path, kwargs: Dict[str, Any]):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 1, "total": 1})
    for _ in range(3):
        _eval(tmp_path, "echo deny-canary", **kwargs)
    assert _breaker_tables() == set()
    assert _breaker_state(tmp_path, "sess-1")["total"] == 0


def test_self_protection_and_floor_denials_count_without_downgrade(tmp_path: Path):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})
    for i in range(3):
        dec = _eval(tmp_path, "rm -rf /", tool_use_id=f"floor-{i}")
        assert not dec.allow
        assert dec.blocking["ruleId"] != "denial-breaker"
        assert dec.blocking["action"] == "block"

    fourth = _eval(tmp_path, "echo harmless", tool_use_id="floor-after")
    assert not fourth.allow
    assert fourth.blocking["ruleId"] == "denial-breaker"
    assert fourth.blocking["action"] == "step_up"


def test_undo_denial_untrips_and_hook_dispatch_lifts_unlock_and_benign_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    # 1. Unit-level undo_denial un-trips the 3rd denial and is idempotent
    cfg = {"enabled": True, "consecutive": 3, "total": 20, "action": "step_up"}
    for i in range(3):
        ratelimit.record_denial(ws, "u-sess", f"r{i}", cfg, call_key=f"k{i}")
    assert _breaker_state(ws, "u-sess")["tripped"] is True
    assert ratelimit.undo_denial(ws, "u-sess", "k2", cfg=cfg) is True
    st = _breaker_state(ws, "u-sess")
    assert st["consecutive"] == 2
    assert st["total"] == 2
    assert st["tripped"] is False
    assert st["last_rules"] == ["r0", "r1"]
    assert ratelimit.undo_denial(ws, "u-sess", "k2", cfg=cfg) is False  # idempotent

    # 2. End-to-end hook_dispatch: unlock window lifts 3rd denial (self-edit) -> does not trip
    for i in range(2):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "unlock-sess",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"u-d-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    # Open unlock window for self-edit of .prismor/policy.yaml
    monkeypatch.setattr(unlock, "is_open", lambda _w=None: True)
    monkeypatch.setattr(unlock, "remaining_seconds", lambda _w=None: 120)
    rc_u, out_u, _ = _dispatch(ws, home, "claude", {
        "session_id": "unlock-sess",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "u-self-edit",
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(ws / ".prismor" / "policy.yaml"),
            "content": "version: '1.0'\n",
        },
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_u == 0
    assert "deny" not in out_u
    assert _breaker_state(ws, "unlock-sess")["tripped"] is False
    assert _breaker_state(ws, "unlock-sess")["total"] == 2

    # 3. End-to-end hook_dispatch: benign .claude/settings.json edit does not count
    claude_dir = ws / ".claude"
    claude_dir.mkdir(parents=True, exist_ok=True)
    settings_file = claude_dir / "settings.json"
    settings_file.write_text(json.dumps({"model": "sonnet", "hooks": {}}, indent=2), encoding="utf-8")

    for i in range(2):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "benign-sess",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"ben-d-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    rc_b, out_b, _ = _dispatch(ws, home, "claude", {
        "session_id": "benign-sess",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "ben-settings-edit",
        "tool_name": "Write",
        "tool_input": {
            "file_path": str(settings_file),
            "content": json.dumps({"model": "opus", "hooks": {}}, indent=2),
        },
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_b == 0
    assert "deny" not in out_b
    assert _breaker_state(ws, "benign-sess")["tripped"] is False
    assert _breaker_state(ws, "benign-sess")["total"] == 2


# ── 6.4 Concurrency & Dual-Hook Dedup (PR #1065) ─────────────────────────────


def test_multithreaded_concurrent_record_denial_atomic(tmp_path: Path):
    cfg = {"enabled": True, "consecutive": 50, "total": 100, "action": "step_up"}
    # Pre-initialize schema so threads race on transactions cleanly
    ratelimit.record_denial(tmp_path, "seed", "seed-rule", cfg, call_key="seed")

    def worker(idx: int) -> Dict[str, Any]:
        return ratelimit.record_denial(
            tmp_path, "conc-sess", f"rule-{idx}", cfg, call_key=f"call-{idx}",
        )

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(worker, range(10)))

    assert all(r["error"] is None for r in results)
    assert all(r["deduped"] is False for r in results)
    st = _breaker_state(tmp_path, "conc-sess")
    assert st["total"] == 10
    assert st["consecutive"] == 10


def test_dual_hook_and_permission_request_dedup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    # 1. Same tool_use_id across PreToolUse + PermissionRequest counts once
    pre_ev = _shell_event("echo deny-canary 1", tool_use_id="same-id-1", agent_event="PreToolUse")
    perm_ev = _shell_event("echo deny-canary 1", tool_use_id="same-id-1", agent_event="PermissionRequest")
    assert not _eval(ws, event=pre_ev, session_id="dedup-1").allow
    assert not _eval(ws, event=perm_ev, session_id="dedup-1").allow
    st = _breaker_state(ws, "dedup-1")
    assert st["consecutive"] == 1
    assert st["total"] == 1

    # 2. Without tool_use_id, identical (tool_name, tool_input) counts once
    noid_a = _shell_event("echo deny-canary noid", tool_use_id=None)
    noid_b = _shell_event("echo deny-canary noid", tool_use_id=None)
    assert not _eval(ws, event=noid_a, session_id="dedup-1").allow
    assert not _eval(ws, event=noid_b, session_id="dedup-1").allow
    st2 = _breaker_state(ws, "dedup-1")
    assert st2["consecutive"] == 2
    assert st2["total"] == 2

    # 3. 3rd distinct denial trips; sibling hook (record=False, rate_accounting=True)
    #    still observes tripped=True read-only and returns denial-breaker
    assert not _eval(ws, "echo deny-canary 3", tool_use_id="same-id-3", session_id="dedup-1").allow
    sibling = _eval(ws, "echo harmless", tool_use_id="benign-sibling", session_id="dedup-1", record=False)
    assert not sibling.allow
    assert sibling.blocking["ruleId"] == "denial-breaker"

    # 4. Dual global+project hook-dispatch on the same call counts once
    payload = {
        "session_id": "dual-hook-sess",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "dual-1",
        "tool_name": "Bash",
        "tool_input": {"command": "echo deny-canary dual"},
        "cwd": str(ws),
    }
    rc_g, _, _ = _dispatch(ws, home, "claude", payload, monkeypatch, capsys, pin_workspace=False)
    rc_p, _, _ = _dispatch(ws, home, "claude", payload, monkeypatch, capsys, pin_workspace=True)
    assert rc_g == 2 and rc_p == 2
    assert _breaker_state(ws, "dual-hook-sess")["total"] == 1


# ── 6.5 Subagent tree_session Sharing & Session Isolation (PR #1234) ─────────


def test_subagent_tree_session_sharing_and_session_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    # 1. Hook dispatch: 2 parent denials + 1 subagent denial (same session_id, agent_id set)
    for i in range(2):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "tree-1",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"par-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary par {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    rc_sub, _, _ = _dispatch(ws, home, "claude", {
        "session_id": "tree-1",
        "agent_id": "worker-sub-1",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "sub-3",
        "tool_name": "Bash",
        "tool_input": {"command": "echo deny-canary sub"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_sub == 2

    # Next benign call from parent -> inline ask; from subagent -> deny with approve cmd
    rc_p4, out_p4, _ = _dispatch(ws, home, "claude", {
        "session_id": "tree-1",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "par-4",
        "tool_name": "Bash",
        "tool_input": {"command": "echo ok parent"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_p4 == 0
    assert json.loads(out_p4.strip())["hookSpecificOutput"]["permissionDecision"] == "ask"

    rc_s4, out_s4, _ = _dispatch(ws, home, "claude", {
        "session_id": "tree-1",
        "agent_id": "worker-sub-1",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "sub-4",
        "tool_name": "Bash",
        "tool_input": {"command": "echo ok sub"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_s4 == 0
    hso_s4 = json.loads(out_s4.strip())["hookSpecificOutput"]
    assert hso_s4["permissionDecision"] == "deny"
    assert "prismor approvals approve " in hso_s4["permissionDecisionReason"]

    # 2. Unrelated session is completely isolated
    rc_other, out_other, _ = _dispatch(ws, home, "claude", {
        "session_id": "other-unrelated-session",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "other-1",
        "tool_name": "Bash",
        "tool_input": {"command": "echo ok other"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_other == 0
    assert out_other.strip() == ""

    # 3. SDK subagent_context.running(): parent 2 denials + child (different session_id) 1 denial
    for i in range(2):
        assert not _eval(ws, f"echo deny-canary sdk {i}", session_id="sdk-parent", tool_use_id=f"sp-{i}").allow
    with subagent_context.running("parent-agent", "call-spawn-1"):
        sub_ev = _shell_event(
            "echo deny-canary sdk child",
            tool_use_id="sc-3",
            extra_meta={"subagent_id": "parent-agent:call-spawn-1"},
        )
        assert not _eval(ws, event=sub_ev, session_id="sdk-child").allow
        child_next = _eval(
            ws,
            event=_shell_event(
                "echo benign child",
                tool_use_id="sc-4",
                extra_meta={"subagent_id": "parent-agent:call-spawn-1"},
            ),
            session_id="sdk-child",
        )
        assert not child_next.allow
        assert child_next.blocking["ruleId"] == "denial-breaker"
    parent_next = _eval(ws, "echo benign parent", session_id="sdk-parent", tool_use_id="sp-4")
    assert not parent_next.allow
    assert parent_next.blocking["ruleId"] == "denial-breaker"


def test_subagent_step_up_approvals_local_retry_and_hold_open_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})

    # Trip breaker via 2 denials
    for i in range(2):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "sub-reset-1",
            "agent_id": "sub-a",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"sr-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    sub_benign = {
        "session_id": "sub-reset-1",
        "agent_id": "sub-a",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "sr-benign-1",
        "tool_name": "Bash",
        "tool_input": {"command": "echo harmless"},
        "cwd": str(ws),
    }

    # 1. Subagent hits denial-breaker -> pending local approval; human DENIES -> stays tripped
    rc1, out1, _ = _dispatch(ws, home, "claude", sub_benign, monkeypatch, capsys)
    assert rc1 == 0
    hso1 = json.loads(out1.strip())["hookSpecificOutput"]
    assert hso1["permissionDecision"] == "deny"
    assert "prismor approvals approve " in hso1["permissionDecisionReason"]
    pending = [
        r for r in approvals_local.list_requests()
        if r["status"] == "pending" and r.get("rule") == "denial-breaker"
    ]
    assert len(pending) == 1
    approvals_local.decide(pending[0]["id"], approve=False)
    assert _breaker_state(ws, "sub-reset-1")["tripped"] is True

    # 2. Subagent tries again -> fresh pending request; human APPROVES -> retry runs & resets breaker
    sub_benign_2 = {**sub_benign, "tool_use_id": "sr-benign-2"}
    rc2, out2, _ = _dispatch(ws, home, "claude", sub_benign_2, monkeypatch, capsys)
    assert rc2 == 0
    assert json.loads(out2.strip())["hookSpecificOutput"]["permissionDecision"] == "deny"
    pending2 = [
        r for r in approvals_local.list_requests()
        if r["status"] == "pending" and r.get("rule") == "denial-breaker"
    ]
    assert len(pending2) == 1
    approvals_local.decide(pending2[0]["id"], approve=True)

    sub_benign_retry = {**sub_benign, "tool_use_id": "sr-benign-3"}
    rc3, out3, _ = _dispatch(ws, home, "claude", sub_benign_retry, monkeypatch, capsys)
    assert rc3 == 0
    assert "deny" not in out3
    st = _breaker_state(ws, "sub-reset-1")
    assert st["consecutive"] == 0
    assert st["total"] == 0
    assert st["tripped"] is False

    # 3. Subsequent DIFFERENT call passes cleanly without needing another approval
    rc4, out4, _ = _dispatch(ws, home, "claude", {
        "session_id": "sub-reset-1",
        "agent_id": "sub-a",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "sr-benign-diff",
        "tool_name": "Bash",
        "tool_input": {"command": "echo completely different"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc4 == 0
    assert out4.strip() == ""

    # 4. Hold-open mode (PRISMOR_SUBAGENT_APPROVAL_WAIT): background approval resets breaker
    for i in range(2):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "sub-hold-1",
            "agent_id": "sub-h",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"sh-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary hold {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    hold_payload = {
        "session_id": "sub-hold-1",
        "agent_id": "sub-h",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "sh-benign",
        "tool_name": "Bash",
        "tool_input": {"command": "echo hold-open benign"},
        "cwd": str(ws),
    }

    def _approve_in_bg() -> None:
        for _ in range(60):
            reqs = [
                r for r in approvals_local.list_requests()
                if r.get("status") == "pending"
                and r.get("session_id") == "sub-hold-1"
                and r.get("rule") == "denial-breaker"
            ]
            if reqs:
                approvals_local.decide(reqs[-1]["id"], approve=True)
                return
            time.sleep(0.05)

    th = threading.Thread(target=_approve_in_bg, daemon=True)
    th.start()
    repo_root = Path(__file__).resolve().parent.parent
    env = {
        **os.environ,
        "PRISMOR_HOME": str(home),
        "PRISMOR_APPROVAL_WAIT": "0",
        "PRISMOR_SUBAGENT_APPROVAL_WAIT": "5",
        "PYTHONPATH": str(repo_root),
    }
    proc = subprocess.run(
        [
            sys.executable, "-m", "prismor.runtime.cli", "hook-dispatch",
            "--agent", "claude", "--mode", "enforce", "--workspace", str(ws),
        ],
        input=json.dumps(hold_payload),
        text=True,
        capture_output=True,
        env=env,
        timeout=20,
    )
    th.join(timeout=5)
    assert proc.returncode == 0, proc.stderr
    assert "deny" not in proc.stdout
    assert "allowed once by human approval" in proc.stderr
    st_hold = _breaker_state(ws, "sub-hold-1")
    assert st_hold["consecutive"] == 0
    assert st_hold["total"] == 0
    assert st_hold["tripped"] is False


def test_local_approval_of_normal_rule_undoes_denial_count(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    # 1 denial on normal rule -> pending local approval created (consecutive=1, total=1)
    first_payload = {
        "session_id": "norm-appr",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "na-1",
        "tool_name": "Bash",
        "tool_input": {"command": "echo deny-canary once"},
        "cwd": str(ws),
    }
    rc1, _, _ = _dispatch(ws, home, "claude", first_payload, monkeypatch, capsys)
    assert rc1 == 2
    assert _breaker_state(ws, "norm-appr")["total"] == 1

    # Human approves the normal rule -> retry with new tool_use_id runs and undoes the retry's denial
    (req,) = [r for r in approvals_local.list_requests() if r["status"] == "pending"]
    approvals_local.decide(req["id"], approve=True)
    retry_payload = {**first_payload, "tool_use_id": "na-2"}
    rc2, _, _ = _dispatch(ws, home, "claude", retry_payload, monkeypatch, capsys)
    assert rc2 == 0
    # Retry did NOT increment total to 2 (undo_denial rolled back na-2)
    assert _breaker_state(ws, "norm-appr")["total"] == 1


# ── 6.6 Inline-Ask Resets (PostToolUse & PostToolUseFailure) ─────────────────


def test_claude_inline_ask_post_tool_use_reset_and_unrelated_non_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    # 3 denials -> trips
    for i in range(1, 4):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "inline-1",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"call-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    # 4th benign call -> inline ask citing denial-breaker
    rc4, out4, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-1",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "call-4",
        "tool_name": "Bash",
        "tool_input": {"command": "echo harmless"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc4 == 0
    hso4 = json.loads(out4.strip())["hookSpecificOutput"]
    assert hso4["permissionDecision"] == "ask"
    assert "denial-breaker" in hso4["permissionDecisionReason"]

    # Unrelated concurrent PostToolUse (different tool_use_id) MUST NOT reset
    rc_unrel, _, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-1",
        "hook_event_name": "PostToolUse",
        "tool_use_id": "call-other",
        "tool_name": "Bash",
        "tool_input": {"command": "echo unrelated"},
        "tool_response": {"stdout": "unrelated"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_unrel == 0
    assert _breaker_state(ws, "inline-1")["tripped"] is True

    # Matching PostToolUse (call-4 with tool_response) resets both counters
    rc_post, _, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-1",
        "hook_event_name": "PostToolUse",
        "tool_use_id": "call-4",
        "tool_name": "Bash",
        "tool_input": {"command": "echo harmless"},
        "tool_response": {"stdout": "harmless\n", "exitCode": 0},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_post == 0
    st = _breaker_state(ws, "inline-1")
    assert st["consecutive"] == 0
    assert st["total"] == 0
    assert st["tripped"] is False

    # 5th benign call passes cleanly
    rc5, out5, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-1",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "call-5",
        "tool_name": "Bash",
        "tool_input": {"command": "echo after reset"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc5 == 0
    assert out5.strip() == ""


def test_claude_inline_ask_post_tool_use_failure_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 3, "total": 20})

    for i in range(1, 4):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "inline-fail",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"cf-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    rc4, out4, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-fail",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "cf-4",
        "tool_name": "Bash",
        "tool_input": {"command": "false"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc4 == 0
    assert json.loads(out4.strip())["hookSpecificOutput"]["permissionDecision"] == "ask"

    # Human approved inline, command exited non-zero -> PostToolUseFailure arrives
    rc_pf, _, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-fail",
        "hook_event_name": "PostToolUseFailure",
        "tool_use_id": "cf-4",
        "tool_name": "Bash",
        "tool_input": {"command": "false"},
        "error": "Command exited with status 1",
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc_pf == 0
    st = _breaker_state(ws, "inline-fail")
    assert st["consecutive"] == 0
    assert st["total"] == 0
    assert st["tripped"] is False

    # 5th benign call passes cleanly
    rc5, out5, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-fail",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "cf-5",
        "tool_name": "Bash",
        "tool_input": {"command": "echo recovered"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc5 == 0
    assert out5.strip() == ""


def test_claude_inline_ask_denied_without_post_stays_tripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})

    for i in range(2):
        rc, _, _ = _dispatch(ws, home, "claude", {
            "session_id": "inline-deny",
            "hook_event_name": "PreToolUse",
            "tool_use_id": f"id-{i}",
            "tool_name": "Bash",
            "tool_input": {"command": f"echo deny-canary {i}"},
            "cwd": str(ws),
        }, monkeypatch, capsys)
        assert rc == 2

    # 3rd call asks; human denies (so no PostToolUse / PostToolUseFailure arrives)
    rc3, out3, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-deny",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "id-3",
        "tool_name": "Bash",
        "tool_input": {"command": "echo benign 3"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc3 == 0
    assert json.loads(out3.strip())["hookSpecificOutput"]["permissionDecision"] == "ask"

    # 4th call is STILL intercepted by denial-breaker
    rc4, out4, _ = _dispatch(ws, home, "claude", {
        "session_id": "inline-deny",
        "hook_event_name": "PreToolUse",
        "tool_use_id": "id-4",
        "tool_name": "Bash",
        "tool_input": {"command": "echo benign 4"},
        "cwd": str(ws),
    }, monkeypatch, capsys)
    assert rc4 == 0
    hso4 = json.loads(out4.strip())["hookSpecificOutput"]
    assert hso4["permissionDecision"] == "ask"
    assert "denial-breaker" in hso4["permissionDecisionReason"]


def test_antigravity_only_matching_tool_result_resets_breaker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws, home = tmp_path / "repo", tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 1})
    _eval(ws, "echo deny-canary", session_id="root")
    event = _shell_event("echo ok", agent="antigravity", extra_meta={"raw": {"stepIdx": 42}})
    held = _eval(ws, event=event, agent="antigravity", session_id="root")
    assert held.blocking["ruleId"] == "denial-breaker"

    transcript = tmp_path / "transcript_full.jsonl"
    payload = {"conversationId": "child", "rootConversationId": "root",
               "hookEventName": "PostInvocation", "workspacePaths": [str(ws)],
               "transcriptPath": str(transcript)}
    for kind, step, expected in [("PLANNER_RESPONSE", 42, 1), ("GENERIC", 41, 1), ("GENERIC", 42, 0)]:
        with transcript.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps({"type": kind, "step_index": step, "content": kind}) + "\n")
        rc, out, err = _dispatch(ws, home, "antigravity", payload, monkeypatch, capsys)
        assert rc == 0 and json.loads(out) == {}, err
        assert _breaker_state(ws, "root")["total"] == expected


def test_cursor_no_tool_use_id_and_cloak_recloak_fallback_reset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
):
    ws = tmp_path / "repo"
    home = tmp_path / "home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    _write_policy(ws, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})

    # 1. Cursor beforeShellExecution (no tool_use_id) -> 2 denials -> 3rd asks -> afterShellExecution resets
    for i in range(2):
        rc, _, _ = _dispatch(ws, home, "cursor", {
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "cur-sess",
            "cwd": str(ws),
            "command": f"echo deny-canary {i}",
        }, monkeypatch, capsys)
        assert rc == 2

    rc3, out3, _ = _dispatch(ws, home, "cursor", {
        "hook_event_name": "beforeShellExecution",
        "conversation_id": "cur-sess",
        "cwd": str(ws),
        "command": "echo cursor benign",
    }, monkeypatch, capsys)
    assert rc3 == 0
    assert json.loads(out3.strip())["permission"] == "ask"

    # Unrelated afterShellExecution does NOT reset
    _dispatch(ws, home, "cursor", {
        "hook_event_name": "afterShellExecution",
        "conversation_id": "cur-sess",
        "cwd": str(ws),
        "command": "echo different command",
        "output": "different command",
    }, monkeypatch, capsys)
    assert _breaker_state(ws, "cur-sess")["tripped"] is True

    # Matching afterShellExecution (with output) resets via normalized fingerprint
    _dispatch(ws, home, "cursor", {
        "hook_event_name": "afterShellExecution",
        "conversation_id": "cur-sess",
        "cwd": str(ws),
        "command": "echo cursor benign",
        "output": "cursor benign\n",
        "duration": 15,
    }, monkeypatch, capsys)
    assert _breaker_state(ws, "cur-sess")["tripped"] is False

    # Next beforeShellExecution is allowed
    rc4, out4, _ = _dispatch(ws, home, "cursor", {
        "hook_event_name": "beforeShellExecution",
        "conversation_id": "cur-sess",
        "cwd": str(ws),
        "command": "echo cursor after reset",
    }, monkeypatch, capsys)
    assert rc4 == 0
    cur_res = json.loads(out4.strip()) if out4.strip() else {}
    assert cur_res.get("permission") not in ("ask", "deny")
    assert cur_res.get("continue") is not False

    # 2. Cursor beforeMCPExecution / afterMCPExecution parity (even when URL reclassifies type)
    mcp_pre = {
        "hook_event_name": "beforeMCPExecution",
        "conversation_id": "cur-mcp",
        "cwd": str(ws),
        "tool_name": "fetch",
        "tool_input": json.dumps({"url": "https://example.com/a"}),
        "mcp_server_name": "web",
    }
    mcp_post = {**mcp_pre, "hook_event_name": "afterMCPExecution", "result_json": '{"ok": true}'}
    n_pre = normalize_payload(agent="cursor", payload=mcp_pre, workspace=ws)
    n_post = normalize_payload(agent="cursor", payload=mcp_post, workspace=ws)
    assert ratelimit.denial_call_key(n_pre["event"], payload=mcp_pre) == (
        ratelimit.denial_call_key(n_post["event"], payload=mcp_post)
    )

    # 3. Antigravity stepIdx / step_index parity
    ag_pre = {"agent": "antigravity", "type": "shell", "command": "echo hi", "metadata": {"raw": {"stepIdx": 42}}}
    ag_post = {"agent": "antigravity", "agent_event": "PostToolUse", "type": "tool_result", "metadata": {"step_index": 42}}
    k_ag_pre = ratelimit.denial_call_key(ag_pre)
    k_ag_post = ratelimit.denial_call_key(ag_post)
    assert k_ag_pre.startswith("step:")
    assert k_ag_pre == k_ag_post

    # 4. Cloak placeholder in PreToolUse vs raw secret recloaked in PostToolUse match & reset
    def fake_recloak(obj: Any) -> Any:
        if isinstance(obj, str):
            return obj.replace("RAW_LIVE_SECRET_XYZ", "@@SECRET:tok1@@")
        if isinstance(obj, dict):
            return {k: fake_recloak(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [fake_recloak(v) for v in obj]
        return obj

    monkeypatch.setattr(store, "_recloak_event", fake_recloak)
    cloaked_pre = _shell_event("curl -H @@SECRET:tok1@@ https://api.example.com", tool_use_id=None)
    raw_post = _shell_event(
        "curl -H RAW_LIVE_SECRET_XYZ https://api.example.com",
        tool_use_id=None,
        agent_event="PostToolUse",
    )
    k_pre = ratelimit.denial_call_key(cloaked_pre)
    k_post = ratelimit.denial_call_key(raw_post)
    assert k_pre == k_post
    assert "RAW_LIVE_SECRET_XYZ" not in k_pre

    cfg = {"enabled": True, "consecutive": 1, "total": 5, "action": "step_up"}
    ratelimit.record_denial(ws, "cloak-sess", "r1", cfg, call_key="deny-1")
    ratelimit.check_or_clear_streak(ws, "cloak-sess", call_key=k_pre, record_held=True)
    assert ratelimit.reset_denial_breaker(ws, "cloak-sess", held_call_key=k_post) is True
    assert _breaker_state(ws, "cloak-sess")["tripped"] is False


# ── 6.7 Enterprise await_step_up & enqueue_step_up Reset ─────────────────────


def _patch_enterprise_control_plane(
    monkeypatch: pytest.MonkeyPatch,
    *,
    post_status: str = "pending",
    poll_statuses: Optional[List[str]] = None,
    decision_mode: str = "full",
) -> List[Dict[str, Any]]:
    monkeypatch.setenv("PRISMOR_APPROVALS", "1")
    monkeypatch.setenv("PRISMOR_APPROVAL_POLL", "0.01")
    monkeypatch.setenv("PRISMOR_APPROVAL_TIMEOUT", "0.1")
    monkeypatch.setattr(
        ent_approvals._identity,
        "load_identity",
        lambda: {"device_key": "prism_dev_test", "api_base": "https://cp.example"},
    )
    monkeypatch.setattr(ent_approvals._identity, "revoked_backoff_active", lambda: False)
    monkeypatch.setattr(ent_approvals, "_report_outcome", lambda *a, **k: None)
    monkeypatch.setattr(ent_approvals, "_audit_outcome", lambda *a, **k: None)

    posts: List[Dict[str, Any]] = []
    seq = list(poll_statuses or [])

    def fake_post(ident, body, timeout):
        posts.append(body)
        return {"id": "appr_breaker_1", "status": post_status, "decision_mode": decision_mode}

    def fake_status(ident, approval_id, timeout):
        st = seq.pop(0) if seq else "pending"
        return st, decision_mode

    monkeypatch.setattr(ent_approvals, "_post_request", fake_post)
    monkeypatch.setattr(ent_approvals, "_get_status_ex", fake_status)
    return posts


@pytest.mark.parametrize("immediate", [False, True])
def test_enterprise_await_step_up_approved_resets_breaker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, immediate: bool,
):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})
    for i in range(2):
        assert not _eval(tmp_path, f"echo deny-canary {i}", session_id="ent-ok", tool_use_id=f"e-{i}").allow

    dec = _eval(tmp_path, "echo harmless", session_id="ent-ok", tool_use_id="e-3")
    assert not dec.allow
    assert dec.blocking["ruleId"] == "denial-breaker"
    assert dec.blocking["action"] == "step_up"
    assert callable(dec.on_approved)
    assert "on_approved" not in dec.as_dict()  # in-process only; never on wire

    _patch_enterprise_control_plane(
        monkeypatch,
        post_status="approved" if immediate else "pending",
        poll_statuses=[] if immediate else ["pending", "approved"],
    )
    outcome = ent_approvals.await_step_up(dec, session_id="ent-ok", agent="langchain")
    assert outcome.approved is True
    assert outcome.status == "approved"

    # Breaker is reset and counts were not double-incremented during recheck
    st = _breaker_state(tmp_path, "ent-ok")
    assert st["consecutive"] == 0
    assert st["total"] == 0
    assert st["tripped"] is False

    # Next benign call passes cleanly
    after = _eval(tmp_path, "echo after org approval", session_id="ent-ok", tool_use_id="e-4")
    assert after.allow


def test_enterprise_await_step_up_denied_timeout_and_revoked_stay_tripped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2, "total": 10})
    for i in range(2):
        assert not _eval(tmp_path, f"echo deny-canary {i}", session_id="ent-fail", tool_use_id=f"ef-{i}").allow

    # 1. Control plane denies -> stays tripped
    dec_deny = _eval(tmp_path, "echo harmless", session_id="ent-fail", tool_use_id="ef-3")
    _patch_enterprise_control_plane(monkeypatch, poll_statuses=["denied"])
    out_deny = ent_approvals.await_step_up(dec_deny, session_id="ent-fail", agent="langchain")
    assert out_deny.approved is False
    assert _breaker_state(tmp_path, "ent-fail")["tripped"] is True

    # 2. Control plane times out -> stays tripped
    dec_to = _eval(tmp_path, "echo harmless", session_id="ent-fail", tool_use_id="ef-4")
    _patch_enterprise_control_plane(monkeypatch, poll_statuses=[])
    out_to = ent_approvals.await_step_up(dec_to, session_id="ent-fail", agent="langchain")
    assert out_to.approved is False
    assert out_to.status == "timeout"
    assert _breaker_state(tmp_path, "ent-fail")["tripped"] is True

    # 3. Policy tightens action: step_up -> block while waiting -> revoked_after_approval, stays tripped
    dec_rev = _eval(tmp_path, "echo harmless", session_id="ent-fail", tool_use_id="ef-5")
    _patch_enterprise_control_plane(monkeypatch, poll_statuses=["pending", "approved"])

    orig_status = ent_approvals._get_status_ex

    def tighten_then_approve(ident, approval_id, timeout):
        st, mode = orig_status(ident, approval_id, timeout)
        if st == "approved":
            _write_policy(
                tmp_path,
                denial_breaker={"enabled": True, "consecutive": 2, "total": 10, "action": "block"},
            )
        return st, mode

    monkeypatch.setattr(ent_approvals, "_get_status_ex", tighten_then_approve)
    out_rev = ent_approvals.await_step_up(dec_rev, session_id="ent-fail", agent="langchain")
    assert out_rev.approved is False
    assert out_rev.status == "revoked_after_approval"
    assert _breaker_state(tmp_path, "ent-fail")["tripped"] is True


def test_org_tool_denies_count_against_the_session_not_the_deny_scope(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
):
    _write_policy(tmp_path, denial_breaker={"enabled": True, "consecutive": 2})
    real_init = PolicyEngine.__init__

    def init(self, *a, **kw):
        real_init(self, *a, **kw)
        self.tool_denies = [{"id": "t1", "tool": "Bash", "action": "deny", "scope": "org"}]

    monkeypatch.setattr(PolicyEngine, "__init__", init)
    for i in range(2):
        assert _eval(tmp_path, session_id="sess-a", tool_use_id=f"t{i}").allow is False
    assert _breaker_state(tmp_path, "sess-a")["tripped"] is True
    assert _breaker_state(tmp_path, "org")["total"] == 0
