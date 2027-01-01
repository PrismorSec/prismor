import json
import time
from pathlib import Path

import pytest

from prismor.runtime import memory_guard as mg


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    w = tmp_path / "ws"
    w.mkdir()
    return w


def _drift(ws, f):
    return mg.verify_memory_files([{"path": str(f)}], ws)


def test_human_edit_auto_trusts_agent_edit_does_not(ws):
    f = ws / "CLAUDE.md"
    f.write_text("v1")
    assert _drift(ws, f) == []  # TOFU, starts the ledger
    time.sleep(0.05)
    f.write_text("v2")  # human edit
    assert _drift(ws, f) == []
    time.sleep(0.05)
    mg.record_agent_write([str(f)])
    f.write_text("v3")  # agent edit
    assert _drift(ws, f)


def test_shell_mention_blocks_auto_trust(ws):
    f = ws / "AGENTS.md"
    f.write_text("v1")
    _drift(ws, f)
    time.sleep(0.05)
    mg.record_agent_write([], "echo hi >> AGENTS.md")
    f.write_text("v2")
    assert _drift(ws, f)


def test_signed_mode_never_auto_trusts(ws):
    f = ws / "CLAUDE.md"
    f.write_text("v1")
    _drift(ws, f)
    store = mg.load_trust_store(ws)
    store["files"][str(f.resolve())]["mode"] = "signed"
    mg._save_trust_store(store, ws)
    time.sleep(0.05)
    f.write_text("v2")
    assert _drift(ws, f)


def test_baseline_older_than_ledger_never_auto_trusts(ws):
    f = ws / "CLAUDE.md"
    f.write_text("v1")
    _drift(ws, f)
    mg._ledger_path().unlink()  # as if upgraded: baseline predates tracking
    time.sleep(0.05)
    f.write_text("v2")
    assert _drift(ws, f)


def test_only_instruction_files_are_recorded(ws):
    mg.record_agent_write(["/x/src/app.py"], "ls -la")
    assert not mg._ledger_path().exists()
    mg.record_agent_write(["/x/.cursor/rules/a.mdc"])
    assert list(json.loads(mg._ledger_path().read_text())["writes"]) == [str(Path("/x/.cursor/rules/a.mdc").resolve())]


def test_codex_patch_is_recorded_via_shared_dispatch(ws):
    from prismor.runtime.hooks import normalize_payload
    patch = "*** Begin Patch\n*** Update File: AGENTS.md\n@@\n-a\n+b\n*** End Patch\n"
    normalize_payload(agent="codex", workspace=ws, payload={
        "hook_event_name": "PreToolUse", "tool_name": "apply_patch",
        "tool_input": {"command": patch}, "session_id": "s"})
    assert json.loads(mg._ledger_path().read_text())["writes"]
