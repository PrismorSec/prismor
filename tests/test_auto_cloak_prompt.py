"""Tests for universal auto-cloak, prompt stash soft-block, and transcript scrub."""
from __future__ import annotations

import io
import json
from pathlib import Path

from prismor.runtime.cloaking import runtime as cloak_rt, secrets_store


def _dummy_stripe_key() -> str:
    return "sk_" + "live_" + "51" + "AbCdEf1234567890" * 2


def _dummy_github_pat() -> str:
    return "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"


def test_auto_cloak_prompt_vaults_and_reuses_names(tmp_path: Path, monkeypatch):
    sdir = tmp_path / "secrets"
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(sdir))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    key = _dummy_stripe_key()
    names = cloak_rt.auto_cloak_prompt(f"Use this Stripe key: {key} to test billing")
    assert len(names) == 1
    assert names[0].startswith("auto_")
    assert (sdir / names[0]).read_text(encoding="utf-8") == key

    # Second paste of the same key reuses the existing name (no duplicate)
    names2 = cloak_rt.auto_cloak_prompt(f"Again: {key}")
    assert names2 == names

    # If the value was already registered under a human name, reuse that name
    pat = _dummy_github_pat()
    secrets_store.add_secret("MY_GH_TOKEN", pat)
    names3 = cloak_rt.auto_cloak_prompt(f"Push with {pat}")
    assert names3 == ["MY_GH_TOKEN"]


def test_auto_cloak_prompt_skips_allow_prefix_and_placeholders(tmp_path: Path, monkeypatch):
    sdir = tmp_path / "secrets"
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(sdir))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    key = _dummy_stripe_key()
    assert cloak_rt.auto_cloak_prompt(f"!!allow discussing {key}") == []
    assert cloak_rt.auto_cloak_prompt("Use @@SECRET:MY_STRIPE_KEY@@ please") == []
    assert not sdir.exists()


def test_scrub_transcript_file_replaces_raw_and_json_escaped(tmp_path: Path, monkeypatch):
    sdir = tmp_path / "secrets"
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(sdir))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    key = _dummy_stripe_key()
    names = cloak_rt.auto_cloak_prompt(f"key is {key}")
    transcript = tmp_path / "session.jsonl"
    transcript.write_text(
        json.dumps({"role": "user", "content": f"key is {key}"}) + "\n",
        encoding="utf-8",
    )
    transcript.chmod(0o600)

    changed = cloak_rt.scrub_transcript_file(transcript, names)
    assert changed is True
    text = transcript.read_text(encoding="utf-8")
    assert key not in text
    assert f"@@SECRET:{names[0]}@@" in text
    assert (transcript.stat().st_mode & 0o777) == 0o600


def test_resolve_transcript_path_finds_codex_rollout_when_omitted(tmp_path: Path, monkeypatch):
    codex_home = tmp_path / "codex_home"
    day_dir = codex_home / "sessions" / "2026" / "12" / "09"
    day_dir.mkdir(parents=True)
    sid = "019a1234-5678-7abc-def0-1234567890ab"
    rollout = day_dir / f"rollout-2026-12-09T06-30-00-{sid}.jsonl"
    rollout.write_text('{"role":"user","content":"hello"}\n', encoding="utf-8")
    monkeypatch.setenv("CODEX_HOME", str(codex_home))

    found = cloak_rt.resolve_transcript_path("codex", sid, None)
    assert found == rollout


def test_hook_dispatch_soft_blocks_and_reloads_stash_across_agents(tmp_path: Path, monkeypatch, capsys):
    from prismor.runtime.cli import main as cli_main

    sdir = tmp_path / "secrets"
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(sdir))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    orig_sched = cloak_rt.schedule_transcript_scrub
    monkeypatch.setattr(
        cloak_rt,
        "schedule_transcript_scrub",
        lambda tp, names, **kw: orig_sched(
            tp, names, agent=kw.get("agent", ""), session_id=kw.get("session_id", ""), spawn_background=False,
        ),
    )

    ws = tmp_path / "repo"
    ws.mkdir()
    key = _dummy_stripe_key()

    for idx, (agent, ev_name) in enumerate([
        ("claude", "UserPromptSubmit"),
        ("codex", "UserPromptSubmit"),
        ("gemini", "BeforeAgent"),
        ("qwen", "UserPromptSubmit"),
    ]):
        sid = f"sess-sb-{agent}-{idx}"
        transcript = tmp_path / f"{agent}.jsonl"
        transcript.write_text(
            json.dumps({"role": "user", "text": f"Here is my key {key}"}) + "\n",
            encoding="utf-8",
        )
        # Turn 1: raw secret pasted -> soft-blocked, vaulted, stashed, transcript scrubbed
        payload1 = json.dumps({
            "session_id": sid,
            "hook_event_name": ev_name,
            "prompt": f"Here is my key {key}",
            "transcript_path": str(transcript),
        })
        monkeypatch.setattr("sys.stdin", io.StringIO(payload1))
        rc = cli_main(["hook-dispatch", "--agent", agent, "--mode", "enforce", "--workspace", str(ws)])
        assert rc in (0, None)
        out1 = capsys.readouterr().out.strip()
        assert key not in out1, f"raw secret leaked in stdout for {agent}"
        d1 = json.loads(out1)
        assert d1["decision"] == "block"
        assert ("`prismor cloak run --`" in d1["reason"]) == (agent == "claude")   # for its ! commands
        assert "@@SECRET:auto_" in d1["reason"]
        assert key not in transcript.read_text(encoding="utf-8")

        # Turn 2: user replies "go" -> stashed sanitized prompt loaded via additionalContext
        payload2 = json.dumps({
            "session_id": sid,
            "hook_event_name": ev_name,
            "prompt": "go",
            "transcript_path": str(transcript),
        })
        monkeypatch.setattr("sys.stdin", io.StringIO(payload2))
        rc2 = cli_main(["hook-dispatch", "--agent", agent, "--mode", "enforce", "--workspace", str(ws)])
        assert rc2 in (0, None)
        out2 = capsys.readouterr().out.strip()
        assert key not in out2
        d2 = json.loads(out2)
        ctx = d2["hookSpecificOutput"]["additionalContext"]
        assert "BEGIN SANITIZED PROMPT" in ctx
        assert "@@SECRET:auto_" in ctx


def test_hook_dispatch_observe_mode_coaches_and_scrubs_without_blocking(tmp_path: Path, monkeypatch, capsys):
    from prismor.runtime.cli import main as cli_main

    sdir = tmp_path / "secrets"
    codex_home = tmp_path / "codex_home"
    day_dir = codex_home / "sessions" / "2026" / "12" / "09"
    day_dir.mkdir(parents=True)
    sid = "019a9999-1111-7abc-def0-1234567890ab"
    key = _dummy_stripe_key()
    rollout = day_dir / f"rollout-2026-12-09T06-35-00-{sid}.jsonl"
    rollout.write_text(json.dumps({"role": "user", "text": f"Here is {key}"}) + "\n", encoding="utf-8")

    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(sdir))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("CODEX_HOME", str(codex_home))
    orig_sched = cloak_rt.schedule_transcript_scrub
    monkeypatch.setattr(
        cloak_rt,
        "schedule_transcript_scrub",
        lambda tp, names, **kw: orig_sched(
            tp, names, agent=kw.get("agent", ""), session_id=kw.get("session_id", ""), spawn_background=False,
        ),
    )

    ws = tmp_path / "repo"
    ws.mkdir()
    # Notice: NO transcript_path in payload — fallback resolver finds Codex rollout by session_id!
    payload = json.dumps({
        "session_id": sid,
        "hook_event_name": "UserPromptSubmit",
        "prompt": f"Here is {key}",
    })
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    cli_main(["hook-dispatch", "--agent", "codex", "--mode", "observe", "--workspace", str(ws)])
    out = capsys.readouterr().out.strip()
    assert key not in out
    data = json.loads(out)
    assert "decision" not in data
    assert "@@SECRET:auto_" in data["hookSpecificOutput"]["additionalContext"]
    # Codex rollout transcript scrubbed even without transcript_path in payload!
    scrubbed = rollout.read_text(encoding="utf-8")
    assert key not in scrubbed
    assert "@@SECRET:auto_" in scrubbed


def test_stop_hook_scrubs_late_flushed_last_prompt_record(tmp_path: Path, monkeypatch):
    from prismor.runtime.cli import main as cli_main

    sdir = tmp_path / "secrets"
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(sdir))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    orig_sched = cloak_rt.schedule_transcript_scrub
    monkeypatch.setattr(
        cloak_rt,
        "schedule_transcript_scrub",
        lambda tp, names, **kw: orig_sched(
            tp, names, agent=kw.get("agent", ""), session_id=kw.get("session_id", ""), spawn_background=False,
        ),
    )

    ws = tmp_path / "repo"
    ws.mkdir()
    key = _dummy_stripe_key()
    transcript = tmp_path / "late.jsonl"
    transcript.write_text(json.dumps({"role": "user", "text": f"key {key}"}) + "\n", encoding="utf-8")

    payload_prompt = json.dumps({
        "session_id": "sess-late-1",
        "hook_event_name": "UserPromptSubmit",
        "prompt": f"key {key}",
        "transcript_path": str(transcript),
    })
    monkeypatch.setattr("sys.stdin", io.StringIO(payload_prompt))
    cli_main(["hook-dispatch", "--agent", "claude", "--mode", "enforce", "--workspace", str(ws)])
    assert key not in transcript.read_text(encoding="utf-8")

    # Simulate late `last-prompt` record written at end of turn
    with transcript.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({"type": "last-prompt", "lastPrompt": f"key {key}"}) + "\n")
    assert key in transcript.read_text(encoding="utf-8")

    payload_stop = json.dumps({
        "session_id": "sess-late-1",
        "hook_event_name": "Stop",
        "transcript_path": str(transcript),
    })
    monkeypatch.setattr("sys.stdin", io.StringIO(payload_stop))
    cli_main(["hook-dispatch", "--agent", "claude", "--mode", "enforce", "--workspace", str(ws)])
    final_text = transcript.read_text(encoding="utf-8")
    assert key not in final_text
    assert final_text.count("@@SECRET:auto_") == 2
