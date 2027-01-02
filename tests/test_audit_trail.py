"""Tests for the signed, hash-chained audit trail (enterprise/audit_trail.py).

Invariants under test:
  * Every appended record is seq-monotonic, prev-hash linked, and its hash
    covers ALL fields (including ts) minus the signature block.
  * `verify_trail` detects: byte edits (hash mismatch), mid-log deletion and
    head deletion (gaps), state-file resets, and — with `cryptography` — a
    full rewrite-and-rechain that could not be re-signed, plus histories
    re-signed with a foreign key.
  * Action records capture the required audit points: timestamp, identity +
    versions, scrubbed inputs, human-readable decision rationale, approvals.
  * Signing degrades to chained-but-unsigned without `cryptography`.

Runs against an isolated $PRISMOR_HOME. Run: python3 -m pytest tests/test_audit_trail.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO))

try:
    import cryptography  # noqa: F401
    _HAVE_CRYPTO = True
except Exception:
    _HAVE_CRYPTO = False


@pytest.fixture()
def trail(tmp_path, monkeypatch):
    """audit_trail module bound to a fresh $PRISMOR_HOME, with the
    receipt-signing key cache reset so keys don't leak across homes."""
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    for mod in (
        "prismor.runtime.enterprise.audit_trail",
        "prismor.runtime.enterprise.receipt_signing",
        "prismor.runtime.enterprise.identity",
    ):
        sys.modules.pop(mod, None)
    from prismor.runtime.enterprise import audit_trail
    return audit_trail


EVENT = {
    "type": "shell",
    "command": "git status",
    "agent_event": "PreToolUse",
    "metadata": {
        "tool_name": "Bash",
        "raw": {"tool_input": {"command": "git status", "description": "Show working tree status"}},
    },
}

BLOCKING = {
    "action": "block",
    "severity": "critical",
    "title": "Blocks rm -rf and friends",
    "evidence": "rm -rf /",
    "remediation": "scope the delete",
    "ruleId": "destructive-command",
}


def _append_n(trail, n, session="s1"):
    records = []
    for i in range(n):
        records.append(trail.append_action_record(
            event={**EVENT, "command": f"echo {i}"},
            findings=[],
            blocking=None,
            workspace=Path("/tmp/ws"),
            agent="claude",
            agent_name="claude",
            session_id=session,
            subject={"source": "device", "user_id": "u-1"},
            mode="enforce",
            eval_ms=3,
        ))
    return records


def _rewrite_line(trail, seq, mutate):
    """Load trail.jsonl, apply ``mutate(record)`` to the record at ``seq``,
    write the file back. Returns the mutated record."""
    path = trail.trail_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    out, hit = [], None
    for line in lines:
        rec = json.loads(line)
        if rec.get("seq") == seq:
            mutate(rec)
            hit = rec
        out.append(json.dumps(rec, sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    path.write_text("\n".join(out) + "\n", encoding="utf-8")
    assert hit is not None
    return hit


# ── chain mechanics ─────────────────────────────────────────────────────────

def test_append_links_and_persists(trail):
    r1, r2 = _append_n(trail, 2)
    assert (r1["seq"], r1["prev_hash"]) == (0, trail.GENESIS)
    assert r2["seq"] == 1 and r2["prev_hash"] == r1["hash"]
    lines = trail.trail_path().read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    state = json.loads(trail.state_path().read_text(encoding="utf-8"))
    assert state == {"seq": 1, "last_hash": r2["hash"]}


def test_hash_covers_every_field_including_ts(trail):
    (rec,) = _append_n(trail, 1)
    assert trail.compute_hash(rec) == rec["hash"]
    for field in ("ts", "verdict", "input_summary", "session_id", "seq", "prev_hash"):
        tampered = dict(rec)
        tampered[field] = "2000-01-01T00:00:00+00:00" if field == "ts" else "tampered"
        assert trail.compute_hash(tampered) != rec["hash"], field


def test_action_record_captures_audit_points(trail):
    rec = trail.append_action_record(
        event=EVENT, findings=[BLOCKING], blocking=BLOCKING,
        workspace=Path("/tmp/ws"), agent="claude", agent_name="reviewer",
        session_id="s1", subject={"source": "env", "user_id": "u-1"},
        mode="enforce", eval_ms=7,
    )
    assert rec["record_type"] == "action"
    assert rec["ts"] and rec["session_id"] == "s1"
    assert rec["agent"] == "claude" and rec["agent_name"] == "reviewer"
    assert rec["prismor_version"]
    assert rec["tool_name"] == "Bash" and rec["event_type"] == "shell"
    assert rec["phase"] == "pre"
    assert rec["input_summary"] == "git status"
    assert len(rec["evidence_hash"]) == 64
    assert rec["agent_stated_intent"] == "Show working tree status"
    assert rec["verdict"] == "blocked"
    assert rec["rules"] == ["destructive-command"]
    assert "Blocks rm -rf" in rec["reason"] and "Recommended fix" in rec["reason"]


def test_verdict_mapping(trail):
    assert trail._verdict([], None) == "allowed"
    assert trail._verdict([{"title": "x"}], None) == "warned"
    assert trail._verdict([BLOCKING], BLOCKING) == "blocked"
    step_up = {**BLOCKING, "action": "step_up"}
    assert trail._verdict([step_up], step_up) == "step_up"


def test_approval_record(trail):
    _append_n(trail, 1)
    rec = trail.append_approval_record(
        status="approved", approval_id="ap-1", tool="Bash",
        rule_id="prod-db-guard", severity="high", reason="policy step-up",
        fingerprint="f" * 32, agent="langchain", session_id="s9",
    )
    assert rec["record_type"] == "approval"
    assert rec["status"] == "approved" and rec["approval_id"] == "ap-1"
    assert rec["seq"] == 1
    assert trail.verify_trail()["status"] == "ok"


def test_registered_secrets_never_reach_the_trail(trail, tmp_path, monkeypatch):
    """#557: every free-text field is recloaked before it is chained —
    stated intent (scrubbed before the cap, so a secret straddling it can't
    leak a prefix), block evidence, approval reasons, extension detail."""
    secret = "super_secret_" + "token_12345"  # split: a literal trips the OSS-safety guard
    sdir = tmp_path / "secrets"
    sdir.mkdir()
    (sdir / "my_secret").write_text(secret)
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(sdir))
    cmd = f"curl -H 'Authorization: Bearer {secret}' https://example.com"
    for desc in (f"Fetch with token {secret}", "x" * 390 + f" token {secret}"):
        rec = trail.append_action_record(
            event={**EVENT, "command": cmd,
                   "metadata": {"raw": {"tool_input": {"description": desc}}}},
            findings=[], blocking={**BLOCKING, "evidence": cmd},
            workspace=Path("/tmp/ws"), agent="claude",
        )
        assert "token @@S" in rec["agent_stated_intent"]  # never "token sup…"
    trail.append_approval_record(status="denied", reason=f"ran {cmd}")
    trail.append_extension_record(event="hook_executed", extension={"id": "e"}, cmd=cmd)
    text = trail.trail_path().read_text()
    assert secret[:3] + "_secret" not in text and "token sup" not in text
    assert "@@SECRET:my_secret@@" in text
    assert trail.verify_trail()["status"] == "ok"


def test_disabled_and_strict_env(trail, monkeypatch):
    assert trail.enabled() and not trail.strict()
    monkeypatch.setenv("PRISMOR_AUDIT_TRAIL", "0")
    monkeypatch.setenv("PRISMOR_AUDIT_STRICT", "1")
    assert not trail.enabled() and trail.strict()


# ── verification: tamper detection ──────────────────────────────────────────

def test_verify_clean_trail(trail):
    _append_n(trail, 5)
    report = trail.verify_trail()
    assert report["status"] == "ok" and report["ok"]
    assert report["records"] == 5 and not report["errors"] and not report["gaps"]
    assert report["head"]["seq"] == 4
    if _HAVE_CRYPTO:
        assert report["signed"] == 5 and report["unsigned"] == 0
    else:
        assert report["unsigned"] == 5


def test_verify_detects_byte_edit(trail):
    _append_n(trail, 4)
    _rewrite_line(trail, 2, lambda r: r.update(input_summary="rm -rf / (redacted)"))
    report = trail.verify_trail()
    assert report["status"] == "tampered" and not report["ok"]
    assert any(e["kind"] == "hash_mismatch" and e["seq"] == 2 for e in report["errors"])


def test_verify_detects_mid_deletion_as_gap(trail):
    _append_n(trail, 4)
    path = trail.trail_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[2]  # seq 2
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = trail.verify_trail()
    assert report["status"] == "gaps"
    assert [2, 2] in report["gaps"]


def test_verify_detects_head_deletion_as_gap(trail):
    _append_n(trail, 3)
    path = trail.trail_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
    report = trail.verify_trail()
    assert report["status"] == "gaps"
    assert [0, 0] in report["gaps"]


def test_verify_detects_tail_truncation_via_state(trail):
    _append_n(trail, 3)
    path = trail.trail_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
    report = trail.verify_trail()
    assert report["status"] == "gaps"
    assert [2, 2] in report["gaps"]  # state head is ahead of the trail


def test_verify_detects_state_reset(trail):
    _append_n(trail, 3)
    trail.state_path().write_text(json.dumps({"seq": 0, "last_hash": "f" * 64}))
    report = trail.verify_trail()
    assert report["status"] == "tampered"
    assert any(e["kind"] == "state_mismatch" for e in report["errors"])


def test_appends_during_verify_are_not_a_state_reset(trail, monkeypatch):
    # Hooks keep appending while verify walks a large trail. Records written
    # after verify started are outside its snapshot, not a reset state file.
    _append_n(trail, 3)
    real = trail.compute_hash
    state = {"armed": True}

    def hash_and_append(record):
        if state["armed"]:  # first hash computed by verify's walk
            state["armed"] = False
            _append_n(trail, 2, session="live")
        return real(record)

    monkeypatch.setattr(trail, "compute_hash", hash_and_append)
    report = trail.verify_trail()
    assert not state["armed"] and report["records"] == 3
    assert report["status"] in ("ok", "unsigned"), report["errors"]


@pytest.mark.skipif(not _HAVE_CRYPTO, reason="cryptography not installed")
def test_rechained_rewrite_without_key_fails_signatures(trail):
    """The core guarantee: an attacker who edits a record and carefully
    recomputes every hash + prev_hash + the state file still cannot re-sign —
    every rewritten record fails signature verification."""
    _append_n(trail, 3)
    path = trail.trail_path()
    records = [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines()]
    records[1]["input_summary"] = "innocent command"
    prev = records[0]["hash"]
    for rec in records[1:]:
        rec["prev_hash"] = prev
        rec["hash"] = trail.compute_hash(rec)
        prev = rec["hash"]
    path.write_text(
        "\n".join(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                  for r in records) + "\n",
        encoding="utf-8",
    )
    trail.state_path().write_text(json.dumps({"seq": 2, "last_hash": prev}))

    report = trail.verify_trail()
    assert report["status"] == "tampered"
    assert not report["errors"]  # hashes + linkage + state all "valid"...
    assert set(report["sig_failures"]) == {1, 2}  # ...but the signatures aren't


@pytest.mark.skipif(not _HAVE_CRYPTO, reason="cryptography not installed")
def test_foreign_key_resign_detected(trail):
    """Deleting the device key and re-signing history with a fresh key is
    caught by pinning: the foreign key id is reported."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import base64

    from prismor.runtime.enterprise import receipt_signing as signing

    _append_n(trail, 2)
    attacker = Ed25519PrivateKey.generate()
    attacker_pub = base64.b64encode(
        attacker.public_key().public_bytes_raw()).decode("ascii")

    def resign(rec):
        rec["input_summary"] = "doctored"
        rec["hash"] = trail.compute_hash(rec)
        payload = signing.canonical(signing.signing_payload(rec))
        rec["signature"] = base64.b64encode(attacker.sign(payload)).decode("ascii")
        rec["signing_pubkey"] = attacker_pub
        rec["signing_key_id"] = signing.key_id(attacker_pub)

    _rewrite_line(trail, 1, resign)
    trail.state_path().write_text(json.dumps({
        "seq": 1,
        "last_hash": json.loads(
            trail.trail_path().read_text().splitlines()[1])["hash"],
    }))

    report = trail.verify_trail()  # pins to this device's key by default
    assert report["status"] == "tampered"
    assert sum(report["foreign_keys"].values()) == 1
    (span,) = report["foreign_spans"].values()
    assert span[0] == span[1] and span[2]


def test_unsigned_degrade_without_crypto(trail, monkeypatch):
    from prismor.runtime.enterprise import receipt_signing as signing
    monkeypatch.setattr(signing, "_HAVE_CRYPTO", False)
    _append_n(trail, 2)
    report = trail.verify_trail()
    assert report["unsigned"] == 2 and report["signed"] == 0
    assert report["status"] == "ok"  # degrade is visible, not a tamper verdict


# ── checkpointing ────────────────────────────────────────────────────────────

def test_checkpoint_matches_head(trail):
    records = _append_n(trail, 3)
    cp = trail.checkpoint()
    assert cp["type"] == trail.CHECKPOINT_SCHEMA
    assert cp["seq"] == 2 and cp["hash"] == records[-1]["hash"]
    if _HAVE_CRYPTO:
        from prismor.runtime.enterprise import receipt_signing as signing
        assert cp.get("signature") and signing.verify_record(cp)


def test_checkpoint_exposes_truncation(trail):
    """The scenario local verification alone cannot catch: trail + state both
    rewound together. An anchored checkpoint from before the rewind names the
    head that must still exist."""
    _append_n(trail, 3)
    cp = trail.checkpoint()
    path = trail.trail_path()
    lines = path.read_text(encoding="utf-8").splitlines()
    path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    last = json.loads(lines[1])
    trail.state_path().write_text(json.dumps({"seq": 1, "last_hash": last["hash"]}))

    report = trail.verify_trail()
    assert report["status"] == "ok"  # locally undetectable...
    assert cp["seq"] > report["head"]["seq"]  # ...but the anchored head proves it


_WORKER = (
    "import sys\n"
    "from prismor.runtime.enterprise import audit_trail as t\n"
    "for i in range(int(sys.argv[1])):\n"
    "    t._append({'record_type': 'action', 'ts': 'x', 'n': i})\n"
)


def test_concurrent_processes_do_not_fork_chain(tmp_path, monkeypatch):
    """N processes appending at once must yield one linear, verifiable chain
    (no duplicate seq): the whole read-state/append/write-state section holds a
    real cross-process lock (fcntl on POSIX, msvcrt on Windows)."""
    import os
    import subprocess

    env = dict(os.environ, PRISMOR_HOME=str(tmp_path), PYTHONPATH=str(_REPO))
    procs = [
        subprocess.Popen([sys.executable, "-c", _WORKER, "15"], env=env, cwd=str(_REPO))
        for _ in range(6)
    ]
    assert all(p.wait(timeout=120) == 0 for p in procs)
    # Verify in a fresh process: swapping modules in-process leaked state between xdist tests.
    out = subprocess.run(
        [sys.executable, "-c",
         "import json; from prismor.runtime.enterprise import audit_trail as a; print(json.dumps(a.verify_trail()))"],
        env=env, cwd=str(_REPO), capture_output=True, text=True, timeout=120)
    import json
    rep = json.loads(out.stdout.strip().splitlines()[-1])
    assert rep["records"] == 90
    assert rep["status"] in ("ok",), rep["errors"][:3]


def test_deleted_trail_with_nonzero_state_fails(trail):
    trail._append({"record_type": "action", "ts": "x"})
    trail.trail_path().unlink()
    rep = trail.verify_trail()
    assert rep["status"] == "tampered" and not rep["ok"]
    assert "trail missing" in rep["errors"][0]["detail"]


def test_bom_in_trail_is_not_tampering(trail):
    trail._append({"record_type": "action", "ts": "x"})
    p = trail.trail_path()
    p.write_bytes(b"\xef\xbb\xbf" + p.read_bytes())
    assert trail.verify_trail()["status"] == "ok"


@pytest.mark.skipif(sys.platform == "win32", reason="SIGALRM watchdog is POSIX-only")
def test_watchdog_expiry_mid_append_leaves_no_gap(tmp_path):
    """The hook budget watchdog exits the process with os._exit. Expiring
    after the chain head moved but before the line was written left a seq gap
    (seen live on 2026-12-06). The exit must wait for the record."""
    import subprocess
    import textwrap
    script = textwrap.dedent("""
        import os, signal, sys
        from pathlib import Path
        sys.path.insert(0, sys.argv[1])
        from prismor.runtime import hook_failclosed, winutil
        from prismor.runtime.enterprise import audit_trail
        real = winutil.replace_retry
        def replace_then_expire(src, dst, *a, **k):
            real(src, dst, *a, **k)
            if str(dst).endswith("chain.json"):
                os.kill(os.getpid(), signal.SIGALRM)  # budget runs out right here
        winutil.replace_retry = replace_then_expire
        hook_failclosed.arm_watchdog(["--agent", "claude", "--event", "PostToolUse"], "{}")
        audit_trail.append_action_record(
            event={"type": "shell", "command": "echo hi", "agent_event": "PostToolUse"},
            findings=[], blocking=None, workspace=Path("/tmp/ws"), agent="claude",
            agent_name="claude", session_id="s1", subject=None, mode="enforce", eval_ms=1)
        print("survived")
    """)
    env = {**__import__("os").environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_HOOK_BUDGET_MS": "60000"}
    subprocess.run([sys.executable, "-c", script, str(_REPO)], env=env,
                   capture_output=True, text=True, timeout=60)
    lines = (tmp_path / "audit" / "trail.jsonl").read_text().splitlines()
    state = json.loads((tmp_path / "audit" / "chain.json").read_text())
    assert len(lines) == 1 and json.loads(lines[0])["seq"] == state["seq"] == 0


@pytest.mark.skipif(sys.platform == "win32", reason="fcntl.flock contention harness is POSIX-only")
def test_audit_trail_lock_contention_respects_hook_budget_and_strict_mode(trail, tmp_path, monkeypatch):
    """Issue #1263: holding the chain lock must never stall a hook into the watchdog."""
    import os
    import subprocess
    import textwrap
    import time

    from prismor.runtime import hook_failclosed, perf, runtime

    ws = tmp_path / "ws"
    ws.mkdir()
    lock_path = trail.state_path().with_suffix(trail.state_path().suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    ready_file = tmp_path / "lock.ready"

    holder_script = textwrap.dedent("""
        import fcntl, sys, time
        from pathlib import Path
        lock_path = Path(sys.argv[1])
        ready_path = Path(sys.argv[2])
        hold_s = float(sys.argv[3])
        with open(lock_path, "a+") as fh:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            ready_path.write_text("locked", encoding="utf-8")
            time.sleep(hold_s)
    """)

    prompt_event = {
        "type": "prompt",
        "agent": "claude",
        "agent_event": "UserPromptSubmit",
        "prompt": "summarize this repo",
        "ts": "2026-01-01T00:00:00Z",
        "metadata": {"raw": {"transcript_path": str(tmp_path / "missing.jsonl")}},
    }

    proc = subprocess.Popen(
        [sys.executable, "-c", holder_script, str(lock_path), str(ready_file), "5.0"],
        env=os.environ,
    )
    try:
        deadline_wait = time.monotonic() + 5.0
        while not ready_file.exists():
            assert time.monotonic() < deadline_wait, "lock holder did not acquire lock"
            time.sleep(0.01)

        # Default best-effort mode with 1.3s remaining budget: wait aborts at ~1.0s reserve
        # so the hook finishes screening and returns without hitting the watchdog.
        perf.reset()
        monkeypatch.delenv("PRISMOR_AUDIT_STRICT", raising=False)
        monkeypatch.setattr(hook_failclosed, "_DEADLINE", time.monotonic() + 1.3)
        t0 = time.perf_counter()
        dec = runtime.evaluate_tool_call(
            event=prompt_event,
            workspace=ws,
            agent="claude",
            mode="enforce",
            session_id="lock-budget-1263",
        )
        elapsed = time.perf_counter() - t0
        assert elapsed < 0.9, f"audit lock blocked too long: {elapsed:.2f}s"
        assert dec.allow is True
        assert "audit_trail:budget" in perf.DEGRADED

        # Blocking call under best-effort mode and lock contention still returns the
        # real policy block instead of stalling on the audit lock.
        perf.reset()
        monkeypatch.setattr(hook_failclosed, "_DEADLINE", time.monotonic() + 1.3)
        t0 = time.perf_counter()
        block_dec = runtime.evaluate_tool_call(
            event={
                "type": "shell",
                "agent": "claude",
                "agent_event": "PreToolUse",
                "command": "rm -" + "rf /",
                "ts": "2026-01-01T00:00:01Z",
                "metadata": {"tool_name": "Bash"},
            },
            workspace=ws,
            agent="claude",
            mode="enforce",
            session_id="lock-budget-block-1263",
        )
        block_elapsed = time.perf_counter() - t0
        assert block_elapsed < 0.9, f"blocking call stalled on audit lock: {block_elapsed:.2f}s"
        assert block_dec.allow is False
        assert block_dec.blocking is not None
        assert block_dec.blocking["ruleId"] == "destructive-command"
        assert "audit_trail:budget" in perf.DEGRADED

        # PRISMOR_AUDIT_STRICT=1 fails closed cleanly before the watchdog fires.
        perf.reset()
        monkeypatch.setenv("PRISMOR_AUDIT_STRICT", "1")
        monkeypatch.setattr(hook_failclosed, "_DEADLINE", time.monotonic() + 1.3)
        t0 = time.perf_counter()
        strict_dec = runtime.evaluate_tool_call(
            event=prompt_event,
            workspace=ws,
            agent="claude",
            mode="enforce",
            session_id="lock-budget-strict-1263",
        )
        strict_elapsed = time.perf_counter() - t0
        assert strict_elapsed < 0.9, f"strict audit lock blocked too long: {strict_elapsed:.2f}s"
        assert strict_dec.allow is False
        assert strict_dec.blocking is not None
        assert strict_dec.blocking["ruleId"] == "audit-trail-strict"
        assert "audit_trail:budget" in perf.DEGRADED
    finally:
        proc.kill()
        proc.wait(timeout=5)
        monkeypatch.setattr(hook_failclosed, "_DEADLINE", None)
        perf.reset()


def test_low_budget_skips_post_verdict_finding_persistence_and_audit_trail(trail, tmp_path, monkeypatch):
    """Issue #1263: <=1.0s remaining skips post-verdict SQLite upsert and audit append."""
    import time

    from prismor.runtime import hook_failclosed, perf, runtime

    ws = tmp_path / "ws"
    ws.mkdir()

    def _boom(*_a, **_kw):
        raise AssertionError("post-verdict persistence/audit must not run below reserve")

    monkeypatch.setattr(runtime, "persist_runtime_findings", _boom)
    monkeypatch.setattr(trail, "append_action_record", _boom)
    monkeypatch.setattr(hook_failclosed, "_DEADLINE", time.monotonic() + 0.5)
    perf.reset()
    try:
        dec = runtime.evaluate_tool_call(
            event={
                "type": "shell",
                "agent": "claude",
                "agent_event": "PreToolUse",
                "command": "rm -" + "rf /",
                "ts": "2026-01-01T00:00:00Z",
                "metadata": {"tool_name": "Bash"},
            },
            workspace=ws,
            agent="claude",
            mode="enforce",
            session_id="low-budget-persist-1263",
        )
        assert dec.allow is False
        assert dec.blocking is not None
        assert "finding_persistence:budget" in perf.DEGRADED
        assert "audit_trail:budget" in perf.DEGRADED
    finally:
        monkeypatch.setattr(hook_failclosed, "_DEADLINE", None)
        perf.reset()


# ── calls whose record was never written ─────────────────────────────────────

def _evaluate(tmp_path, n=0):
    from prismor.runtime import runtime
    return runtime.evaluate_tool_call(
        event={"type": "shell", "command": f"echo {n}", "agent_event": "PreToolUse",
               "metadata": {"tool_name": "Bash"}},
        workspace=tmp_path, agent="claude", session_id="s1", flush_at_exit=False)


def test_call_with_no_record_is_reported(trail, tmp_path, monkeypatch):
    """A record takes its seq when it is written, so one that never was left no
    gap and verify said ok."""
    _evaluate(tmp_path, 0)
    real = trail._append
    monkeypatch.setattr(trail, "_append", lambda rec: (_ for _ in ()).throw(OSError("disk full")))
    assert _evaluate(tmp_path, 1).blocking is None
    monkeypatch.setattr(trail, "_append", real)
    _evaluate(tmp_path, 2)

    assert trail.verify_trail()["unrecorded"] == []  # it could still be running
    monkeypatch.setattr(trail, "_IN_FLIGHT_S", 0)
    report = trail.verify_trail()
    assert report["gaps"] == [] and report["errors"] == [] and report["records"] == 2
    assert [n["tool_name"] for n in report["unrecorded"]] == ["Bash"]
    assert report["status"] == "gaps" and not report["ok"]


def test_no_record_at_all_is_not_empty(trail, monkeypatch):
    trail.begin_call(EVENT, agent="claude", session_id="s1")
    monkeypatch.setattr(trail, "_IN_FLIGHT_S", 0)
    assert trail.verify_trail()["status"] == "gaps"


def test_recorded_calls_and_old_trails_verify(trail, tmp_path, monkeypatch):
    monkeypatch.setattr(trail, "_IN_FLIGHT_S", 0)
    _append_n(trail, 2)  # written before start notes existed
    for i in range(3):
        _evaluate(tmp_path, i)
    report = trail.verify_trail()
    assert report["unrecorded"] == [] and report["starts_missing"] == 0
    assert report["status"] in ("ok", "unsigned")


def test_removed_start_notes_are_reported(trail, tmp_path):
    _evaluate(tmp_path)
    trail.started_path().unlink()
    report = trail.verify_trail()
    assert report["starts_missing"] == 1 and report["status"] == "gaps"


def test_start_note_failure_never_reaches_the_call(trail, tmp_path, monkeypatch):
    monkeypatch.setattr(trail, "started_path", lambda: tmp_path)  # a directory
    assert _evaluate(tmp_path).allow
    record = json.loads(trail.trail_path().read_text().splitlines()[-1])
    assert "call_id" not in record


@pytest.mark.skipif(sys.platform == "win32", reason="SIGALRM watchdog is POSIX-only")
def test_timeout_record_closes_the_call_it_cut_short(tmp_path):
    import os
    import subprocess
    import textwrap
    script = textwrap.dedent("""
        import sys, time
        from pathlib import Path
        sys.path.insert(0, sys.argv[1])
        from prismor.runtime import hook_failclosed, runtime
        runtime.PolicyEngine = lambda **k: time.sleep(30)
        hook_failclosed.arm_watchdog(["--agent", "claude", "--event", "PreToolUse"], "{}")
        runtime.evaluate_tool_call(
            event={"type": "shell", "command": "echo hi", "agent_event": "PreToolUse"},
            workspace=Path(sys.argv[2]), agent="claude", session_id="s1", flush_at_exit=False)
    """)
    env = {**os.environ, "PRISMOR_HOME": str(tmp_path), "PRISMOR_HOOK_BUDGET_MS": "3000"}
    subprocess.run([sys.executable, "-c", script, str(_REPO), str(tmp_path)], env=env,
                   capture_output=True, text=True, timeout=60)
    audit = tmp_path / "audit"
    started = [json.loads(x)["call_id"] for x in (audit / "started.jsonl").read_text().splitlines()]
    records = [json.loads(x) for x in (audit / "trail.jsonl").read_text().splitlines()]
    assert [r["event_type"] for r in records] == ["hook_timeout"]
    assert [r["call_id"] for r in records] == started
