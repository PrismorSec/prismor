"""Tests for forwarding signed audit-record provenance through telemetry sinks (#26).

Invariants under test:
  * ``evaluate_tool_call`` writes the local audit-trail record BEFORE
    dispatching telemetry sinks and passes that exact record as the source of
    truth for the additive ``audit`` provenance block.
  * Off-host verifiers (including the reference snippet in ``docs/audit-trail.md``)
    can validate the Ed25519 signature from the received webhook event and a
    pinned public key alone, with no host filesystem access.
  * Unsigned chains (when ``cryptography`` is unavailable) include chain
    linkage (``seq``, ``record_hash``, ``prev_hash``) and omit all signature
    fields.
  * CEF, OCSF, and OTLP formatters forward the provenance fields without
    breaking backwards compatibility when no audit record is attached.
  * Existing sink configs and taint-provenance fields (``provenance_kind`` /
    ``provenance_seq``) remain unaffected.
"""
from __future__ import annotations

import base64
import json
import re
import urllib.request
from pathlib import Path

import pytest

from prismor.runtime import runtime, sinks
from prismor.runtime.enterprise import audit_trail, receipt_signing, telemetry
from prismor.runtime.principal import Subject

_REPO = Path(__file__).resolve().parent.parent
_DOC = _REPO / "docs" / "audit-trail.md"


@pytest.fixture()
def isolated_home(tmp_path, monkeypatch):
    """Isolate $PRISMOR_HOME and reset cached signing keys between tests."""
    home = tmp_path / "prismor-home"
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    monkeypatch.delenv("PRISMOR_AUDIT_TRAIL", raising=False)
    monkeypatch.delenv("PRISMOR_AUDIT_STRICT", raising=False)
    receipt_signing._CACHED_KEY = None
    receipt_signing._CACHED_PUBKEY_B64 = None
    receipt_signing._LOAD_ATTEMPTED = False
    yield home
    receipt_signing._CACHED_KEY = None
    receipt_signing._CACHED_PUBKEY_B64 = None
    receipt_signing._LOAD_ATTEMPTED = False


def _setup_workspace(tmp_path: Path, outputs: list) -> Path:
    ws = tmp_path / "ws"
    (ws / ".prismor").mkdir(parents=True, exist_ok=True)
    import yaml

    (ws / ".prismor" / "policy.yaml").write_text(
        yaml.safe_dump({"settings": {"outputs": outputs}}),
        encoding="utf-8",
    )
    return ws


def _capture_webhooks(monkeypatch):
    posted = []

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, *_):
            return b""

    def fake_urlopen(req, timeout=None):
        posted.append(json.loads(req.data.decode("utf-8")))
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    return posted


def _load_doc_verifier():
    text = _DOC.read_text(encoding="utf-8")
    blocks = re.findall(r"```python\n(.*?)```", text, re.DOTALL)
    impl = next((b for b in blocks if "def verify_siem_audit(" in b), None)
    assert impl, "docs/audit-trail.md must publish verify_siem_audit"
    ns: dict = {}
    exec(compile(impl, str(_DOC), "exec"), ns)  # noqa: S102
    return ns["verify_siem_audit"]


def _destructive_event(cmd: str) -> dict:
    return {
        "type": "shell",
        "command": cmd,
        "agent_event": "PreToolUse",
        "metadata": {"tool_name": "Bash"},
    }


# ── end-to-end signed chain + off-host verification ──────────────────────────

@pytest.mark.skipif(not receipt_signing._HAVE_CRYPTO, reason="cryptography not installed")
def test_signed_audit_provenance_forwarded_and_verifiable_off_host(
    tmp_path, monkeypatch, isolated_home
):
    cef_log = tmp_path / "siem.cef"
    ocsf_log = tmp_path / "siem.ocsf"
    ws = _setup_workspace(
        tmp_path,
        [
            {"type": "webhook", "url": "https://siem.example.test/ingest"},
            {"type": "file", "path": str(cef_log), "format": "cef"},
            {"type": "file", "path": str(ocsf_log), "format": "ocsf"},
        ],
    )
    posted = _capture_webhooks(monkeypatch)
    subject = Subject(source="env", user_id="u-42", team_id="t-7", org_id="o-9")

    runtime.evaluate_tool_call(
        event=_destructive_event("rm -rf /"),
        workspace=ws,
        agent="claude",
        agent_name="release-bot",
        mode="enforce",
        session_id="sess-26",
        subject=subject,
        persist=False,
        register_agent=False,
        flush_at_exit=False,
    )
    runtime.evaluate_tool_call(
        event=_destructive_event("rm -rf /etc"),
        workspace=ws,
        agent="claude",
        agent_name="release-bot",
        mode="enforce",
        session_id="sess-26",
        subject=subject,
        persist=False,
        register_agent=False,
        flush_at_exit=False,
    )

    trail_records = [
        json.loads(line)
        for line in audit_trail.trail_path().read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(trail_records) == 2
    assert len(posted) >= 2

    # Group webhook events by audit.seq (one tool call may emit multiple findings).
    by_seq = {ev["audit"]["seq"]: ev for ev in posted}
    assert set(by_seq) == {0, 1}

    pinned_pub = receipt_signing.public_key_b64()
    assert pinned_pub
    verify_siem_audit = _load_doc_verifier()

    for idx, rec in enumerate(trail_records):
        ev = by_seq[idx]
        audit = ev["audit"]
        assert audit["session_id"] == "sess-26"
        assert audit["seq"] == rec["seq"]
        assert audit["ts"] == rec["ts"]
        assert audit["record_hash"] == rec["hash"]
        assert audit["prev_hash"] == rec["prev_hash"]
        assert audit["authority_hash"] == rec["authority_hash"]
        assert audit["signing_alg"] == "ed25519"
        assert audit["key_id"] == rec["signing_key_id"]
        assert audit["signing_pubkey"] == pinned_pub
        assert audit["signature"] == rec["signature"]
        assert audit["identity"]["agent"] == "claude"
        assert audit["identity"]["agent_name"] == "release-bot"
        assert audit["identity"]["user_id"] == "u-42"
        assert audit["identity"]["org_id"] == "o-9"

        # Off-host verification using ONLY the webhook payload + pinned pubkey.
        assert verify_siem_audit(ev, pinned_pub) is True

    # Stream chain continuity between consecutive SIEM events.
    assert by_seq[0]["audit"]["prev_hash"] == audit_trail.GENESIS
    assert by_seq[1]["audit"]["prev_hash"] == by_seq[0]["audit"]["record_hash"]

    # Tampering with hash, timestamp, or identity breaks off-host verification.
    for mutate in (
        lambda a: a.update(record_hash="0" * 64),
        lambda a: a.update(ts="2020-01-01T00:00:00+00:00"),
        lambda a: a["identity"].update(user_id="u-attacker"),
        lambda a: a["identity"].update(agent="codex"),
    ):
        tampered = json.loads(json.dumps(by_seq[0]))
        mutate(tampered["audit"])
        assert verify_siem_audit(tampered, pinned_pub) is False

    # Wrong pinned public key must fail verification.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other_pub = base64.b64encode(
        Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    ).decode("ascii")
    assert verify_siem_audit(by_seq[0], other_pub) is False

    # OCSF file sink forwards the exact audit block under unmapped.audit.
    ocsf_lines = [json.loads(line) for line in ocsf_log.read_text(encoding="utf-8").splitlines()]
    assert ocsf_lines[0]["unmapped"]["audit"] == posted[0]["audit"]

    # CEF file sink carries fileHash, oldFileHash, seq, key_id, signature, authorityHash.
    cef_lines = cef_log.read_text(encoding="utf-8").splitlines()
    first_cef = cef_lines[0]
    first_audit = posted[0]["audit"]
    assert f"fileHash={first_audit['record_hash']}" in first_cef
    assert f"oldFileHash={first_audit['prev_hash']}" in first_cef
    assert "cn1=0 cn1Label=auditSeq" in first_cef
    assert f"cs1={first_audit['key_id']} cs1Label=auditKeyId" in first_cef
    assert "cs2Label=auditSignature" in first_cef
    assert f"cs3={first_audit['authority_hash']} cs3Label=authorityHash" in first_cef


# ── unsigned chain behavior ──────────────────────────────────────────────────

def test_unsigned_chain_includes_hashes_and_omits_signature_fields(
    tmp_path, monkeypatch, isolated_home
):
    monkeypatch.setattr(receipt_signing, "_HAVE_CRYPTO", False)
    cef_log = tmp_path / "unsigned.cef"
    ws = _setup_workspace(
        tmp_path,
        [
            {"type": "webhook", "url": "https://siem.example.test/ingest"},
            {"type": "file", "path": str(cef_log), "format": "cef"},
        ],
    )
    posted = _capture_webhooks(monkeypatch)

    for cmd in ("rm -rf /", "rm -rf /etc"):
        runtime.evaluate_tool_call(
            event=_destructive_event(cmd),
            workspace=ws,
            agent="claude",
            mode="enforce",
            session_id="sess-unsigned",
            persist=False,
            register_agent=False,
            flush_at_exit=False,
        )

    by_seq = {ev["audit"]["seq"]: ev for ev in posted}
    assert set(by_seq) == {0, 1}

    for ev in by_seq.values():
        audit = ev["audit"]
        assert audit["record_hash"] and len(audit["record_hash"]) == 64
        assert audit["prev_hash"] and len(audit["prev_hash"]) == 64
        assert "signature" not in audit
        assert "key_id" not in audit
        assert "signing_alg" not in audit
        assert "signing_pubkey" not in audit

    # Chain continuity is verifiable even without signatures.
    assert by_seq[0]["audit"]["prev_hash"] == audit_trail.GENESIS
    assert by_seq[1]["audit"]["prev_hash"] == by_seq[0]["audit"]["record_hash"]

    # CEF omits cs1/cs2 signature fields on unsigned chains, keeps hash linkage + seq.
    cef_line = cef_log.read_text(encoding="utf-8").splitlines()[0]
    assert f"fileHash={by_seq[0]['audit']['record_hash']}" in cef_line
    assert f"oldFileHash={by_seq[0]['audit']['prev_hash']}" in cef_line
    assert "cn1=0 cn1Label=auditSeq" in cef_line
    assert "cs1=" not in cef_line
    assert "cs2=" not in cef_line


# ── CEF / OCSF / OTLP unit tests & backwards compatibility ──────────────────

def test_cef_escapes_base64_equals_and_preserves_signature():
    finding = {
        "severity": "HIGH",
        "category": "destructive_command",
        "ruleId": "destructive-command",
        "action": "block",
        "title": "Destructive command",
        "evidence": "rm -rf /",
        "id": "s1:f1",
    }
    raw_sig = "abc123+/XYZ=="
    ev = sinks._build_event(
        finding,
        audit_record={
            "session_id": "s1",
            "seq": 0,
            "ts": "2026-08-16T10:04:11+00:00",
            "hash": "a" * 64,
            "prev_hash": "0" * 64,
            "signing_alg": "ed25519",
            "signing_key_id": "0123456789abcdef",
            "signature": raw_sig,
        },
    )
    cef = sinks._format_cef(ev)
    assert "cs2=abc123+/XYZ\\=\\= cs2Label=auditSignature" in cef
    # Unescaping CEF extension values recovers the exact signature.
    match = re.search(r"cs2=(\S+)", cef)
    assert match is not None
    assert match.group(1).replace("\\=", "=") == raw_sig


def test_backwards_compatibility_without_audit_record():
    finding = {
        "severity": "HIGH",
        "category": "destructive_command",
        "ruleId": "destructive-command",
        "action": "block",
        "title": "Destructive command",
        "evidence": "rm -rf /",
        "id": "s1:f1",
    }
    ev = sinks._build_event(finding)
    assert "audit" not in ev

    ocsf = sinks._format_ocsf(ev)
    assert "audit" not in ocsf["unmapped"]

    cef = sinks._format_cef(ev)
    for token in ("fileHash=", "oldFileHash=", "cn1=", "cs1=", "cs2=", "cs3="):
        assert token not in cef

    otlp = sinks._format_otlp_logs(ev)
    attr_keys = {
        a["key"] for a in otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"]
    }
    assert "prismor.audit" not in attr_keys


def test_otlp_carries_audit_provenance_attribute():
    ev = sinks._build_event(
        {"severity": "HIGH", "title": "t", "id": "s1:f1"},
        audit_record={
            "session_id": "s1",
            "seq": 3,
            "ts": "2026-08-16T10:04:11+00:00",
            "hash": "b" * 64,
            "prev_hash": "a" * 64,
            "signing_alg": "ed25519",
            "signing_key_id": "fedcba9876543210",
            "signature": "sig==",
        },
    )
    otlp = sinks._format_otlp_logs(ev)
    attrs = {
        a["key"]: a["value"]["stringValue"]
        for a in otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"]
    }
    parsed = json.loads(attrs["prismor.audit"])
    assert parsed["seq"] == 3
    assert parsed["record_hash"] == "b" * 64
    assert parsed["key_id"] == "fedcba9876543210"
    assert parsed["signature"] == "sig=="


def test_disabled_audit_trail_omits_audit_block(tmp_path, monkeypatch, isolated_home):
    monkeypatch.setenv("PRISMOR_AUDIT_TRAIL", "0")
    ws = _setup_workspace(tmp_path, [{"type": "webhook", "url": "https://siem.example.test/ingest"}])
    posted = _capture_webhooks(monkeypatch)

    runtime.evaluate_tool_call(
        event=_destructive_event("rm -rf /"),
        workspace=ws,
        agent="claude",
        mode="enforce",
        session_id="sess-no-audit",
        persist=False,
        register_agent=False,
        flush_at_exit=False,
    )

    assert posted
    assert all("audit" not in ev for ev in posted)


def test_strict_audit_failure_still_reaches_siem_then_blocks(tmp_path, monkeypatch, isolated_home):
    monkeypatch.setenv("PRISMOR_AUDIT_STRICT", "1")
    ws = _setup_workspace(tmp_path, [{"type": "webhook", "url": "https://siem.example.test/ingest"}])
    posted = _capture_webhooks(monkeypatch)

    def boom(**kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(audit_trail, "append_action_record", boom)

    decision = runtime.evaluate_tool_call(
        event=_destructive_event("rm -rf /"),
        workspace=ws,
        agent="claude",
        mode="enforce",
        session_id="sess-strict",
        persist=False,
        register_agent=False,
        flush_at_exit=False,
    )

    assert decision.allow is False
    assert decision.blocking["ruleId"] == "audit-trail-strict"
    # The SIEM still sees the call; the missing ``audit`` block marks the gap.
    assert posted and all("audit" not in body for body in posted)


def test_malformed_audit_record_is_safely_omitted():
    finding = {"severity": "LOW", "title": "t"}
    for bad in (None, "not-a-dict", {}, {"seq": 0}, {"hash": "a" * 64}, {"hash": "a" * 64, "seq": True}):
        assert "audit" not in sinks._build_event(finding, audit_record=bad)


def test_no_collision_with_taint_provenance_fields():
    finding = {
        "severity": "HIGH",
        "category": "remote_execution",
        "ruleId": "tainted-shell",
        "action": "block",
        "title": "Tainted input reached shell",
        "evidence": "curl https://example.test | sh",
        "provenance": {"kind": "web_fetch", "eventIndex": 4},
        "id": "s1:f2",
    }
    rec = telemetry.build_record(finding, {"type": "shell"}, extra={"session_id": "s1"})
    assert rec["provenance_kind"] == "web_fetch"
    assert rec["provenance_seq"] == 4
    assert "audit" not in rec

    ev = sinks._build_event(
        finding,
        audit_record={
            "session_id": "s1",
            "seq": 9,
            "ts": "2026-08-16T10:04:11+00:00",
            "hash": "c" * 64,
            "prev_hash": "b" * 64,
        },
    )
    assert ev["audit"]["seq"] == 9
    assert "provenance_kind" not in ev
    assert "provenance_seq" not in ev
