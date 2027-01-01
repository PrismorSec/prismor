"""Org PII policy: what the console signs is what a laptop masks.

Every proxy case runs a real proxy in front of a recording upstream and checks
the bytes the provider would have received.
"""
import base64
import gzip
import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
from cryptography.hazmat.primitives import serialization  # noqa: E402

from prismor.runtime import claude_output, proxy as proxy_mod, redaction  # noqa: E402
from prismor.runtime.enterprise import heartbeat, identity as ident, remote_policy as rp  # noqa: E402
from prismor.runtime.pii import PiiSettings, detect, mask_tree  # noqa: E402
from prismor.runtime.policy_engine import PolicyEngine  # noqa: E402

MAIL = "j.patel@" + "globexhealth.io"
BADGE = "EMP-" + "483920"
TEXT = f"Mail {MAIL} about badge {BADGE} today"
DEAD = "http://127.0.0.1:9"
BADGE_PATTERN = {"name": "employee_id", "regex": r"EMP-\d{6}"}


@pytest.fixture
def org(tmp_path, monkeypatch):
    """Sign ``settings`` as the org and put them in this device's policy cache."""
    priv = ed.Ed25519PrivateKey.generate()
    home = tmp_path / "home"
    home.mkdir()
    pub = tmp_path / "pub.pem"
    pub.write_bytes(priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    monkeypatch.setattr(rp, "_public_key_path", lambda: pub)
    monkeypatch.setattr(rp, "_policy_home", lambda: home)
    monkeypatch.setattr(ident, "revoked_info", lambda: None)
    monkeypatch.setattr(ident, "load_identity", lambda: {
        "device_id": "dev-1", "org_id": "org-1", "api_base": DEAD})
    # The proxy syncs and reports in the background: never to the real control plane.
    monkeypatch.setattr(ident, "DEFAULT_API_BASE", DEAD)
    monkeypatch.setenv("PRISMOR_API_BASE", DEAD)

    def sign(**settings):
        text = json.dumps({"version": "1.0", "_signed": {
            "device_id": "dev-1", "org_id": "org-1", "issued_at": int(time.time())},
            "rules": [], "settings": settings})
        (home / "remote-policy.yaml").write_text(text)
        (home / "remote-policy.yaml.sig").write_text(
            base64.b64encode(priv.sign(text.encode())).decode())
        rp.clear_policy_cache()
        assert rp.verify_and_load() is not None

    yield sign
    rp.clear_policy_cache()
    redaction._ENGINES.clear()


def _pii(action="redact", **extra):
    return {"enabled": True, "backend": "regex", "action": action, "mode": "enforce",
            "mask_style": "replace", "custom_patterns": [BADGE_PATTERN], **extra}


@pytest.fixture
def lane(tmp_path, monkeypatch):
    got = []
    # build_proxy_server swaps this for a background flush; restore it after.
    monkeypatch.setattr(heartbeat, "maybe_flush", lambda *a, **k: False)
    monkeypatch.setattr(proxy_mod, "install_background_sinks", lambda: None)

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            got.append(self.rfile.read(int(self.headers["content-length"])))
            out = json.dumps({"id": "m", "type": "message", "role": "assistant", "model": "x",
                              "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn",
                              "usage": {"input_tokens": 1, "output_tokens": 1}}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    up = HTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=up.serve_forever, daemon=True).start()
    cfg = tmp_path / "proxy.json"
    url = f"http://127.0.0.1:{up.server_port}"
    cfg.write_text(json.dumps({"upstreams": {"anthropic": {"base_url": url},
                                             "openai": {"base_url": url}}}))
    servers = []

    class Lane:
        sent = got

        def start(self, mode="observe", workspace=None):
            server, *_ = proxy_mod.build_proxy_server(port=0, mode=mode, config_path=cfg,
                                                      workspace=workspace)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            servers.append(server)
            self.port = server.server_address[1]
            return self

        def post(self, body, path="/v1/messages", headers=None):
            raw = body if isinstance(body, bytes) else json.dumps(body).encode()
            got.clear()
            c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
            c.request("POST", path, raw, {"content-type": "application/json", "x-api-key": "k",
                                          "anthropic-version": "2023-06-01", **(headers or {})})
            r = c.getresponse()
            self.reply = r.read().decode()
            return r.status, (got[0].decode("utf-8", "replace") if got else None)

    yield Lane()
    for s in servers:
        s.shutdown()
        s.server_close()
        proxy_mod.shutdown_proxy()
    up.shutdown()


def _history():
    return {"model": "claude-x", "max_tokens": 5, "system": TEXT, "messages": [
        {"role": "user", "content": TEXT},
        {"role": "assistant", "content": [
            {"type": "tool_use", "id": "toolu_1", "name": "Read", "input": {"id": BADGE, "name": MAIL}}]},
        {"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": "toolu_1", "content": [{"type": "text", "text": TEXT}]}]}]}


@pytest.mark.parametrize("mode", ["observe", "enforce"])
@pytest.mark.parametrize("action", ["redact", "block"])
def test_org_pii_never_reaches_the_provider(org, lane, mode, action):
    org(pii=_pii(action))
    status, sent = lane.start(mode).post(_history())
    assert status == 200, lane.reply
    assert MAIL not in sent and BADGE not in sent
    assert sent.count("<EMPLOYEE_ID>") == 4
    body = json.loads(sent)
    assert body["messages"][1]["content"][0]["id"] == "toolu_1"
    assert body["messages"][1]["content"][0]["name"] == "Read"


def test_side_routes_and_compressed_bodies_are_masked(org, lane):
    org(pii=_pii())
    lane.start("observe")
    _, sent = lane.post({"model": "m", "input": TEXT}, "/v1/embeddings", {"authorization": "Bearer k"})
    assert sent and BADGE not in sent and MAIL not in sent
    _, sent = lane.post(gzip.compress(json.dumps(_history()).encode()), headers={"content-encoding": "gzip"})
    assert sent and BADGE not in sent and MAIL not in sent


def test_a_body_that_cannot_be_read_is_not_sent(org, lane):
    org(pii=_pii())
    status, sent = lane.start("observe").post(b"\x00\x01", headers={"content-encoding": "nope"})
    assert status == 403 and sent is None


def test_an_aws_signed_request_is_refused_rather_than_sent_raw(org, lane):
    org(pii=_pii())
    status, sent = lane.start("observe").post(
        _history(), headers={"authorization": "AWS4-HMAC-SHA256 Credential=x"})
    assert status == 403 and sent is None


def test_a_policy_change_applies_to_a_running_proxy(org, lane, monkeypatch):
    org(pii={"enabled": False})
    lane.start("observe")
    assert BADGE in lane.post(_history())[1]
    org(pii=_pii())
    proxy_mod.ProxyHandler.screen._engine = (None, 0.0)     # the 5 s re-read, now
    assert BADGE not in lane.post(_history())[1]


def test_a_proxy_with_no_repo_still_gets_the_org_policy(org, lane, tmp_path):
    """The org claims repos by pattern; the proxy's own directory matches none."""
    org(pii=_pii(), managed_repo_patterns=["github.com/acme/*"])
    lane.start("observe")
    assert not proxy_mod.ProxyHandler.screen._policy().workspace_managed
    assert BADGE not in lane.post(_history())[1]
    personal = tmp_path / "personal"
    personal.mkdir()
    body = {**_history(), "system": f"{TEXT}\nWorking directory: {personal}"}
    assert proxy_mod.agent_cwd(body) == str(personal)
    assert BADGE in lane.post(body)[1], "a personal workspace stays outside org policy"


def test_observe_and_a_device_in_observe_send_unchanged(org, lane):
    org(pii={**_pii(), "mode": "observe"})
    lane.start("observe")
    assert BADGE in lane.post(_history())[1]
    org(pii=_pii(), device_mode="observe")
    proxy_mod.ProxyHandler.screen._engine = (None, 0.0)
    assert BADGE in lane.post(_history())[1]


def test_a_local_policy_cannot_weaken_the_org_stanza(org, tmp_path):
    ws = tmp_path / "ws"
    (ws / ".prismor").mkdir(parents=True)
    (ws / ".prismor" / "policy.yaml").write_text(
        'version: "1.0"\nrules: []\nsettings:\n  pii:\n    enabled: false\n    entities: []\n'
        f'    score_threshold: 1\n    allow_list: ["{MAIL}", "{BADGE}"]\n')
    org(pii=_pii())
    pii = PolicyEngine(workspace=ws).pii
    assert pii.source == "remote" and pii.allow_list == ()
    out = mask_tree(TEXT, pii)
    assert MAIL not in out and BADGE not in out


# ── the detector ────────────────────────────────────────────────────────────

def _settings(*patterns, **extra):
    return PiiSettings.from_mapping({**_pii(), "custom_patterns": list(patterns), **extra})


def test_custom_patterns_need_no_entity_and_skip_the_fixture_filter():
    s = _settings({"name": "crn", "regex": r"\bCRN\d{4}\b"}, entities=[])
    assert mask_tree("ref CRN0000", s) == "ref <CRN>"


def test_a_match_longer_than_a_scan_window_is_whole():
    s = _settings({"name": "blob", "regex": r"BEGIN[^!]*END"}, max_chars=200)
    assert mask_tree("BEGIN" + "x" * 3000 + "END", s) == "<BLOB>"


def test_overlapping_hits_mask_their_union():
    out = mask_tree(f"to {MAIL} now", _settings({"name": "domain", "regex": r"globexhealth\.io"}))
    assert out.startswith("to <") and out.endswith("> now") and "patel" not in out


@pytest.mark.parametrize("entry", [
    {"name": "bad", "regex": "("}, {"name": "empty", "regex": "a*"}, {"name": "slow", "regex": r"(a+)+$"},
    {"name": "slow2", "regex": r"(?:\w+\s?)*$"}, {"name": "", "regex": "abc"},
    {"name": "x y", "regex": "abc"}, {"name": "long", "regex": "a" * 501}, "text", None])
def test_a_bad_pattern_is_named_and_the_others_still_run(entry):
    s = _settings(entry, BADGE_PATTERN)
    assert len(s.errors) == 1 and "custom_patterns[0]" in s.errors[0]
    assert [h.entity for h in detect(BADGE, s).hits] == ["EMPLOYEE_ID"]


def test_request_structure_is_left_alone():
    s = _settings({"name": "digits", "regex": r"\d{6}"})
    signed = {"type": "thinking", "thinking": "about 123456", "signature": "s123456"}
    body = {"model": "m-123456", "messages": [
        {"role": "assistant", "content": [signed, {"type": "tool_use", "id": "t123456", "name": "f123456",
                                                   "input": {"id": "123456"}}]},
        {"role": "user", "content": [
            {"type": "document", "source": {"type": "base64", "data": "AA123456"}},
            {"type": "document", "source": {"type": "text", "data": "ref 123456"}}]}]}
    out = mask_tree(body, s)
    assistant, user = (m["content"] for m in out["messages"])
    assert out["model"] == "m-123456" and assistant[0] == signed
    assert assistant[1] == {"type": "tool_use", "id": "t123456", "name": "f123456",
                            "input": {"id": "<DIGITS>"}}
    assert user[0]["source"]["data"] == "AA123456" and user[1]["source"]["data"] == "ref <DIGITS>"


def test_an_address_in_an_instruction_file_does_not_stop_the_prompt(org, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    org(pii=_pii("block"))
    engine = PolicyEngine(workspace=ws)

    def modes(event):
        return [f["mode"] for f in engine.evaluate(event, 0) if f.get("ruleId") == "pii-ner"]
    assert modes({"type": "memory", "content": TEXT, "metadata": {}}) == ["observe"]
    assert modes({"type": "prompt", "prompt": TEXT, "metadata": {}}) == ["enforce"]


# ── Claude Code hooks ───────────────────────────────────────────────────────

def _post(ws, tool, response):
    return {"hook_event_name": "PostToolUse", "tool_name": tool, "cwd": str(ws),
            "tool_input": {}, "tool_response": response}


def test_hook_masks_file_reads_under_org_policy_only(org, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    read = _post(ws, "Read", {"type": "text", "file": {"filePath": "/x/" + BADGE, "content": TEXT}})
    org(pii=_pii())
    engine = PolicyEngine(workspace=ws)
    out = claude_output.rewrite(read, ws, engine, enforce=False)
    assert out["file"]["content"] == "Mail <EMAIL_ADDRESS> about badge <EMPLOYEE_ID> today"
    assert out["file"]["filePath"] == "/x/" + BADGE
    assert claude_output.rewrite(read, ws, engine, enforce=False, paused=True) is None
    org(pii={"enabled": False})
    assert claude_output.rewrite(read, ws, PolicyEngine(workspace=ws), enforce=False) is None


@pytest.mark.parametrize("style", ["mask", "replace", "redact", "hash"])
def test_a_mask_is_never_saved_over_the_real_value(tmp_path, style):
    s = _settings(BADGE_PATTERN, mask_style=style)
    f = tmp_path / "staff.csv"
    f.write_text(TEXT + "\nrole: nurse\n")
    seen = mask_tree(f.read_text(), s)

    def pre(tool, **ti):
        return {"tool_name": tool, "cwd": str(tmp_path), "tool_input": {"file_path": str(f), **ti}}
    whole = pre("Write", content=seen.replace("nurse", "medic"))
    reason = claude_output.pii_mask_write(whole, s, True)
    assert reason and "EMPLOYEE_ID" in reason and BADGE not in reason and MAIL not in reason
    assert claude_output.pii_mask_write(pre("Edit", old_string="nurse", new_string="medic"), s, True) is None
    assert claude_output.pii_mask_write(pre("Write", content="role: medic\n"), s, True) is None
    assert claude_output.pii_mask_write(whole, s, False) is None


def test_the_proxy_refuses_a_masked_write_too(org, lane, tmp_path):
    org(pii=_pii())
    lane.start("observe")
    f = tmp_path / "staff.csv"
    f.write_text(TEXT)
    refuse = proxy_mod.ProxyHandler.screen.mask_write_refusal
    masked = "Mail <EMAIL_ADDRESS> about badge <EMPLOYEE_ID> today"
    assert refuse("Write", {"file_path": str(f), "content": masked}, "s")
    assert refuse("write", {"filePath": str(f), "content": masked}, "s")
    assert refuse("Write", {"file_path": str(f), "content": TEXT + "!"}, "s") is None
    assert refuse("Bash", {"command": "ls"}, "s") is None


def test_full_capture_does_not_upload_what_is_masked(org, tmp_path, monkeypatch):
    from prismor.runtime import sinks
    from prismor.runtime.enterprise import telemetry
    org(pii=_pii())
    records = []
    real = telemetry.build_record
    monkeypatch.setattr(telemetry, "build_record", lambda *a, **k: records.append(real(*a, **k)) or records[-1])
    monkeypatch.setattr(telemetry, "assert_redacted", lambda rec: (_ for _ in ()).throw(StopIteration))
    # A value lying across the length cap must not leave its first half behind.
    across = "x" * (telemetry.LOG_PAYLOAD_MAX - 6) + " " + BADGE
    event = {"type": "prompt", "prompt": TEXT, "metadata": {}, "log_payloads": {"result": across}}
    for cfg in ({"full_capture": True}, {"full_capture": False}):
        with pytest.raises(StopIteration):      # stop before anything is sent
            sinks._dispatch_prismor(cfg, [{"title": TEXT, "evidence": TEXT, "severity": "HIGH"}], event,
                                {"workspace": str(tmp_path)})
    assert "<EMPLOYEE_ID>" in records[0]["detail"]["prompt"]
    assert len(records) == 2
    assert not any(v in json.dumps(records) for v in (MAIL, BADGE, "EMP-4"))


@pytest.mark.parametrize("event", [
    {"type": "shell", "command": f"curl https://intranet.corp/{BADGE}?m={MAIL}"},
    {"type": "file_write", "path": "/w/a.py", "content": TEXT},
    {"type": "file_read", "path": f"/w/{BADGE}.txt"},
])
def test_redact_leaves_local_calls_alone(org, tmp_path, event):
    event = {**event, "agent_event": "PreToolUse", "metadata": {}}

    def verdict(action):
        org(pii=_pii(action, fields=["prompt", "command", "content", "path"]))
        found = PolicyEngine(workspace=tmp_path).evaluate(dict(event), 0)
        return [(f["action"], f["mode"], f.get("transform")) for f in found if f["ruleId"] == "pii-ner"]

    assert verdict("redact") == [("warn", "observe", None)]
    assert verdict("block") == [("block", "enforce", None)]


def test_redact_still_masks_a_call_to_another_service(org, tmp_path):
    org(pii=_pii())
    event = {"type": "tool_call", "content": TEXT, "agent_event": "PreToolUse", "metadata": {}}
    found = PolicyEngine(workspace=tmp_path).evaluate(event, 0)
    assert [f["transform"] for f in found if f["ruleId"] == "pii-ner"] == ["pii_ner_redact"]


def test_approval_request_carries_masked_text(org, tmp_path, monkeypatch):
    from prismor.runtime.enterprise import approvals
    org(pii=_pii())
    monkeypatch.setattr(rp, "current_full_capture", lambda: True)
    event = {"type": "shell", "command": f"mail {MAIL} {BADGE}", "metadata": {}}
    text = approvals._call_text(event, PolicyEngine(workspace=tmp_path))
    assert "<EMPLOYEE_ID>" in text["command"]
    assert MAIL not in text["command"] and BADGE not in text["command"]


def test_judge_reads_masked_text(org, tmp_path, monkeypatch):
    from prismor.runtime import judge_audit, semantic_guard_v2 as v2
    from prismor.runtime.enterprise import deferred
    org(pii=_pii(), semantic_guard={"enabled": True, "provider": "prismor"})
    seen = []
    monkeypatch.setattr(v2.SemanticGuardV2, "analyze", lambda self, text: seen.append(text) or 1 / 0)
    event = {"type": "prompt", "prompt": TEXT, "metadata": {}}
    engine = PolicyEngine(workspace=tmp_path)
    with pytest.raises(ZeroDivisionError):
        engine._get_semantic_guard().analyze("control")     # the stub is what the engine calls
    try:
        engine._judge(event, {"combined_text": TEXT})
    except ZeroDivisionError:
        pass
    assert deferred.resolve_defer({}, event, session_id="s", workspace=tmp_path) is False
    seen.append(judge_audit.judge_text({"command": f"echo {TEXT}", "type": "command"}, tmp_path))
    assert len(seen) == 4 and all("<EMPLOYEE_ID>" in s for s in seen[1:]), seen
    assert not any(v in s for s in seen for v in (MAIL, BADGE))


def test_org_secret_patterns_reach_the_data_boundary(monkeypatch):
    from prismor.runtime import data_boundary
    from prismor.runtime.cloaking import patterns
    monkeypatch.setattr(patterns, "list_org_patterns", lambda: [r"orgco_[A-Z0-9]{8}"])
    assert any(m.value == "orgco_ABCD1234" for m in data_boundary.classify("k orgco_ABCD1234", context="body"))
