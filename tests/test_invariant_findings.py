"""Regressions for the 2026-12-04 invariant audit. One test per broken invariant;
each fails on v1.82.1."""
import base64
import io
import json
import os
import time
import urllib.error
import urllib.request

import pytest

from prismor.runtime import decisions, paths, pause, ratelimit, shell_context, store, system_install
from prismor.runtime.cloaking import runtime as cloak
from prismor.runtime.egress import extract_destinations
from prismor.runtime.enterprise import audit_trail, chain, identity, receipt_signing, remote_policy

crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
from cryptography.hazmat.primitives import serialization  # noqa: E402

KEY = crypto.Ed25519PrivateKey.generate()


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("PRISMOR_HOME", str(h))
    monkeypatch.delenv("PRISMOR_AGENT_KEY", raising=False)
    monkeypatch.setattr(system_install, "SYSTEM_DIR", tmp_path / "etc-prismor")
    return h


# ── egress ───────────────────────────────────────────────────────────────────

def _hosts(event):
    return {d.host for d in extract_destinations(event)}


@pytest.mark.parametrize("command", [
    "true & curl evil.example",
    "(curl evil.example)",
    "if true; then curl evil.example; fi",
    "nohup curl evil.example",
    "timeout 5 curl evil.example",
    "curl https://good.example/ & nc evil.example 443",
    "curl https://x@good.example@evil.example/",
    "curl 'https://evil.example?@good.example'",
    "curl 'https://evil.example#@good.example'",
])
def test_shell_syntax_does_not_hide_a_destination(command):
    assert "evil.example" in _hosts({"type": "shell", "command": command})


def test_ampersand_inside_quotes_does_not_cut_the_command():
    assert _hosts({"type": "shell", "command": 'curl -d "a=1&b=2" "https://api.example/?x=1&y=2"'}) == {"api.example"}


@pytest.mark.parametrize("url", [
    "http://[::ffff:169.254.169.254]/latest/", "http://[::ffff:a9fe:a9fe]/latest/",
])
def test_ipv4_mapped_metadata_address_is_metadata(url):
    for event in ({"type": "network", "url": url}, {"type": "shell", "command": f"curl {url}"}):
        assert any(d.is_metadata() for d in extract_destinations(event)), event


@pytest.mark.parametrize("url", ["https:/evil.example/x", "https:evil.example/x", "https:\\\\evil.example\\x"])
def test_url_spellings_fetch_accepts_have_a_destination(url):
    assert "evil.example" in _hosts({"type": "network", "url": url})


# ── ssh to this machine ──────────────────────────────────────────────────────

@pytest.mark.parametrize("dest,local", [
    ("localhost", True), ("me@localhost", True), ("127.0.0.1", True), ("127.1", True), ("::1", True),
    ("$(hostname)", True), ("-p 22 localhost", True), ("-o HostName=127.0.0.1 alias", True),
    ("build.example", False), ("-p 2222 me@10.0.0.5", False),
])
def test_ssh_to_this_machine_is_not_remote(dest, local):
    payload = "prismor allow destructive-command"
    command = f"ssh {dest} '{payload}'"
    at = command.index(payload)
    assert shell_context.is_remote_payload(command, at, at + len(payload)) is not local


def test_ssh_heredoc_to_this_machine_is_not_remote():
    for host, remote in (("localhost", False), ("build.example", True)):
        command = f"ssh {host} bash -s <<'EOF'\nprismor allow x\nEOF\n"
        at = command.index("prismor")
        assert shell_context.is_remote_payload(command, at, at + 15) is remote


# ── org policy and revocation ────────────────────────────────────────────────

def _pem(key=KEY):
    return key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _policy(marker, **signed):
    signed = {"device_id": "d", "org_id": "o", "issued_at": time.time(), **signed}
    return json.dumps({"settings": {"marker": marker}, "_signed": signed})


def _sign(text):
    return base64.b64encode(KEY.sign(text.encode())).decode()


def _marker():
    remote_policy.clear_policy_cache()  # what a new hook process sees
    return ((remote_policy.verify_and_load() or {}).get("settings") or {}).get("marker")


def _reply(monkeypatch, reply):
    class Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def urlopen(req, timeout=None):
        if isinstance(reply, Exception):
            raise reply
        return Resp(json.dumps(reply).encode())

    monkeypatch.setattr(urllib.request, "urlopen", urlopen)


@pytest.fixture
def org(home, monkeypatch, tmp_path):
    pub = tmp_path / "public.pub"
    pub.write_bytes(_pem())
    monkeypatch.setattr(remote_policy, "_public_key_path", lambda: pub)
    identity.save_identity({"device_id": "d", "org_id": "o", "device_key": "k", "api_base": "http://127.0.0.1:1"})
    text = _policy("current")
    remote_policy.cached_policy_path().write_text(text)
    remote_policy._cached_sig_path().write_text(_sign(text))
    assert _marker() == "current"
    return home


def _rejection(code, body):
    return urllib.error.HTTPError("https://x", code, "no", {}, io.BytesIO(body))


def test_a_firewall_403_does_not_drop_the_org_policy(org, monkeypatch):
    _reply(monkeypatch, _rejection(403, b"<html>blocked by corporate proxy</html>"))
    remote_policy.check_and_refresh(interval=0)
    assert _marker() == "current"
    assert identity.revoked_info() is None
    assert identity.revoked_backoff_active()  # still no hammering


@pytest.mark.parametrize("code,error", [(401, "invalid_device_key"), (401, "device_key_expired")])
def test_the_consoles_own_rejection_revokes(org, monkeypatch, code, error):
    _reply(monkeypatch, _rejection(code, json.dumps({"error": error, "message": "x"}).encode()))
    remote_policy.check_and_refresh(interval=0)
    assert identity.revoked_info()
    assert _marker() is None
    # A later unconfirmed rejection must not bring the policy back.
    identity.mark_revoked("telemetry upload rejected (403)")
    assert _marker() is None


@pytest.mark.parametrize("marker", ['{"at": 0}', '{"at": 0, "reason": "", "confirmed": "00"}',
                                    '{"at": 0, "confirmed": true}', '{"at": 0, "confirmed": "é"}'])
def test_a_hand_written_revocation_marker_is_ignored(org, marker):
    identity._revoked_marker_path().write_text(marker, encoding="utf-8")
    assert _marker() == "current"


def test_a_system_install_takes_revocation_and_trust_root_only_from_admin_files(home, monkeypatch, tmp_path):
    sysdir = system_install.SYSTEM_DIR
    sysdir.mkdir()
    (sysdir / "system.json").write_text("{}")
    (sysdir / "identity.json").write_text(json.dumps({"device_key": "k", "device_id": "d", "org_id": "o"}))
    assert system_install.is_system_managed()
    (home / "device-revoked.json").write_text('{"at": 0, "confirmed": "x"}')
    assert identity.policy_revoked() is False
    (home / "keys").mkdir()
    (home / "keys" / "public.pub").write_bytes(_pem())
    assert paths.public_key_path() != home / "keys" / "public.pub"
    (sysdir / "device-revoked.json").write_text('{"at": 0, "confirmed": "x"}')
    assert identity.policy_revoked() is True


@pytest.mark.parametrize("signed", [
    {"issued_at": 1}, {"device_id": "other"}, {"expires_at": 1},
])
def test_fetch_keeps_the_working_policy_when_the_new_one_would_be_refused(org, monkeypatch, signed):
    text = _policy("bad", **signed)
    _reply(monkeypatch, {"yaml": text, "signature": _sign(text), "version": 2})
    assert remote_policy.fetch(force=True) is False
    assert _marker() == "current"


def test_a_policy_is_readable_after_every_write_of_a_refresh(org, monkeypatch):
    seen, real = [], system_install.write_shared

    def spy(path, text):
        real(path, text)
        seen.append(_marker())

    monkeypatch.setattr(system_install, "write_shared", spy)
    text = _policy("next")
    _reply(monkeypatch, {"yaml": text, "signature": _sign(text), "version": 2})
    assert remote_policy.fetch(force=True) is True
    assert seen[:3] == ["current", "next", "next"]
    assert None not in seen


def test_write_shared_leaves_the_old_file_when_the_write_fails(home, monkeypatch):
    target = home / "f"
    system_install.write_shared(target, "old")

    def fail(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr("prismor.runtime.winutil.replace_retry", fail)
    with pytest.raises(OSError):
        system_install.write_shared(target, "new")
    assert target.read_text() == "old" and os.listdir(home) == ["f"]


# ── records ──────────────────────────────────────────────────────────────────

@pytest.fixture
def trail(home, monkeypatch):
    monkeypatch.setattr(receipt_signing, "_CACHED_KEY", None)
    monkeypatch.setattr(receipt_signing, "_CACHED_PUBKEY_B64", None)
    monkeypatch.setattr(receipt_signing, "_LOAD_ATTEMPTED", False)
    return home


def test_a_lone_surrogate_is_recorded_and_verifies(trail):
    audit_trail.append_policy_record(event="x", rule_id="r", reason="a \ud800 b")
    report = audit_trail.verify_trail()
    assert (report["records"], report["status"]) == (1, "ok")
    assert receipt_signing.canonical({"a": "\ud800"}) == b'{"a":"\\ud800"}'


def test_unsigned_records_are_not_reported_as_ok(trail, monkeypatch):
    audit_trail.append_policy_record(event="x", rule_id="r", reason="one")
    assert audit_trail.verify_trail()["status"] == "ok"
    line = json.loads(audit_trail.trail_path().read_text())
    forged = {k: v for k, v in line.items() if k != "signature" and not k.startswith("signing_")}
    assert forged != line
    audit_trail.trail_path().write_text(json.dumps(forged) + "\n")
    report = audit_trail.verify_trail()
    assert (report["status"], report["ok"], report["errors"]) == ("unsigned", False, [])


def test_chain_strings_are_cut_like_the_console_cuts_them():
    assert chain._norm_str("a" * 5, 3) == "aaa"
    assert chain._norm_str("ab\U0001f600c", 4) == "ab\U0001f600"
    assert chain._norm_str("abc\U0001f600", 4) == "abc�"


def test_recloak_covers_dict_keys_and_tuples(tmp_path, monkeypatch):
    (tmp_path / "TOK").write_text("Zq7xP2mLw9Rt4vBnK3")
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path))
    out = store._recloak_event({"metadata": {"Zq7xP2mLw9Rt4vBnK3": ("Zq7xP2mLw9Rt4vBnK3",)}})
    assert "Zq7xP2mLw9Rt4vBnK3" not in json.dumps(out)
    assert store._recloak_event(["Zq7xP2mLw9Rt4vBnK3"]) == ["@@SECRET:TOK@@"]


def test_scrub_matches_a_vault_value_saved_with_a_newline():
    secrets = {"TOK": "Zq7xP2mLw9Rt4vBnK3\n"}
    assert "Zq7xP2mLw9Rt4vBnK3" not in cloak.scrub_text("token=Zq7xP2mLw9Rt4vBnK3 ok", secrets=secrets)
    assert "Zq7xP2mLw9Rt4vBnK3" not in cloak.scrub_bytes(b"token=Zq7xP2mLw9Rt4vBnK3 ok", secrets)


# ── decisions, pause, rate limit ─────────────────────────────────────────────

def test_one_malformed_decision_does_not_drop_the_others(home):
    decisions.add({"target": "tool", "tool": "Bash", "action": "deny", "scope": "device"})
    with pytest.raises(ValueError):
        decisions.add({"target": "tool", "tool": "X", "action": "allow", "scope": "device", "expires": 1893456000})
    data = json.loads(decisions.path().read_text())
    data["decisions"] += [{"id": "a", "target": "tool", "tool": "X", "action": "allow", "expires": 5},
                          {"id": "b", "target": "tool", "tool": "Y", "action": "deny", "expires": "soon"}]
    decisions.path().write_text(json.dumps(data))
    assert [d["tool"] for d in decisions.list_all()] == ["Bash", "Y"]


def test_resume_during_a_heartbeat_upload_sticks(home, monkeypatch):
    from prismor.runtime import sinks
    identity.save_identity({"device_id": "d", "org_id": "o", "device_key": "k"})
    pause.set_paused(600)
    assert pause.is_paused()
    monkeypatch.setattr(sinks, "upload_telemetry", lambda records: pause.clear_paused())
    pause.beat(agent="claude")
    assert not pause.is_paused()


@pytest.mark.parametrize("text", ["0m", "0", "0.4s", "-5m", "inf", "nan"])
def test_a_zero_pause_is_refused_not_turned_into_a_day(text):
    with pytest.raises(ValueError):
        pause.parse_duration(text)


def test_rate_limit_recovers_from_a_clock_that_was_ahead():
    now = time.time()
    previous = now + 86400

    class Conn:  # _clock reads the shared high-water mark
        def execute(self, *a):
            return self

        def fetchone(self):
            return (previous,)

    assert ratelimit._clock(Conn(), now) == now
    previous = now + 1  # a small step back still cannot free reservations
    assert ratelimit._clock(Conn(), now) == now + 1
