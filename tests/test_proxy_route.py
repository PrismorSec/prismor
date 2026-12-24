"""Org-managed proxy routing: on writes our values, off takes only ours out, and
an unknown policy changes nothing. The last test runs the real thing: hooks, a
test-signed policy from a mock console, a background proxy and a mock provider."""
import base64
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from prismor.runtime.enterprise import proxy_route as pr

URL = "http://127.0.0.1:7081/_prismor/"
REPO = Path(__file__).resolve().parent.parent


@pytest.fixture(params=[True, False], ids=["zstd", "no-zstd"])
def home(tmp_path, monkeypatch, request):
    # Both answers everywhere: which one is real depends on the Python running this.
    monkeypatch.setattr(pr, "_can_read_zstd", lambda: request.param)
    for k in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "T3CODE_HOME", "ANTHROPIC_BASE_URL", "PRISMOR_AGENT_KEY", *pr._HOST):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    monkeypatch.setattr(pr, "_real_hooked", pr._hooked, raising=False)
    monkeypatch.setattr(pr, "_hooked", lambda agent: True)
    for d in (".claude", ".codex", ".prismor"):
        (tmp_path / d).mkdir()
    return tmp_path


def _routed(home):
    c = json.loads((home / ".claude/settings.json").read_text())
    return (c.get("env") or {}).get("ANTHROPIC_BASE_URL"), (home / ".codex/config.toml").read_text()


CODEX = '# mine\nmodel = "x"\n\n[features]\nhooks = true\n\n[mcp_servers.a]\ncommand = "b"\n'


def test_on_then_off_gives_back_the_original_files(home):
    claude = json.dumps({"model": "é", "env": {"FOO": "1"}}, indent=2, ensure_ascii=False) + "\n"
    (home / ".claude/settings.json").write_text(claude, encoding="utf-8")
    (home / ".codex/config.toml").write_text(CODEX)
    assert pr.set_routes(7081) == {"claude": [""], "codex": [""]}
    url, codex = _routed(home)
    assert url == URL + "claude"
    from prismor.runtime.hooks import _toml_loads
    assert _toml_loads(codex)["openai_base_url"] == URL + "codex/v1"
    pr.set_routes(7082)     # the port moved: replaced, not added
    assert _routed(home)[1].count("openai_base_url") == 1 and ":7082/" in _routed(home)[0]
    pr.set_routes(None)
    assert (home / ".claude/settings.json").read_text(encoding="utf-8") == claude
    assert (home / ".codex/config.toml").read_text() == CODEX


def test_off_keeps_what_changed_meanwhile(home):
    (home / ".codex/config.toml").write_text(CODEX)
    pr.set_routes(7081)
    p = home / ".claude/settings.json"
    c = json.loads(p.read_text())
    c["model"] = "new"
    p.write_text(json.dumps(c))
    q = home / ".codex/config.toml"
    # Codex rewrites the file itself; a lost comment must not strand our address.
    # (Only the first mark: an unmarked `= false` could be the user's, so it stays.)
    q.write_text(q.read_text().replace(pr._MARK, "", 1).replace('"x"', '"y"'))
    pr.set_routes(None)
    assert json.loads(p.read_text()) == {"model": "new"}
    assert q.read_text() == CODEX.replace('"x"', '"y"')


def test_custom_urls_and_cloud_providers_are_left_alone(home):
    p, q = home / ".claude/settings.json", home / ".codex/config.toml"
    for claude, codex, why in (
            ({"env": {"ANTHROPIC_BASE_URL": "https://gw.corp"}}, 'openai_base_url = "https://gw.corp"\n', "custom_url"),
            ({"env": {"CLAUDE_CODE_USE_BEDROCK": "1"}}, 'model_provider = "azure"\n', "cloud_provider"),
            (None, "not = = toml", "unreadable")):
        p.write_text(json.dumps(claude) if claude else "{broken")
        q.write_text(codex)
        before = p.read_bytes(), q.read_bytes()
        assert pr.set_routes(7081) == {"claude": [why], "codex": [why]}
        pr.set_routes(None)
        assert (p.read_bytes(), q.read_bytes()) == before


def test_no_global_hook_means_no_route(home, monkeypatch):
    pr.set_routes(7081)
    monkeypatch.setattr(pr, "_hooked", lambda agent: agent == "claude")
    assert pr.set_routes(7081) == {"claude": [""], "codex": ["no_hook"]}
    assert "openai_base_url" not in _routed(home)[1]


def test_every_account_folder_and_a_symlinked_file(home, monkeypatch):
    work = home / ".claude-work"
    work.mkdir()
    (work / ".claude.json").write_text("{}")
    real = home / "dotfiles.json"
    real.write_text("{}")
    (home / ".claude/settings.json").symlink_to(real)
    assert pr.set_routes(7081)["claude"] == ["", ""]
    assert (home / ".claude/settings.json").is_symlink() and URL in real.read_text()
    assert URL in (work / "settings.json").read_text()


_FALSE = "enable_request_compression = false"


@pytest.mark.parametrize("eol", ["\n", "\r\n"], ids=["lf", "crlf"])
@pytest.mark.parametrize("home", [False], indirect=True)
@pytest.mark.parametrize("before, routed", [
    ("", True),
    ('model = "x"\n', True),
    ('model = "x"', True),                                      # no newline at the end
    ('# mine\n[tui]\ntheme = "a"\n', True),
    (CODEX, True),
    ('[ features ]  # mine\n\n[tui]\n', True),
    ('model = "x"\n[features]', True),
    ("features.hooks = true\n[tui]\n", True),
    ("[features.multi_agent_v2]\nenabled = true\n", True),
    (f"[features]\n{_FALSE}\n", True),                         # already off: theirs to keep
    (f"features.{_FALSE}\n", True),
    (f"features = {{ {_FALSE} }}\n", True),
    ("[features]\nenable_request_compression = true\n", False),
    ("features.enable_request_compression = true\n", False),
    ("features = { enable_request_compression = true }\n", False),
    ("features = { hooks = true }\n", False),                   # no line of ours can extend it
])
def test_python_that_cannot_read_zstd_turns_codex_compression_off(home, before, routed, eol):
    from prismor.runtime.hooks import _toml_loads
    q = home / ".codex/config.toml"
    original = before.replace("\n", eol).encode()
    q.write_bytes(original)
    assert pr.set_routes(7081)["codex"] == ["" if routed else "compressed"]
    on = q.read_bytes()
    if routed:
        want = _toml_loads(before)
        want["openai_base_url"] = URL + "codex/v1"
        want.setdefault("features", {})["enable_request_compression"] = False
        assert _toml_loads(on.decode()) == want
        assert eol.encode() not in original or eol == "\n" or on.count(b"\n") == on.count(b"\r\n") == on.count(b"\r")
    else:
        assert on == original
    pr.set_routes(7081)
    assert q.read_bytes() == on     # the proxy repeats this every 30 s
    pr.set_routes(None)
    assert q.read_bytes() == original


@pytest.mark.parametrize("home", [False], indirect=True)
def test_a_codex_feature_turned_on_while_routed_survives_off(home):
    from prismor.runtime.hooks import _ensure_codex_hooks_feature_enabled, _toml_loads
    q = home / ".codex/config.toml"
    q.write_text('model = "x"\n')
    pr.set_routes(7081)
    # Where `codex features enable goals` puts it.
    q.write_text(q.read_text().replace('model =', 'features.goals = true\nmodel ='))
    _ensure_codex_hooks_feature_enabled(q)      # our own writer, next to our own line
    once = q.read_text()
    _ensure_codex_hooks_feature_enabled(q)
    assert q.read_text() == once
    assert pr.set_routes(7081)["codex"] == [""]
    pr.set_routes(None)
    assert _toml_loads(q.read_text()) == {"model": "x", "features": {"goals": True, "hooks": True}}


def test_unknown_policy_changes_nothing_and_off_restores(home, monkeypatch):
    pr._update(on=True, port=7081, token="t")
    monkeypatch.setattr(pr, "healthy", lambda *a, **k: True)
    pr.set_routes(7081)
    monkeypatch.setattr(pr, "desired", lambda: None)
    pr.reconcile()
    assert _routed(home)[0]
    monkeypatch.setattr(pr, "desired", lambda: False)
    pr.reconcile()
    assert _routed(home) == (None, "") and pr.status() is None


def test_a_dead_proxy_is_restarted_even_when_the_policy_cannot_be_read(home, monkeypatch):
    spawned = []
    monkeypatch.setattr(pr, "_spawn", lambda: spawned.append(1))
    monkeypatch.setattr(pr, "desired", lambda: None)
    pr.reconcile()
    assert not spawned              # never routed: nothing to keep alive
    pr._update(on=True, port=1, token="t")
    pr.reconcile()
    assert spawned
    # Off: only a session that still holds the address needs it.
    monkeypatch.setattr(pr, "desired", lambda: False)
    pr._update(".seen", codex={"open": time.time()})
    spawned.clear()
    pr.reconcile("other")
    assert not spawned
    pr.reconcile("open")
    assert spawned


def test_off_reaches_a_folder_only_another_terminal_can_find(home, monkeypatch):
    other = home / "elsewhere"
    other.mkdir()
    monkeypatch.setenv("CODEX_HOME", str(other))
    pr.set_routes(7081)
    monkeypatch.delenv("CODEX_HOME")
    pr.set_routes(7081)
    assert "openai_base_url" in (other / "config.toml").read_text()
    pr.set_routes(None)
    assert (other / "config.toml").read_text() == "" and not pr._read()["paths"]["codex"]


def test_a_gateway_exported_in_the_shell_is_left_alone(home, monkeypatch):
    monkeypatch.setattr(pr, "desired", lambda: True)
    monkeypatch.setattr(pr, "healthy", lambda *a, **k: True)
    pr._update(port=7081, token="t")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://gw.corp")
    pr.on_hook("claude", "SessionStart", "s")
    assert not _json_url(home) and pr.status()["agents"] == {"claude": "custom_url", "codex": "waiting"}
    monkeypatch.delenv("ANTHROPIC_BASE_URL")
    pr.on_hook("claude", "SessionStart", "s")       # another terminal without it: still theirs
    assert not _json_url(home)
    pr._update(shell_url=time.time() - pr.SHELL_URL_KEEP - 1)
    pr.on_hook("claude", "SessionStart", "s")       # a week without it: gone
    assert _json_url(home)


def test_a_proxy_that_never_starts_is_reported(home, monkeypatch):
    monkeypatch.setattr(pr, "desired", lambda: True)
    monkeypatch.setattr(pr, "_spawn", lambda: False)
    pr.reconcile()
    assert pr.status() is None      # give it a minute
    pr._update(wanted=time.time() - pr.START_GRACE - 1)
    assert pr.status() == {"up": False, "agents": {"claude": "not_started", "codex": "not_started"}}
    assert not _json_url(home)


def test_a_repo_policy_cannot_turn_it_on(home, monkeypatch):
    from prismor.runtime.enterprise import remote_policy as rp
    monkeypatch.setattr(pr._identity, "load_identity", lambda: {"device_id": "d"})
    monkeypatch.setattr(pr._identity, "policy_revoked", lambda: False)
    for policy, want in ((None, None), ({"settings": {}}, False),
                         ({"settings": {"llm_proxy": {"enabled": "yes"}}}, False),
                         ({"settings": {"llm_proxy": {"enabled": True}}}, True)):
        monkeypatch.setattr(rp, "verify_and_load", lambda: policy)
        assert pr.desired() is want
    monkeypatch.setattr(pr._identity, "policy_revoked", lambda: True)
    assert pr.desired() is False


def test_status_is_evidence_not_config(home, monkeypatch):
    monkeypatch.setattr(pr, "healthy", lambda *a, **k: True)
    monkeypatch.setattr(pr, "_open", lambda port: True)
    pr._update(on=True, port=1, token="t", reasons={"claude": [""], "codex": ["custom_url"]})
    assert pr.status()["agents"] == {"claude": "waiting", "codex": "custom_url"}
    pr.on_hook("claude", "PreToolUse", "s1")
    assert pr.status()["agents"]["claude"] == "bypassed"
    pr._update(".seen", claude={"s2": time.time()})
    assert pr.status()["agents"]["claude"] == "partial"
    pr._update(".seen", claude={"s1": time.time(), "s2": time.time()})
    assert pr.status()["agents"]["claude"] == "routed"


def test_uninstalling_the_hooks_and_logging_out_restore(home, monkeypatch):
    from prismor.runtime import hooks
    monkeypatch.setattr(pr, "_hooked", pr._real_hooked)
    hooks.install_hooks(repo_root=REPO, workspace=home, agent="claude", scope="global", mode="observe")
    pr.set_routes(7081, ("claude",))
    assert _json_url(home)
    hooks.uninstall_hooks(repo_root=REPO, workspace=home, agent="claude", scope="global")
    assert not _json_url(home)

    hooks.install_hooks(repo_root=REPO, workspace=home, agent="claude", scope="global", mode="observe")
    (home / ".prismor/identity.json").write_text(json.dumps({"device_key": "k", "device_id": "d", "org_id": "o"}))
    pr.set_routes(7081, ("claude",))
    pr._update(on=True, port=1, token="t")
    from prismor.runtime.cli import _cmd_logout
    _cmd_logout(None)
    assert not _json_url(home) and pr.status() is None


def _json_url(home):
    p = home / ".claude/settings.json"
    return p.exists() and (json.loads(p.read_text()).get("env") or {}).get("ANTHROPIC_BASE_URL")


def test_another_program_on_the_port_is_not_ours(home):
    class Echo(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"proof": "x"}')

        def log_message(self, *a):
            pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        assert not pr.healthy({"port": server.server_address[1], "token": "t"})
    finally:
        server.shutdown()


# ── the whole path ──────────────────────────────────────────────────────────

class _Console:
    """A mock console (version + signed policy) and a mock provider, one port."""

    def __init__(self, priv):
        self.enabled, self.version, self.calls = False, 1, []
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def _go(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.path.startswith("/api/policy/version"):
                    out = {"version": outer.version}
                elif self.path.startswith("/api/policy/resolve"):
                    yaml = (f"version: '1.0'\n_signed: {{device_id: d1, org_id: o1, issued_at: {int(time.time())}}}\n"
                            "settings:\n  pii: {enabled: true, mode: enforce, action: redact, entities: [EMAIL_ADDRESS]}\n"
                            f"  llm_proxy: {{enabled: {str(outer.enabled).lower()}}}\n")
                    out = {"yaml": yaml, "version": outer.version,
                           "signature": base64.b64encode(priv.sign(yaml.encode())).decode()}
                elif self.path.startswith("/api/"):
                    out = {"ok": True}
                else:
                    outer.calls.append((self.path, self.headers.get("authorization"), body))
                    out = {"id": "m", "type": "message", "role": "assistant", "model": "m",
                           "content": [{"type": "text", "text": "ok"}], "usage": {}}
                data = json.dumps(out).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            do_GET = do_POST = _go
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def switch(self, on):
        self.enabled, self.version = on, self.version + 1


def _until(check, seconds=20):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if check():
            return True
        time.sleep(0.2)
    return False


@pytest.mark.skipif(os.name == "nt", reason="stops the background proxy with a POSIX signal")
@pytest.mark.parametrize("home", [True], indirect=True)     # its processes find out for themselves
def test_the_console_switch_routes_and_restores_with_no_manual_step(home):
    ed = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    from cryptography.hazmat.primitives import serialization as ser
    from http.client import HTTPConnection
    from urllib.parse import urlsplit
    priv = ed.Ed25519PrivateKey.generate()
    console = _Console(priv)
    ph = home / ".prismor"
    (ph / "keys").mkdir()
    (ph / "keys/public.pub").write_bytes(priv.public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))
    (ph / "identity.json").write_text(json.dumps(
        {"device_id": "d1", "org_id": "o1", "device_key": "k", "api_base": console.url}))
    (ph / "proxy-route.upstreams.json").write_text(json.dumps(
        {"upstreams": {n: {"base_url": console.url} for n in ("anthropic", "openai", "chatgpt")}}))
    (home / ".codex/config.toml").write_text(CODEX)
    env = {**os.environ, "PRISMOR_HOOKD": "0", "PRISMOR_POLICY_REFRESH_SECONDS": "5", "PYTHONPATH": str(REPO)}
    cli = [sys.executable, "-m", "prismor.runtime.immunity_cli"]

    def hook(event="SessionStart", agent="claude", **kw):
        (ph / "remote-policy.check").unlink(missing_ok=True)
        return subprocess.run([*cli, "hook-dispatch", "--agent", agent, "--workspace", str(home), "--mode", "observe"],
                              input=json.dumps({"hook_event_name": event, "session_id": "s1", "cwd": str(home), **kw}),
                              env=env, cwd=home, capture_output=True, text=True, timeout=60)

    for agent in ("claude", "codex"):
        done = subprocess.run([*cli, "install-hooks", "--agent", agent, "--scope", "global", "--mode", "observe"],
                              env=env, cwd=home, capture_output=True, text=True, timeout=60)
        assert done.returncode == 0, done.stderr
    original = (home / ".claude/settings.json").read_text(), (home / ".codex/config.toml").read_text()
    try:
        hook()
        assert not (ph / "proxy-route.json").exists()       # setting off: nothing started

        console.switch(True)
        out = hook()
        assert _until(lambda: _routed(home)[0] and "openai_base_url" in _routed(home)[1]), (
            out.stderr, sorted(p.name for p in ph.iterdir()))

        secret = "AKIA" + "Q3EGRJ7XKWP2MZTN"

        def call(url, path, **headers):
            u = urlsplit(url)
            c = HTTPConnection(u.hostname, u.port, timeout=20)
            text = f"use {secret} and mail jane.roe@acme-corp.com please"
            c.request("POST", u.path + path, json.dumps(
                {"model": "m", "messages": [{"role": "user", "content": text}], "input": text}),
                      {"Content-Type": "application/json", "Authorization": "Bearer login", **headers})
            return c.getresponse().status
        claude_url = _routed(home)[0]
        assert call(claude_url, "/v1/messages", **{"X-Claude-Code-Session-Id": "s1"}) == 200
        codex_url = claude_url.replace("/claude", "/codex/v1")
        assert call(codex_url, "/responses", **{"chatgpt-account-id": "a", "session-id": "s2"}) == 200
        assert call(codex_url, "/responses", **{"session-id": "s3"}) == 200
        assert [c[0] for c in console.calls] == ["/v1/messages", "/backend-api/codex/responses", "/v1/responses"]
        assert {c[1] for c in console.calls} == {"Bearer login"}     # the agent's own login, untouched
        assert all(b"please" in c[2] and secret.encode() not in c[2]
                   and b"jane.roe" not in c[2] for c in console.calls)
        assert pr.status() == {"up": True, "agents": {"claude": "routed", "codex": "routed"}}

        # Killed: the next prompt brings it back before the model is called.
        import signal
        old = pr._read()["pid"]
        os.kill(old, signal.SIGKILL)
        pr._update(spawned_at=0)
        assert _until(lambda: not pr._open(pr._read()["port"]), 5)
        hook("UserPromptSubmit", prompt="hi")
        assert pr.healthy() and pr._read()["pid"] != old

        console.switch(False)
        hook()
        assert ((home / ".claude/settings.json").read_text(), (home / ".codex/config.toml").read_text()) == original
        assert call(claude_url, "/v1/messages") == 200      # a session that is still open keeps working
    finally:
        import signal
        try:
            os.kill(int(pr._read().get("pid") or 0) or 2 ** 30, signal.SIGTERM)
        except OSError:
            pass
        console.server.shutdown()
