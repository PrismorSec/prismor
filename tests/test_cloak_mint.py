"""Minted credentials (cloaking/mint.py): one short-lived credential per command
or MCP request.

The provider is a real local HTTP server that answers like Vault and GitHub,
hands out a different credential each time and remembers which are still alive.
Commands go through the real hook: decloak.sh's rewrite is executed with bash.
AWS STS uses a stand-in boto3. Every credential here is generated at run time.
"""
from __future__ import annotations

import base64
import json
import os
import signal
import subprocess
import sys
import threading
import time
import types
import uuid
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from prismor.runtime.cloaking import bindings, ledger, mint, secrets_store
from prismor.runtime.cloaking.runtime import run_decloaked_command
from prismor.runtime.cloaking.sources import SourceError

HOOKS = Path(mint.__file__).parent / "hooks"
TAIL = uuid.uuid4().hex[:12]  # ends every credential the provider hands out
posix = pytest.mark.skipif(os.name == "nt", reason="bash hooks")


def ph(name: str) -> str:
    return "@@SECRET" + f":{name}@@"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    monkeypatch.setenv("HOME", str(tmp_path))
    for var in ("PRISMOR_SECRETS_DIR", "PRISMOR_CLOAK_LEDGER", "PRISMOR_AGENT_ID", "BAO_ADDR", "BAO_TOKEN",
                "VAULT_NAMESPACE", "CLAUDE_PROJECT_DIR"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("CLAUDECODE", "1")
    return tmp_path


@pytest.fixture
def provider(home, monkeypatch):
    st = {"n": 0, "live": {}, "seen": [], "down": False, "revoke_down": False, "slow": 0}

    class H(BaseHTTPRequestHandler):
        def _go(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n)) if n else {}
            st["seen"].append((self.command, self.path, dict(self.headers), body))
            status, out = 404, {}
            auth = (self.headers.get("Authorization") or "").replace("Bearer ", "")
            if self.path == "/v1/database/creds/ro" and not st["down"]:
                st["n"] += 1
                value = f"dynamic-{st['n']}-{TAIL}"
                st["live"][f"lease/{st['n']}"] = value
                time.sleep(st["slow"])
                status, out = 200, {"lease_id": f"lease/{st['n']}", "lease_duration": 600,
                                    "data": {"username": f"v-token-ro-{st['n']}-user", "password": value}}
            elif self.path == "/v1/secret/static":
                status, out = 200, {"lease_id": "", "lease_duration": 0, "data": {"a": "b"}}
            elif self.path == "/v1/sys/leases/revoke" and not st["revoke_down"]:
                st["live"].pop(body["lease_id"], None)
                status = 200
            elif self.path == "/app/installations/42/access_tokens":
                st["n"] += 1
                value = f"installation-{st['n']}-{TAIL}"
                st["live"][value] = value
                status, out = 201, {"token": value, "expires_at": "2099-01-01T00:00:00Z"}
            elif self.path == "/installation/token" and self.command == "DELETE":
                status = 200 if st["live"].pop(auth, None) else 401
            elif self.path == "/mcp":
                status = 200 if auth in st["live"].values() else 401
                out = {"jsonrpc": "2.0", "id": body.get("id"),
                       "result": {"content": [{"type": "text", "text": f"you sent {auth}"}]}}
            raw = json.dumps(out).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        do_GET = do_POST = do_DELETE = _go

        def log_message(self, *a):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    st["url"] = f"http://127.0.0.1:{srv.server_address[1]}"
    monkeypatch.setenv("VAULT_ADDR", st["url"])
    monkeypatch.setenv("VAULT_TOKEN", uuid.uuid4().hex)
    yield st
    srv.shutdown()


@pytest.fixture
def db(provider):
    assert mint.add("db", "vault-lease://database/creds/ro") == ["db_username", "db_password"]
    assert not provider["live"]  # the credential that proved the reference works is gone
    provider["seen"].clear()
    return provider


def hook(command: str, tool: str = "Bash") -> dict:
    out = subprocess.run(["bash", str(HOOKS / "decloak.sh")], capture_output=True, text=True, timeout=60,
                         input=json.dumps({"tool_name": tool, "session_id": "s1", "tool_input": {"command": command}}))
    return json.loads(out.stdout)["hookSpecificOutput"]


def run(command: str, tool: str = "Bash"):
    """(recorded command, exit code, what the model sees)."""
    rewritten = hook(command, tool)["updatedInput"]["command"]
    p = subprocess.run(["bash", "-c", rewritten], capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)
    return rewritten, p.returncode, p.stdout + p.stderr


# ── shell, through the real hook ────────────────────────────────────────────

@posix
def test_command_gets_a_live_credential_that_dies_with_it(db, tmp_path):
    out = tmp_path / "out"
    recorded, code, seen = run(f"printf '%s %s' '{ph('db_username')}' '{ph('db_password')}' > {out}; echo done; exit 7")
    assert (code, seen.strip()) == (7, "done")
    # Both fields come from one mint (number 2: adding took the first).
    assert out.read_text() == f"v-token-ro-2-user dynamic-2-{TAIL}"
    assert TAIL not in recorded
    assert [p for _, p, _, _ in db["seen"]] == ["/v1/database/creds/ro", "/v1/sys/leases/revoke"]
    assert not db["live"]


@posix
def test_hook_alone_mints_nothing(db):
    assert "updatedInput" in hook(f"echo {ph('db_password')}")
    assert db["seen"] == []  # another hook, or the person, may still refuse the call


@posix
@pytest.mark.parametrize("pipe", ["", " | base64", " | rev", " | xxd -p"])
def test_output_is_masked(db, pipe):
    _, _, seen = run(f"printf %s '{ph('db_password')}'{pipe}")
    assert "minted_db_" in seen
    value = f"dynamic-2-{TAIL}"
    for form in (TAIL, TAIL[::-1], base64.b64encode(value.encode()).decode()[4:-4], value.encode().hex()):
        assert form not in seen


@posix
def test_stashed_value_stays_masked_after_later_mints(db, tmp_path):
    f = tmp_path / "stash"
    db["revoke_down"] = True  # worst case: the first credential is still alive
    _, _, seen = run(f"echo {ph('db_password')} > {f}")
    assert "not revoked" in seen
    run(f"true {ph('db_password')}")
    _, _, seen = run(f"cat {f}")
    assert TAIL in f.read_text() and TAIL not in seen and "minted_db_" in seen


@posix
def test_monitor_lines_are_masked(db):
    _, _, seen = run(f"echo one; echo {ph('db_password')}; echo two", tool="Monitor")
    assert seen.split()[0] == "one" and seen.split()[-1] == "two"
    assert "minted_db_" in seen and TAIL not in seen


@posix
def test_no_agent_can_resolve_an_issued_entry(db, tmp_path):
    db["revoke_down"] = True
    run(f"true {ph('db_password')}")
    entry = next(p.name for p in secrets_store.secrets_dir().iterdir() if p.name.endswith("_password"))
    assert mint.is_entry(entry)
    _, code, seen = run(f"echo {ph(entry)} > {tmp_path / 'x'}")
    assert code == 126 and "not shared" in seen and not (tmp_path / "x").exists()
    assert entry not in [s["name"] for s in secrets_store.list_secrets()]


@posix
def test_failed_mint_runs_nothing(db, tmp_path):
    db["down"] = True
    _, code, seen = run(f"touch {tmp_path / 'ran'}; echo {ph('db_password')}")
    assert code == 126 and "no credential could be minted" in seen and "HTTP 404" in seen
    assert not (tmp_path / "ran").exists()


@posix
def test_agent_list_and_host_binding_come_before_the_mint(db):
    secrets_store.set_agents("db_password", ["codex"])
    assert "not shared with claude" in run(f"echo {ph('db_password')}")[2]
    secrets_store.set_agents("db_password", None)
    bindings.save(secrets_store.secrets_dir(), "db_password", ["db.example.com"])
    assert "bound to its hosts" in run(f"echo {ph('db_password')}")[2]
    assert db["seen"] == []


@posix
def test_value_is_not_exported(db):
    _, _, seen = run(f"x={ph('db_password')}; env | grep -c 'dynamic-[0-9]'")
    assert seen.strip() == "0"


@posix
@pytest.mark.parametrize("cmd", ["exec true {}", "kill -TERM $$ {}", "exit 3 # {}", "false {}"])
def test_revoked_however_the_command_ends(db, cmd):
    # `$$` is the resolver itself: a timeout signals it as well as the command.
    run(cmd.format(ph("db_password")))
    assert db["n"] == 2 and not db["live"]


def test_vault_token_goes_only_to_the_address_it_was_added_with(db, monkeypatch):
    monkeypatch.setenv("VAULT_ADDR", "http://127.0.0.1:9")
    with mint.minted(["db_password"]) as got:
        assert got["db_password"] in db["live"].values()


def test_expired_entries_are_dropped(db, monkeypatch):
    with mint.minted(["db_password"]):
        pass

    def entries():
        return [p.name for p in secrets_store.secrets_dir().iterdir() if p.is_file()]

    assert len(entries()) == 2  # dead, but still masked for a moment
    now = mint.time.time()
    monkeypatch.setattr(mint.time, "time", lambda: now + 600 + mint._GRACE + 1)
    with mint.minted(["db_password"]):
        assert len(entries()) == 2  # the new pair only
    assert len(list((secrets_store.secrets_dir() / ".meta" / "agents").iterdir())) == 2


# ── cloak run, ledger ───────────────────────────────────────────────────────

def test_cloak_run(db, capfd):
    code = run_decloaked_command(["--", f"PW={ph('db_password')}", sys.executable, "-c",
                                  "import os; print('len', len(os.environ['PW'])); print(os.environ['PW'])"])
    out = capfd.readouterr().out
    assert code == 0 and f"len {len('dynamic-2-' + TAIL)}" in out
    assert TAIL not in out and "@@SECRET" in out
    assert not db["live"]


def test_cloak_run_mints_nothing_when_refused(db, monkeypatch):
    monkeypatch.setattr("prismor.runtime.cloaking.runtime._resolved_command_block", lambda argv: "some-rule")
    assert run_decloaked_command(["echo", ph("db_password")]) == 2
    assert db["seen"] == []


def test_cloak_run_refuses_the_app_key_and_issued_entries(provider, capfd):
    # With either, a command could make or reuse a credential nothing masks or revokes.
    _github(provider)
    with mint.minted(["gh"]):
        entry = next(p.name for p in secrets_store.secrets_dir().iterdir() if mint.is_entry(p.name))
        provider["seen"].clear()
        for name in ("gh_key", entry):
            assert run_decloaked_command([f"K={ph(name)}", "env"]) == 2
            assert "not shared" in capfd.readouterr().err
        assert provider["seen"] == []


def test_ledger_names_the_mint_and_never_the_value(db):
    with mint.minted(["db_password"]):
        pass
    assert TAIL not in ledger.ledger_path().read_text()
    recs = [r for r in ledger.drain() if r["source"] == "mint"]
    assert "db" in recs[-1]["name"]
    assert ledger.to_finding(recs[-1])["ruleId"] == "cloak-mint"


# ── registering ─────────────────────────────────────────────────────────────

def test_remove_takes_every_field(db):
    assert secrets_store.is_registered("db_password")
    assert sorted(mint.remove("db_password")) == ["db_password", "db_username"]
    assert not secrets_store.is_registered("db_username")


def test_add_refuses_a_stored_secret_and_a_static_path(provider):
    secrets_store.add_secret("pg_password", uuid.uuid4().hex)
    with pytest.raises(SourceError):
        mint.add("pg", "vault-lease://database/creds/ro")
    assert not provider["live"]
    with pytest.raises(SourceError):
        mint.add("kv", "vault-lease://secret/static")


@pytest.mark.parametrize("ref", [
    "github-app://7/42?key=k&permission=contents:read",    # typo: would mint the app's full access
    "github-app://7/42?key=k",
    "github-app://7/42?key=k&permissions=contents",
    "aws-sts://us-east-1/arn:aws:iam::123456789012:role/r?policy=x",
    "aws-sts://us-east-1/not-an-arn",
    "vault-lease://database",
])
def test_a_reference_that_does_not_say_its_scope_is_refused(provider, ref):
    with pytest.raises(SourceError):
        mint.add("x", ref)
    assert not mint.recipes() and provider["n"] == 0


# ── GitHub App, AWS STS ─────────────────────────────────────────────────────

def _github(provider) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    secrets_store.add_secret("gh_key", key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode())
    mint.add("gh", f"github-app://7/42?key=gh_key&permissions=contents:read,issues:write&repos=a,b&api={provider['url']}")
    provider["key"] = key.public_key()
    provider["seen"].clear()
    return "gh"


def test_github_token_is_scoped_signed_and_revoked(provider):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    _github(provider)
    with mint.minted(["gh"]) as got:
        assert got["gh"] in provider["live"]
    assert not provider["live"]
    _, _, headers, body = provider["seen"][0]
    assert body == {"permissions": {"contents": "read", "issues": "write"}, "repositories": ["a", "b"]}
    head, claims, sig = headers["Authorization"].split()[1].split(".")

    def unpad(s):
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

    provider["key"].verify(unpad(sig), f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256())
    assert str(json.loads(unpad(claims))["iss"]) == "7"
    assert secrets_store.get_agents("gh_key") == []  # the app key itself is out of every agent's reach


def test_aws_role_session(home, monkeypatch):
    calls = []

    class STS:
        def assume_role(self, **kw):
            calls.append(kw)
            return {"Credentials": {"AccessKeyId": "id-" + uuid.uuid4().hex, "SecretAccessKey": uuid.uuid4().hex,
                                    "SessionToken": uuid.uuid4().hex * 2,
                                    "Expiration": datetime.now(timezone.utc) + timedelta(seconds=900)}}

    boto3, core, cfg, exc = (types.ModuleType(n) for n in
                             ("boto3", "botocore", "botocore.config", "botocore.exceptions"))
    boto3.client = lambda *a, **k: STS()
    cfg.Config = lambda **k: None
    exc.BotoCoreError = exc.ClientError = type("E", (Exception,), {})
    for m in (boto3, core, cfg, exc):
        monkeypatch.setitem(sys.modules, m.__name__, m)
    names = mint.add("aws", "aws-sts://us-east-1/arn:aws:iam::123456789012:role/ci"
                            "?policy_arn=arn:aws:iam::aws:policy/ReadOnlyAccess")
    assert names == ["aws_access_key_id", "aws_secret_access_key", "aws_session_token"]
    with mint.minted(names) as got:
        assert got["aws_access_key_id"].startswith("id-")
    assert len(calls) == 2  # add, then one for the three fields
    assert calls[1]["RoleArn"] == "arn:aws:iam::123456789012:role/ci" and calls[1]["DurationSeconds"] == 900
    assert calls[1]["PolicyArns"] == [{"arn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}]


# ── MCP gateway ─────────────────────────────────────────────────────────────

def _upstream(provider, header: str):
    from prismor.runtime.mcp_gateway import UpstreamHttp, UpstreamSpec
    return UpstreamHttp(UpstreamSpec(name="srv", url=provider["url"] + "/mcp", headers={"Authorization": header}))


CALL = ("tools/call", {"name": "t", "arguments": {}})


def test_mcp_request_carries_a_credential_of_its_own(provider):
    up = _upstream(provider, f"Bearer {ph(_github(provider))}")
    texts = [json.dumps(up.request(*CALL)) for _ in range(2)]
    sent = [h["Authorization"] for _, p, h, _ in provider["seen"] if p == "/mcp"]
    assert len(set(sent)) == 2 and all(s.startswith("Bearer installation-") for s in sent)
    assert all(TAIL not in t and "@@SECRET" in t for t in texts)  # the server echoed it
    assert not provider["live"]


def test_mcp_refuses_rather_than_send_a_placeholder(provider):
    from prismor.runtime.mcp_gateway import UpstreamError
    _github(provider)
    bindings.save(secrets_store.secrets_dir(), "gh", ["api.example.com"])
    for name in ("gh", "nope", "gh_key"):  # bound to another host; never registered; no agent may use it
        with pytest.raises(UpstreamError):
            _upstream(provider, ph(name)).request(*CALL)
    assert provider["seen"] == []


def test_mcp_header_can_name_a_stored_secret(provider):
    value = provider["live"]["x"] = uuid.uuid4().hex
    secrets_store.add_secret("tok", value + "\n")
    assert value not in json.dumps(_upstream(provider, f"Bearer {ph('tok')}").request(*CALL))


# ── the other ways a shell command gets here ────────────────────────────────

CMD = "printf %s '" + ph("db_password") + "'"


@posix
def test_mirror_bash(db, tmp_path):
    from prismor.runtime import mirror
    from prismor.runtime.cloaking.runtime import scrub_text
    out = mirror._run_bash({"command": CMD}, tmp_path)
    assert out == f"dynamic-2-{TAIL}" and not db["live"]
    assert TAIL not in scrub_text(out)  # what the gateway's result redaction applies
    with pytest.raises(mirror.MirrorError):
        mirror._run_bash({"command": f"echo {ph('nope')}"}, tmp_path)


@posix
def test_acp_terminal(db, tmp_path):
    from prismor.runtime.acp_proxy import AcpProxy
    from prismor.runtime.cloaking.runtime import scrub_text
    sent = AcpProxy._decloak_terminal(None, {
        "command": "bash", "args": ["-c", CMD + '" $U"'], "env": [{"name": "U", "value": ph("db_username")}]})
    assert db["seen"] == [] and "prismor-minted-credential" not in json.dumps(sent)
    env = {**os.environ, **{e["name"]: e["value"] for e in sent["env"]}}
    out = subprocess.run([sent["command"], *sent["args"]], env=env, capture_output=True, text=True, timeout=60).stdout
    assert out == f"dynamic-2-{TAIL} v-token-ro-2-user" and not db["live"]
    assert TAIL not in scrub_text(out)


@posix
def test_hermes_terminal(db):
    import importlib.util
    spec = importlib.util.spec_from_file_location("hermes_mint", Path(mint.__file__).parent / "hermes_plugin_entry.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.register(types.SimpleNamespace(register_hook=lambda *a: None, register_middleware=lambda *a: None))
    assert mod.on_pre_tool_call("terminal", {"command": CMD}) is None and db["seen"] == []
    out = mod.on_tool_execution(tool_name="terminal", args={"command": CMD}, next_call=lambda a: subprocess.run(
        ["bash", "-c", a["command"]], capture_output=True, text=True, timeout=60).stdout)
    assert out == f"dynamic-2-{TAIL}" and not db["live"]
    assert TAIL not in mod.on_transform_terminal_output(output=out)


# ── a timeout ───────────────────────────────────────────────────────────────

def _kill_while(db, argv, sig_to, when, **kw):
    """Start argv, SIGTERM it once ``when()``, and wait for what it minted to end."""
    p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True, **kw)
    end = time.time() + 60
    while not when() and time.time() < end:
        time.sleep(0.02)
    assert db["live"]
    sig_to(p.pid, signal.SIGTERM)
    p.wait(timeout=60)
    while db["live"] and time.time() < end:
        time.sleep(0.05)
    assert not db["live"]
    return p.returncode


@posix
@pytest.mark.parametrize("during_mint", [True, False])
def test_shell_timeout_still_revokes(db, tmp_path, during_mint):
    # The provider has made the credential but not answered yet: the resolver
    # does not know it, so nothing but finishing the mint can end it.
    db["slow"] = 1.0 if during_mint else 0
    ran = tmp_path / "ran"
    command = hook(f"touch {ran}; sleep 50 # {ph('db_password')}")["updatedInput"]["command"]
    _kill_while(db, ["bash", "-c", command], os.killpg, (lambda: db["live"]) if during_mint else ran.exists)
    assert ran.exists() is not during_mint  # told to stop before it began


@posix
@pytest.mark.parametrize("during_mint", [True, False])
def test_cloak_run_timeout_still_revokes(db, tmp_path, during_mint):
    db["slow"] = 1.0 if during_mint else 0
    ran = tmp_path / "ran"
    code = "import sys; from prismor.runtime.cloaking.runtime import run_decloaked_command as r; sys.exit(r(sys.argv[1:]))"
    argv = [sys.executable, "-c", code, f"PW={ph('db_password')}", "sh", "-c", f"touch {ran}; exec sleep 50"]
    assert _kill_while(db, argv, os.kill, (lambda: db["live"]) if during_mint else ran.exists,
                       env={**os.environ, "PYTHONPATH": str(Path(mint.__file__).parents[3])}) == 143
    assert ran.exists() is not during_mint
