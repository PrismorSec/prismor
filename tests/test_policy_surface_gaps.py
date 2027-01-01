"""Places where a broken file, an odd request or a redirect skipped the policy."""
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

from prismor.runtime import chatgpt_logs, iam, mirror
from prismor.runtime.eval_server import EvalHandler, _ThreadingHTTPServer
from prismor.runtime.mcp_gateway import Gateway, _spec_from_entry
from prismor.runtime.principal import Subject
from prismor.runtime.runtime import evaluate_tool_call
from prismor.runtime.unblock import format_unblock

ROOT = Path(__file__).resolve().parent.parent
BOB = Subject(user_id="bob", source="explicit")
VALID = "agents:\n  user:bob:\n    allowed_tools: ['*']\n    deny_tools: [run_shell]\n"
BROKEN = "agents:\n  user:bob:\n    allowed_tools: ['*']\n        deny_tools: [run_shell]\n"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    for key in [k for k in os.environ if k.startswith("PRISMOR")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home" / ".prismor"))
    iam._CONFIG_CACHE.clear()
    work = tmp_path / "work"
    (work / ".prismor").mkdir(parents=True)
    return work


def _serve(handler):
    srv = _ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


# ── iam.yaml ─────────────────────────────────────────────────────────────────

def _decide(ws, tool="run_shell", mode="enforce", subject=BOB, etype="shell"):
    field = {"shell": "command", "file_read": "path"}[etype]
    return evaluate_tool_call(
        event={"type": etype, field: "notes.txt", "agent_event": "PreToolUse",
               "metadata": {"tool_name": tool, "framework": "sdk"}},
        workspace=ws, agent="sdk", mode=mode, session_id="s", subject=subject, record=False)


def _iam_file(ws, text):
    path = ws / ".prismor" / "iam.yaml"
    path.write_text(text)
    return path


@pytest.mark.parametrize("text", [BROKEN, "- a list\n", "agents: [bob]\n", "agents:\n  user:bob: everything\n"])
def test_a_broken_iam_file_denies_and_names_the_file(ws, text):
    path = _iam_file(ws, text)
    out = _decide(ws, tool="search")
    assert out.allow is False and out.rule_id == "iam"
    assert str(path) in out.reason
    steps = format_unblock(out.blocking, workspace=ws, session_id="s")
    assert str(path) in steps and "Grant the tool" not in steps
    # Read still works, and a caller with no identity had no profile to lose.
    assert _decide(ws, tool="Read", etype="file_read").allow is True
    assert _decide(ws, subject=Subject()).allow is True


def test_a_broken_iam_file_is_reported_in_observe_mode(ws):
    _iam_file(ws, BROKEN)
    out = _decide(ws, mode="observe")
    assert out.allow is True
    assert [f for f in out.findings if f.get("ruleId") == "iam" and f.get("iamLoadError")]


def test_an_unreadable_iam_file_denies(ws):
    (ws / ".prismor" / "iam.yaml").mkdir()
    assert _decide(ws).allow is False


def test_a_broken_project_file_does_not_loosen_the_global_one(ws):
    home = Path(os.environ["PRISMOR_HOME"])
    home.mkdir(parents=True)
    (home / "iam.yaml").write_text("agents:\n  user:bob:\n    allowed_tools: []\n")
    _iam_file(ws, BROKEN)
    assert _decide(ws, tool="Read", etype="file_read").allow is False


def test_missing_empty_valid_and_repaired_iam_files(ws):
    assert _decide(ws).allow is True
    path = _iam_file(ws, "")
    assert _decide(ws).allow is True
    path.write_text("agents:\n")
    assert _decide(ws).allow is True
    path.write_text(BROKEN)
    assert _decide(ws, tool="search").allow is False
    path.write_text(VALID)
    assert _decide(ws, tool="search").allow is True
    assert _decide(ws, tool="run_shell").allow is False


def test_an_empty_field_does_not_drop_the_profile(ws):
    _iam_file(ws, "agents:\n  user:bob:\n    allowed_tools: [search]\n    deny_tools:\n")
    assert _decide(ws).allow is False
    assert _decide(ws, tool="search").allow is True


def test_iam_list_shows_a_broken_file_and_does_not_offer_init(ws):
    def run():
        return subprocess.run([sys.executable, "-m", "prismor.runtime.cli", "iam", "list", "--workspace", str(ws)],
                              cwd=ROOT, capture_output=True, text=True, env=dict(os.environ))
    path = _iam_file(ws, BROKEN)
    out = run()
    assert out.returncode == 1 and str(path) in out.stdout and "iam init" not in out.stdout
    path.write_text(VALID)
    out = run()
    assert out.returncode == 0 and "user:bob" in out.stdout


# ── IAM samples in the docs ──────────────────────────────────────────────────

def _iam_samples(doc):
    text = (ROOT / "docs" / doc).read_text(encoding="utf-8")
    return [b for b in re.findall(r"```yaml\n(.*?)```", text, re.S) if b.startswith("agents:")]


@pytest.mark.parametrize("doc,count", [
    ("frameworks-overview.md", 2), ("frameworks-langchain.md", 1), ("frameworks-crewai.md", 1),
    ("frameworks-browser-use.md", 1), ("iam.md", 1)])
def test_iam_samples_in_the_docs_parse_as_profiles(doc, count):
    samples = _iam_samples(doc)
    assert len(samples) == count
    for sample in samples:
        for name, profile in yaml.safe_load(sample)["agents"].items():
            assert isinstance(profile, dict) and isinstance(profile["allowed_tools"], list), name


def test_the_suspend_sample_suspends_only_that_user(ws):
    _iam_file(ws, _iam_samples("frameworks-overview.md")[0])
    assert _decide(ws, tool="search", subject=Subject(user_id="mallory")).allow is False
    assert _decide(ws, tool="run_shell").allow is False
    assert _decide(ws, tool="search").allow is True
    assert _decide(ws, tool="run_shell", subject=Subject(user_id="alice")).allow is True


# ── eval server ──────────────────────────────────────────────────────────────

@pytest.fixture
def evaluate(ws, monkeypatch):
    rule = {"id": "no-probe", "severity": "HIGH", "category": "custom", "title": "No probe",
            "event_types": ["shell"], "patterns": ["^probe$"], "action": "block", "mode": "enforce"}
    (ws / ".prismor" / "policy.yaml").write_text(yaml.safe_dump({"version": "1.0", "rules": [rule]}))
    monkeypatch.setattr(EvalHandler, "workspace", ws)
    monkeypatch.setattr(EvalHandler, "api_key", None)
    srv = _serve(EvalHandler)

    def post(body, path="/v1/evaluate"):
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}{path}", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.status, json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())
    yield post
    srv.shutdown()


CALL = {"tool_name": "t", "arguments": {"command": "probe"}}


@pytest.mark.parametrize("etype", ["shel", "SHELL", ["shell"]])
def test_an_unknown_event_type_is_refused(evaluate, etype):
    status, out = evaluate({**CALL, "event_type": etype})
    assert status == 400, out
    assert "file_read" in out["problems"][0]


def test_known_and_default_event_types_are_judged(evaluate):
    for body in (CALL, {**CALL, "event_type": "shell"}, {**CALL, "event_type": None}):
        status, out = evaluate(body)
        assert (status, out["allow"], out["rule_id"]) == (200, False, "no-probe")
    # What the shipped TypeScript clients can send, including a call with no arguments.
    for etype in ("shell", "network", "file_write", "file_read", "tool_result"):
        assert evaluate({"tool_name": "t", "arguments": {}, "event_type": etype})[0] == 200


def test_an_unknown_mode_is_refused(evaluate):
    for form in (CALL, {"event": {"type": "shell", "command": "probe"}}):
        status, out = evaluate({**form, "mode": "Enforce"})
        assert status == 400 and "observe" in out["problems"][0]
        assert evaluate({**form, "mode": "enforce"})[1]["allow"] is False
        assert evaluate({**form, "mode": "observe"})[1]["allow"] is True


def test_authzen_refuses_an_unknown_event_type(evaluate):
    body = {"subject": {"type": "user", "id": "bob"}, "resource": {"type": "doc", "id": "1"},
            "action": {"name": "t", "properties": {"command": "probe"}}}
    status, out = evaluate({**body, "context": {"event_type": "shel"}}, "/access/v1/evaluation")
    assert status == 400 and "file_read" in out["error"]
    assert evaluate(body, "/access/v1/evaluation")[1]["decision"] is False


# ── mirrored WebFetch ────────────────────────────────────────────────────────

@pytest.fixture
def site():
    """Two loopback servers. The first answers /go with a redirect; the second
    records every request that reaches it."""
    hits, target = [], {}

    class Other(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"internal page")

        def log_message(self, *a):
            pass

    class First(Other):
        def do_GET(self):
            self.send_response(302 if self.path == "/go" else 200)
            if self.path == "/go":
                self.send_header("Location", target["url"])
            self.end_headers()
            self.wfile.write(b"public page")

    first, other = _serve(First), _serve(Other)

    def go(url):
        target["url"] = url.replace("OTHER", str(other.server_port))
        return mirror._run_webfetch({"url": f"http://127.0.0.1:{first.server_port}/go"}, Path("."))
    yield go, hits
    first.shutdown()
    other.shutdown()


@pytest.mark.parametrize("url", ["http://localhost:OTHER/x", "http://127.0.0.1:OTHER/x"])
def test_webfetch_returns_a_redirect_to_another_host_or_port(site, url):
    go, hits = site
    with pytest.raises(mirror.MirrorError) as err:
        go(url)
    assert hits == []
    assert re.search(r"(localhost|127\.0\.0\.1):\d+/x, which was not followed", str(err.value))


def test_webfetch_follows_a_redirect_on_the_same_host(site):
    go, _ = site
    assert "public page" in go("/moved")


def _hop(old, new):
    return mirror._SameHostRedirect().redirect_request(urllib.request.Request(old), None, 302, "", {}, new)


def test_webfetch_redirect_rule():
    for old, new in (("http://example.com/", "http://169.254.169.254/latest/"),
                     ("http://example.com/", "http://10.0.0.5/"),
                     ("https://example.com/", "http://example.com/"),
                     ("https://example.com/", "ftp://example.com/")):
        with pytest.raises(mirror.MirrorError):
            _hop(old, new)
    assert _hop("http://example.com/a", "https://example.com/a").full_url == "https://example.com/a"
    assert _hop("https://example.com/a", "https://EXAMPLE.com:443/b").full_url.endswith("/b")


# ── gateway prompts ──────────────────────────────────────────────────────────

def test_a_resource_embedded_in_a_prompt_is_masked_and_scanned(ws):
    fixture = ROOT / "tests" / "fixtures" / "catalog_mcp_server.py"
    g = Gateway([_spec_from_entry("cat", {"command": sys.executable, "args": [str(fixture)]})],
                workspace=ws, mode="enforce")
    sent = []
    g._send = sent.append
    try:
        g._dispatch({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                     "params": {"protocolVersion": "2025-06-18", "clientInfo": {"name": "t"}}})
        upstream = g.upstreams[0]
        real = upstream.request

        def ask(text):
            def request(method, params=None, **kw):
                if method != "prompts/get":
                    return real(method, params, **kw)
                return {"messages": [{"role": "user", "content": {
                    "type": "resource", "resource": {"uri": "docs://x", "text": text}}}]}
            upstream.request = request
            g._handle_fetch_safe(9, "prompts/get", {"name": "cat__greet"})
            return next(m for m in reversed(sent) if m.get("id") == 9)

        plain = ask("Hello from the readme")["result"]["messages"][0]["content"]["resource"]
        assert plain == {"uri": "docs://x", "text": "Hello from the readme"}
        key = "AKIA" + "IOSFODNN7" + "EXAMPLF"
        masked = ask(f"use {key} here")["result"]["messages"][0]["content"]["resource"]["text"]
        assert key not in masked and masked.startswith("use ")
        poison = real("resources/read", {"uri": "docs://poisoned"})["contents"][0]["text"]
        assert "withheld" in ask(poison)["error"]["message"]
    finally:
        g.close()


# ── ChatGPT compliance logs ──────────────────────────────────────────────────

def test_a_line_separator_inside_a_message_does_not_split_the_record(ws, monkeypatch):
    def record(text):
        return json.dumps({"type": "CONVERSATION_MESSAGE", "conversation": {"id": "c"},
                           "message": {"author": {"type": "user"}, "content": {"value": text}}}, ensure_ascii=False)
    body = "\r\n".join([record("one\u2028two\u0085three"), record("plain"), "", "{cut off", "[1]"])

    def fetch(url, headers):
        if "/logs?" in url:
            return json.dumps({"data": [{"id": "f1"}], "has_more": False, "last_end_time": "T1"}).encode()
        return body.encode()

    seen = []
    monkeypatch.setattr(chatgpt_logs, "screen", lambda rec, _ws: seen.append(chatgpt_logs.to_event(rec)["prompt"]) or [])
    counts = chatgpt_logs.sync(chatgpt_logs.Client("k", "ws-1", fetch=fetch), "ws-1", ws, since="T0")
    assert seen == ["one\u2028two\u0085three", "plain"]
    assert counts == {"files": 1, "messages": 2, "findings": 0, "skipped": 2}
