"""`prismor proxy connect`: the user's own routing, beside the org's. The last test
runs a real background proxy and checks each agent's calls reach its own host."""
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from prismor.runtime import proxy_connect as pc
from prismor.runtime.enterprise import proxy_route as pr


@pytest.fixture
def home(tmp_path, monkeypatch):
    for k in ("CLAUDE_CONFIG_DIR", "CODEX_HOME", "T3CODE_HOME", "ANTHROPIC_BASE_URL", "PRISMOR_AGENT_KEY",
              "ZDOTDIR", "CLOUD_CODE_URL", *pr._HOST):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    monkeypatch.setenv("SHELL", "/bin/zsh")
    monkeypatch.setattr(pr, "_can_read_zstd", lambda: True)
    monkeypatch.setattr(pc, "installed", lambda agent: True)
    for d in (".claude", ".codex", ".grok", ".prismor"):
        (tmp_path / d).mkdir()
    return tmp_path


@pytest.fixture
def running(home, monkeypatch):
    """A proxy that answers, with no process behind it."""
    monkeypatch.setattr(pr, "_wait", lambda s: True)
    pr._update(port=7081, token="t")
    return home


def _claude(home):
    path = home / ".claude/settings.json"
    return (json.loads(path.read_text()).get("env") or {}).get("ANTHROPIC_BASE_URL") if path.exists() else None


FILES = {".claude/settings.json": '{\n  "model": "x"\n}\n', ".codex/config.toml": 'model = "x"\n',
         ".grok/config.toml": '[cli]\ninstaller = "npm"\n', ".zshrc": "alias a=b\n"}


@pytest.mark.parametrize("grok", ['[cli]\ninstaller = "npm"\n', "", 'a = 1', "[endpoints]\nx = 'y'\n", "[endpoints]"])
@pytest.mark.parametrize("zshrc", ["alias a=b\n", "", "no newline"])
def test_connect_then_disconnect_gives_back_every_file(running, grok, zshrc, capsys):
    from prismor.runtime.hooks import _toml_loads
    files = {**FILES, ".grok/config.toml": grok, ".zshrc": zshrc}
    for name, text in files.items():
        (running / name).write_text(text)
    assert pc.main(["connect", "all", "--no-service"]) == 0
    base = "http://127.0.0.1:7081/_prismor/"
    assert _claude(running) == base + "claude"
    config = _toml_loads((running / ".grok/config.toml").read_text())
    assert config["endpoints"]["cli_chat_proxy_base_url"] == base + "grok/v1"
    assert f'export CLOUD_CODE_URL="{base}antigravity"' in (running / ".zshrc").read_text()
    assert pc.main(["connect", "all", "--no-service"]) == 0     # twice changes nothing more
    assert (running / ".zshrc").read_text().count("CLOUD_CODE_URL") == 1
    assert pc.main(["disconnect", "all"]) == 0
    assert {n: (running / n).read_text() for n in files} == files
    assert pr.connected() == () and pr.status(every=True) is None


def test_an_address_the_user_set_is_left_alone(running, capsys):
    (running / ".grok/config.toml").write_text('[endpoints]\ncli_chat_proxy_base_url = "https://gw.example.com/v1"\n')
    (running / ".zshrc").write_text("export CLOUD_CODE_URL=https://x\n")
    assert pc.main(["connect", "grok", "agy", "claude", "--no-service"]) == 1
    assert pr.connected() == ("claude",)
    assert "gw.example.com" in (running / ".grok/config.toml").read_text()
    assert capsys.readouterr().out.count("already has its own model address") == 2


def test_the_org_switch_and_the_user_do_not_undo_each_other(running, monkeypatch, capsys):
    monkeypatch.setattr(pr, "_hooked", lambda a: True)
    monkeypatch.setattr(pr, "healthy", lambda *a, **k: True)
    want = {"now": True}
    monkeypatch.setattr(pr, "desired", lambda: want["now"])
    pr.reconcile()
    assert "openai_base_url" in (running / ".codex/config.toml").read_text()
    pc.main(["connect", "claude", "--no-service"])
    want["now"] = False
    pr.reconcile()      # the org turns it off: codex goes, the user's claude stays
    assert "openai_base_url" not in (running / ".codex/config.toml").read_text()
    assert _claude(running) and pr.status()["agents"] == {"claude": "waiting"}
    want["now"] = None  # an unreadable policy touches neither
    pr.reconcile()
    assert _claude(running)
    want["now"] = True
    pr.reconcile()
    assert pc.main(["disconnect", "claude"]) == 1 and _claude(running)
    assert "your organization keeps it" in capsys.readouterr().out


def test_the_console_is_not_sent_agents_it_does_not_know(running):
    pc.main(["connect", "grok", "--no-service"])
    assert pr.status() is None
    assert pr.status(every=True)["agents"] == {"grok": "waiting"}


def test_nothing_changes_when_the_proxy_does_not_start(home, monkeypatch, capsys):
    monkeypatch.setattr(pr, "_wait", lambda s: False)
    monkeypatch.setattr(pr, "_spawn", lambda: True)
    assert pc.main(["connect", "claude", "--no-service"]) == 1
    assert _claude(home) is None and pr.connected() == ()


def test_an_agent_without_a_setting_is_told_what_works(running, capsys):
    assert pc.main(["connect", "opencode"]) == 1
    assert "prismor proxy -- opencode" in capsys.readouterr().out
    assert pc.main(["connect", "cursor-agent"]) == 1
    assert "install-hooks --agent cursor" in capsys.readouterr().out


def test_no_agent_named_lists_them_and_changes_nothing(running, capsys):
    assert pc.main(["connect"]) == 1
    out = capsys.readouterr().out
    assert "Claude Code: not connected" in out
    assert "prismor proxy connect claude  (or codex, grok, antigravity, all)" in out
    assert not pr.connected() and not (running / ".claude/settings.json").exists()
    assert pc.main(["disconnect"]) == 1 and "Name the agent" not in capsys.readouterr().out


def test_a_line_an_older_version_wrote_still_comes_out(running):
    old = 'features.enable_request_compression = false  # set by Prismor (org proxy)\nmodel = "x"\n'
    assert pr._edit_codex(old, None) == ('model = "x"\n', "")


@pytest.mark.skipif(os.name == "nt", reason="no login service on Windows")
@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_the_login_service_comes_and_goes(home, monkeypatch, platform):
    ran = []
    monkeypatch.setattr(pc.sys, "platform", platform)
    monkeypatch.setattr(pc, "_run", lambda *c: ran.append(c) or True)
    monkeypatch.setattr(pc.Path, "is_dir", lambda self: True)
    theirs = [home / "Library/LaunchAgents/dev.prismor.proxy.plist", home / ".config/systemd/user/prismor-proxy.service"]
    for path in theirs:
        path.parent.mkdir(parents=True)
        path.write_text("the user's own proxy service")
    assert pc.install_service() and pc._service_file().exists()
    text = pc._service_file().read_text()
    assert "proxy-service.py" in text and "PRISMOR_HOME" in text
    compile((home / ".prismor/proxy-service.py").read_text(), "s", "exec")
    assert oct(pc._service_file().stat().st_mode)[-3:] == "600"     # it can hold a proxy password
    pc.remove_service()
    assert not pc._service_file().exists()
    assert all(p.read_text() == "the user's own proxy service" for p in theirs)
    assert not any("bootout" in c or "stop" in c for c in ran)      # open sessions keep their proxy


@pytest.mark.skipif(os.name == "nt", reason="no login service on Windows")
def test_the_service_edits_the_same_files_as_the_command(home):
    """It starts with none of the shell's environment but what the service file names."""
    (home / ".bashrc").write_text("# mine\n")
    pr._update(connected=["grok", "antigravity"], port=0)
    script = home / "service.py"
    script.write_text(pr._code())
    service = subprocess.Popen([sys.executable, "-I", str(script)], cwd="/",
                               env={"PATH": "/usr/bin:/bin", **pc._environment()},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        end = time.monotonic() + 30
        while not pr._read().get("on") and time.monotonic() < end:
            time.sleep(0.1)
        assert pr._read()["paths"] == {"grok": [str(home / ".grok/config.toml")],
                                       "antigravity": [str(home / ".zshrc")]}
        assert "CLOUD_CODE_URL" in (home / ".zshrc").read_text()
        assert (home / ".bashrc").read_text() == "# mine\n"
    finally:
        service.terminate()
        service.wait(10)


def test_an_agent_may_not_disconnect_itself():
    from prismor.runtime.policy_engine import PolicyEngine

    def rules(command):
        event = {"type": "shell", "command": command, "metadata": {"cwd": ""}}
        return [f["ruleId"] for f in PolicyEngine().evaluate(event, 0) if f.get("action") == "block"]
    assert "prismor-self-edit" in rules("prismor proxy disconnect claude")
    assert not rules("prismor proxy status") and not rules("prismor proxy connect codex")


@pytest.mark.skipif(os.name == "nt", reason="sends SIGTERM")
def test_each_agent_reaches_its_own_host(home, capsys):
    got = []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            got.append((self.server.name, self.path, self.headers.get("authorization")))
            body = b'{"output": [], "candidates": []}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    servers, upstreams = [], {}
    for name in ("grok", "antigravity", "openai"):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
        srv.name = name
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        upstreams[name] = {"base_url": f"http://127.0.0.1:{srv.server_address[1]}"}
    pr._file(".upstreams").write_text(json.dumps({"upstreams": upstreams}))
    try:
        assert pc.main(["connect", "grok", "agy", "--no-service"]) == 0
        base = f"http://127.0.0.1:{pr._read()['port']}/_prismor/"
        for path in ("grok/v1/responses", "antigravity/v1internal:generateContent",
                     "antigravity/v1internal:loadCodeAssist", "codex/v1/responses"):
            req = urllib.request.Request(base + path, b'{"model": "m", "input": "hi"}',
                                         {"content-type": "application/json", "authorization": "Bearer mine"})
            urllib.request.urlopen(req, timeout=20).read()
        assert got == [("grok", "/v1/responses", "Bearer mine"),
                       ("antigravity", "/v1internal:generateContent", "Bearer mine"),
                       ("antigravity", "/v1internal:loadCodeAssist", "Bearer mine"),
                       ("openai", "/v1/responses", "Bearer mine")]
        assert pr.status(every=True)["agents"] == {"grok": "routed", "antigravity": "routed"}
        assert pc.main(["disconnect", "all"]) == 0 and pc.main(["status"]) == 0
        assert "Proxy: running, for sessions still open on it" in capsys.readouterr().out
    finally:
        if pr._read().get("pid"):
            os.kill(pr._read()["pid"], signal.SIGTERM)
        for srv in servers:
            srv.shutdown()


@pytest.mark.skipif(os.name == "nt", reason="sends SIGTERM")
def test_a_session_the_hooks_record_is_not_recorded_twice(home):
    """The proxy still masks it, and still records a session no hook has seen."""
    secret, sent = "ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8", []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self):
            sent.append(self.rfile.read(int(self.headers["content-length"])).decode())
            body = json.dumps({"id": f"r{len(sent)}", "model": "m", "usage": {"input_tokens": 5, "output_tokens": 2},
                               "output": [{"type": "function_call", "call_id": "c1", "name": "shell",
                                           "arguments": '{"command": "ls"}'}]}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    pr._file(".upstreams").write_text(json.dumps(
        {"upstreams": {"openai": {"base_url": f"http://127.0.0.1:{srv.server_address[1]}"}}}))
    try:
        assert pc.main(["connect", "codex", "--no-service"]) == 0
        pr.on_hook("codex", "UserPromptSubmit", "with-hooks")
        for sid in ("with-hooks", "without"):
            body = {"model": "m", "input": [
                {"role": "user", "content": f"use {secret}"},
                {"type": "function_call", "call_id": "c0", "name": "shell", "arguments": '{"command": "pwd"}'},
                {"type": "function_call_output", "call_id": "c0", "output": "/tmp"}]}
            req = urllib.request.Request(
                f"http://127.0.0.1:{pr._read()['port']}/_prismor/codex/v1/responses", json.dumps(body).encode(),
                {"content-type": "application/json", "authorization": "Bearer mine", "session-id": sid})
            assert b"function_call" in urllib.request.urlopen(req, timeout=20).read()
        assert len(sent) == 2 and not any(secret in s for s in sent)
        time.sleep(2)       # the snapshot writer runs behind the reply
        kept = [p for p in (home / ".prismor").rglob("*") if p.is_file() and "without" in p.name + p.read_text(errors="ignore")]
        twice = [p for p in (home / ".prismor").rglob("*") if p.is_file() and "with-hooks" in p.name + p.read_text(errors="ignore")]
        assert any("pwd" in p.read_text(errors="ignore") or "ls" in p.read_text(errors="ignore") for p in kept)
        assert {p.name for p in twice} <= {"proxy-route.seen.json", "proxy-route.hooked.json"}
    finally:
        if pr._read().get("pid"):
            os.kill(pr._read()["pid"], signal.SIGTERM)
        srv.shutdown()


def test_a_hooked_session_still_gets_org_blocks_and_provider_side_records(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from prismor.runtime import proxy, runtime
    calls, block = [], []

    def decide(**kw):
        calls.append((kw["event"]["type"], kw.get("record", True)))
        found = {"category": "agent-control", "mode": "enforce", "action": "block"}
        return SimpleNamespace(blocking=found if block else None, findings=[found] if block else [])
    monkeypatch.setattr(runtime, "evaluate_tool_call", decide)
    screen = proxy.Screen(tmp_path, "observe", "p")
    prompt = screen.prompt_event("openai", "m", "hi", None, session_id="s")
    tool = screen.tool_event("Bash", {"command": "ls"}, "openai", "m", None, session_id="s")
    screen.hooked.add("s")
    assert screen.evaluate(tool) is None and not calls
    assert screen.evaluate(prompt) is None and calls == [("prompt", False)]
    block.append(1)
    assert screen.blocking(screen.evaluate(prompt)) and calls[-1] == ("prompt", True)
    calls.clear()
    screen.note_provider_run("web_search", {"q": "x"}, "openai", "m", None, "s")
    assert len(calls) == 1 and calls[0][1]
    calls.clear()
    screen.mode = "enforce"         # `prismor proxy --mode enforce` still judges every call
    assert screen.evaluate(tool) is not None and len(calls) == 1


def test_a_hook_mark_runs_out(running, monkeypatch):
    pr._update(on=True)
    pr._note_hook("codex", "s")
    marks = pr._read(".hooked")["codex"]
    assert "s" in pr._recent(marks, pr.HOOK_KEEP)
    assert not pr._recent({"s": time.time() - pr.HOOK_KEEP - 1}, pr.HOOK_KEEP)
    pr._note_hook("grok", "s")
    assert "grok" not in pr._read(".hooked")
