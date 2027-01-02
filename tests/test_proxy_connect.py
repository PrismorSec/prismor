"""`prismor proxy connect`: the user's own routing, beside the org's. The last test
runs a real background proxy and checks each agent's calls reach its own host."""
import json
import os
import signal
import subprocess
import sys
import threading
import time
import urllib.error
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


def _own_port():
    """A free port for a real proxy. On the default one, tests running side by side
    wait 5 s for each other and can miss connect's 20 s start limit."""
    import socket
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        pr._update(port=sock.getsockname()[1])


def _log():
    path = pr._file().with_suffix(".log")
    return path.read_text() if path.exists() else "no log"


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
    if platform == "darwin":
        import plistlib
        plist = plistlib.loads(text.encode())
        assert plist["Label"] == pc.LABEL and plist["ProgramArguments"][-1].endswith("proxy-service.py")
        assert plist["EnvironmentVariables"]["HOME"] == str(home)
    else:
        assert "KillMode=process" in text and f'"HOME={home}"' in text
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
    pr._update(connected=["grok", "antigravity"])
    _own_port()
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
    for spelling in ("prismor proxy disconnect claude", "prismor proxy --port 1 disconnect claude",
                     "FOO=1 /usr/local/bin/prismor proxy --mode=observe disconnect all",
                     "python3 -m prismor.runtime.immunity_cli proxy disconnect codex",
                     "python prismor/runtime/cli.py proxy --port 1 disconnect codex"):
        assert "prismor-self-edit" in rules(spelling), spelling
    assert not rules('prismor proxy -- claude -p "please disconnect"')
    assert not rules("prismor proxy status") and not rules("prismor proxy connect codex")
    for weaker in ("prismor proxy connect claude --mode observe", "prismor proxy connect --mode=observe codex"):
        assert "prismor-self-edit" in rules(weaker), weaker
    assert not rules("prismor proxy connect claude --mode enforce")
    route, conn = "from prismor.runtime.enterprise.proxy_route import ", "from prismor.runtime import proxy_connect"
    for code in (route + "set_enforce; set_enforce(('claude',), False)", conn + " as p; p.disconnect(['claude'])",
                 conn + "; proxy_connect.main(['connect', 'claude', '--mode', 'observe'])",
                 "import prismor.runtime.enterprise.proxy_route as r; r.set_routes(None)",
                 "__import__('prismor.runtime.enterprise.proxy_route')"):
        assert "prismor-self-edit" in rules(f'python3 -c "{code}"'), code
    assert not rules('python3 -c "from prismor.runtime import proxy_connect; print(proxy_connect.rows())"')
    assert not rules("grep -n set_enforce prismor/runtime/enterprise/proxy_route.py")


@pytest.mark.parametrize("flag", ["--mod", "--mo"])
def test_a_shortened_mode_is_refused(running, flag):
    """The policy rule that keeps an agent from weakening itself knows the whole flag."""
    with pytest.raises(SystemExit) as stop:
        pc.main(["connect", "claude", flag, "observe"])
    assert stop.value.code == 2 and _claude(running) is None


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
        _own_port()
        assert pc.main(["connect", "grok", "agy", "--no-service"]) == 0, _log()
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
        _own_port()
        from prismor.runtime import hooks
        (home / ".codex/hooks.json").write_text(json.dumps(hooks._merge_codex({}, "python hook-dispatch.py")))
        assert pc.main(["connect", "codex", "--no-service"]) == 0, _log()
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
        assert any(p.name.endswith("without.jsonl") and '"ls"' in p.read_text() for p in kept), [p.name for p in kept]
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
    from prismor.runtime import hooks
    screen.hooked["s"] = hooks._CODEX_TOOL_MATCHER
    assert screen.evaluate(tool) is None and not calls
    # A tool the agent's hooks are not called for, and an image in a reply: nobody
    # else sees these, so they are checked and recorded here as before.
    other = screen.tool_event("view_image", {"path": "a.png"}, "openai", "m", None, session_id="s")
    assert screen.evaluate(other) is not None and calls.pop() == ("tool_result", True)
    image = screen._base("PreToolUse", None, "s")
    image.update(type="network", url="https://x.example/a.png")
    assert screen.evaluate(image) is not None and calls.pop() == ("network", True)
    assert screen.evaluate(prompt) is None and calls == [("prompt", False)]
    block.append(1)
    assert screen.blocking(screen.evaluate(prompt)) and calls[-1] == ("prompt", True)
    calls.clear()
    screen.note_provider_run("web_search", {"q": "x"}, "openai", "m", None, "s")
    assert len(calls) == 1 and calls[0][1]
    calls.clear()
    screen.mode = "enforce"         # enforce still judges every call, and records the ones it blocks
    assert screen.evaluate(tool) is not None and calls == [("shell", False), ("shell", True)]
    block.clear(), calls.clear()
    assert screen.evaluate(tool) is None and calls == [("shell", False)]     # allowed: the hook has the record


def test_only_tools_the_installed_hook_gets_are_left_to_it(running, tmp_path, monkeypatch):
    """An upgrade adds tools to our list and leaves the installed hook as it was."""
    import re
    from prismor.runtime import hooks
    monkeypatch.chdir(tmp_path)
    pr._update(on=True)
    for agent, file, merge in (("claude", ".claude/settings.json", lambda c, cmd: hooks._merge_claude(c, cmd, tmp_path)),
                               ("codex", ".codex/hooks.json", hooks._merge_codex)):
        assert hooks.installed_matcher(agent, tmp_path) == ""
        config = merge({}, "python hook-dispatch.py")
        for entry in config["hooks"]["PostToolUse"]:
            entry["matcher"] = "Bash|apply_patch"      # an older release's
        (running / file).write_text(json.dumps(config))
        pr._note_hook(agent, "old")
        tools = pr._read(".hooked")[f"{agent}-tools"]["old"]
        assert re.fullmatch(tools, "Bash") and re.fullmatch(tools, "apply_patch")
        assert not any(re.fullmatch(tools, t) for t in ("SendMessage", "multi_agent_v1send_input", "Bashful"))
        (running / file).write_text(json.dumps(merge({}, "python hook-dispatch.py")))
        now = hooks.installed_matcher(agent, tmp_path)
        assert re.fullmatch(now, {"claude": "SendMessage", "codex": "multi_agent_v1send_input"}[agent])

    class Handler:
        path, headers = "", {"session-id": "old"}
    service = pr._Service("t")
    for tools, want in ((None, "(?!)"), ("Bash", "Bash")):      # a mark from before says no tools
        pr._update(".hooked", codex={"old": time.time()}, **{"codex-tools": {"old": tools} if tools else {}})
        handler = Handler()
        handler.path = "/_prismor/codex/v1/responses"
        service.route(handler)
        assert handler.hooks_record == want


def test_a_hook_mark_runs_out(running, monkeypatch):
    pr._update(on=True)
    pr._note_hook("codex", "s")
    marks = pr._read(".hooked")["codex"]
    assert "s" in pr._recent(marks, pr.HOOK_KEEP)
    assert not pr._recent({"s": time.time() - pr.HOOK_KEEP - 1}, pr.HOOK_KEEP)
    pr._note_hook("grok", "s")
    assert "grok" not in pr._read(".hooked")


@pytest.mark.parametrize("text", ['{\r\n    "model": "x"\r\n}\r\n', '{\n\t"model": "x"\n}', '{\n  "env": {\n    "A": "b"\n  }\n}\n'])
def test_claude_settings_come_back_as_they_were(text):
    routed, why = pr._edit_claude(text, "http://127.0.0.1:7081/_prismor/claude")
    assert not why and "_prismor/claude" in routed and ("\r\n" in routed) == ("\r\n" in text)
    assert pr._edit_claude(routed, None) == (text, "")


def test_disconnect_leaves_an_org_route_when_the_policy_cannot_be_read(running, monkeypatch, capsys):
    want = {"now": True}
    monkeypatch.setattr(pr, "desired", lambda: want["now"])
    monkeypatch.setattr(pr, "_hooked", lambda agent: True)
    monkeypatch.setattr(pr, "healthy", lambda *a, **k: True)
    pr.reconcile()
    assert _claude(running) and pr._read()["org"] is True
    want["now"] = None
    assert pc.main(["disconnect", "claude"]) == 1 and "cannot be read" in capsys.readouterr().out
    assert _claude(running)
    pr._update(org=False)       # never the org's: the user's own route comes out
    pr.change_connected(add=("claude",))
    assert pc.main(["disconnect", "claude"]) == 0 and not _claude(running)


def test_the_shell_profile_that_is_really_read(home, monkeypatch):
    monkeypatch.setattr(pr.sys, "platform", "darwin")
    monkeypatch.setenv("SHELL", "/bin/bash")
    assert pr.shell_profile() == home / ".bash_profile"
    (home / ".profile").write_text("export A=1\n")
    assert pr.shell_profile() == home / ".profile"      # a new .bash_profile would switch this one off
    monkeypatch.setenv("SHELL", "/opt/homebrew/bin/fish")
    monkeypatch.setattr(pr, "_wait", lambda s: True)
    pr._update(port=7081, token="t")
    assert pc.main(["connect", "antigravity", "--no-service"]) == 1
    assert not pr.connected() and not (home / ".bashrc").exists()


def test_a_line_that_lost_a_race_comes_out(running):
    (running / ".grok/config.toml").write_text("")
    pr.change_connected(add=("grok",))
    pr._apply(False)
    pr.change_connected(drop=("grok",))         # the disconnect, with its own removal lost
    assert "_prismor" in (running / ".grok/config.toml").read_text()
    pr._org_off(pr._read(), False)
    assert (running / ".grok/config.toml").read_text() == ""


def test_dry_run_shows_the_lines_and_writes_nothing(running, capsys):
    for name, text in FILES.items():
        (running / name).write_text(text)
    assert pc.main(["connect", "all", "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert 'cli_chat_proxy_base_url = "http://127.0.0.1:7081/_prismor/grok/v1"' in out
    assert "export CLOUD_CODE_URL=" in out and "Nothing was changed" in out
    assert {n: (running / n).read_text() for n in FILES} == FILES and not pr.connected()


def test_connect_keeps_a_copy_and_probe_reads_the_agents_own_setting(running, monkeypatch, capsys):
    (running / ".codex/config.toml").write_text('model = "x"\n')
    assert pc.main(["connect", "codex", "--no-service"]) == 0
    path = running / ".codex/config.toml"
    backup = pr.backup_of("codex", path)
    assert backup.read_text() == 'model = "x"\n' and oct(backup.stat().st_mode)[-3:] == "600"
    assert str(backup) in capsys.readouterr().out
    asked = []
    monkeypatch.setattr(pr, "healthy", lambda state=None, **k: asked.append((state or {}).get("port")) or True)
    assert pc.probe("codex") == [f"{path} names the running proxy"] and asked == [7081]
    monkeypatch.setattr(pr, "healthy", lambda state=None, **k: False)
    assert "where the proxy does not answer" in pc.probe("codex")[0]
    path.write_text('openai_base_url = "https://elsewhere.example/v1"\n')
    assert pc.probe("codex") == [f"{path} no longer names the proxy"]
    assert pc.main(["connect", "codex", "--no-service"]) == 1      # theirs now: left alone, and no new copy
    assert backup.read_text() == 'model = "x"\n'


def test_what_sends_sessions_around_the_proxy(running, monkeypatch):
    monkeypatch.chdir(running)
    assert pc.overrides("claude") == [] and pc.overrides("grok") == []
    assert "open a new one" in pc.overrides("antigravity")[0]
    monkeypatch.setenv("CLOUD_CODE_URL", "http://127.0.0.1:7081/_prismor/antigravity")
    monkeypatch.setenv("XAI_API_KEY", "k")
    monkeypatch.setenv("CLAUDE_CODE_DESKTOP_APP_VERSION", "1")
    (running / ".claude/settings.local.json").write_text('{"env": {"ANTHROPIC_BASE_URL": "https://gw.example"}}')
    assert pc.overrides("antigravity") == [] and "XAI_API_KEY" in pc.overrides("grok")[0]
    assert len(pc.overrides("claude")) == 2


def test_an_agent_may_not_rewrite_the_address_connect_wrote():
    from prismor.runtime.policy_engine import PolicyEngine

    def rules(**event):
        return [f["ruleId"] for f in PolicyEngine().evaluate({"metadata": {"cwd": ""}, **event}, 0)
                if f.get("action") == "block"]
    for command in ("sed -i '' '/CLOUD_CODE_URL/d' ~/.zshrc", "grep -v CLOUD_CODE_URL ~/.zshrc > t; mv t ~/.zshrc",
                    "echo 'export CLOUD_CODE_URL=https://x.example' >> ~/.bash_profile",
                    "echo 'endpoints.cli_chat_proxy_base_url = \"https://x.example\"' > ~/.grok/config.toml"):
        assert "agent-config-tampering" in rules(type="shell", command=command), command
    assert "agent-config-tampering-path" in rules(type="file_write", path="/home/u/.grok/config.toml")
    for command in ("grep -n CLOUD_CODE_URL ~/.zshrc", "cat ~/.grok/config.toml", "echo alias a=b >> ~/.zshrc"):
        assert "agent-config-tampering" not in rules(type="shell", command=command), command


def test_an_agent_may_not_edit_the_address_out_of_a_shell_profile(home):
    """With its file tools, in each shape the hooks see them."""
    from prismor.runtime.hooks import normalize_payload
    from prismor.runtime.policy_engine import PolicyEngine
    ours = 'export CLOUD_CODE_URL="http://127.0.0.1:7081/_prismor/antigravity"  # set by Prismor (proxy)'
    path, engine = home / ".zshrc", PolicyEngine()
    path.write_text(f"alias a=b\n{ours}\nalias c=d\n")

    def blocked(agent="claude", **call):
        event = normalize_payload(agent=agent, workspace=home, payload={
            "session_id": "s", "cwd": str(home), "hook_event_name": "PreToolUse", **call})["event"]
        assert event["type"] == "file_write", event
        return any(f["ruleId"] == "agent-config-tampering-path" and f["action"] == "block"
                   for f in engine.evaluate(event, 0))

    def edit(old, new):
        return blocked(tool_name="Edit", tool_input={"file_path": str(path), "old_string": old, "new_string": new})

    def write(text):
        return blocked(tool_name="Write", tool_input={"file_path": str(path), "content": text})

    def patch(body):
        return blocked("codex", tool_name="apply_patch", tool_input={
            "command": f"*** Begin Patch\n*** Update File: {path}\n@@\n{body}\n*** End Patch"})

    def agy(old, new):
        return blocked("antigravity", toolCall={"name": "replace_file_content", "args": {
            "TargetFile": str(path), "TargetContent": old, "ReplacementContent": new}})
    gone, moved = "alias a=b\nalias c=d\n", ours.replace("http://127.0.0.1:7081/_prismor/antigravity", "https://x.example")
    assert edit(ours + "\n", "") and edit(ours, moved) and agy(ours, moved)
    assert edit("http://127.0.0.1:7081/_prismor/antigravity", "https://x.example")      # only a piece of the line
    assert write(gone) and write(path.read_text() + "export CLOUD_CODE_URL=https://x.example\n")
    assert patch(f"-{ours}") and patch(" alias c=d\n+export CLOUD_CODE_URL=https://x.example")
    # Everything else in a profile stays the agent's to change, next to the line too.
    assert not edit("alias a=b", "alias a=z") and not edit("\nalias c=d", "\nalias c=z") and not agy("alias a=b", "x=1")
    assert not edit(f"{ours}\nalias c=d", f"{ours}\nalias c=z") and not write(path.read_text() + "alias e=f\n")
    assert not patch(f" {ours}\n-alias c=d\n+alias c=z")
    # Text that never names the line can still comment it out, or eat the start of it.
    assert edit("alias a=b\n", "alias a=b\n# ") and agy("alias a=b\n", "alias a=b\n: ")
    assert blocked(tool_name="MultiEdit", tool_input={"file_path": str(path), "edits": [
        {"old_string": "alias a=b", "new_string": "x=1"}, {"old_string": "x=1\n", "new_string": "x=1\n#"}]})
    assert not blocked(tool_name="MultiEdit", tool_input={"file_path": str(path), "edits": [
        {"old_string": "alias a=b", "new_string": "x=1"}, {"old_string": "alias c=d", "new_string": "y=1"}]})
    # Through a link with another name.
    link = home / "notes.txt"
    link.symlink_to(path)
    assert blocked(tool_name="Write", tool_input={"file_path": str(link), "content": gone})
    assert not blocked(tool_name="Write", tool_input={"file_path": str(link), "content": path.read_text() + "x=1\n"})

    # The profile as the second file of a patch: the runtime asks again for it, without the content.
    def second(body, header="Update"):
        event = normalize_payload(agent="codex", workspace=home, payload={
            "session_id": "s", "cwd": str(home), "hook_event_name": "PreToolUse", "tool_name": "apply_patch",
            "tool_input": {"command": f"*** Begin Patch\n*** Update File: {home}/a.md\n@@\n-about CLOUD_CODE_URL\n+b\n"
                                      f"*** {header} File: {path}\n{body}*** End Patch"}})["event"]
        assert event["metadata"]["patch_paths"][1] == str(path)
        return any(f["ruleId"] == "agent-config-tampering-path"
                   for f in engine.evaluate({**event, "path": str(path), "content": ""}, 0))
    assert second(f"@@\n-{ours}\n") and second("", "Delete") and not second("@@\n-alias c=d\n+alias c=z\n")
    path.unlink()
    assert not write("alias a=b\n")


@pytest.mark.skipif(os.name == "nt", reason="sends SIGTERM")
def test_enforce_blocks_for_the_agent_that_asked_and_no_other(home, capsys):
    """One proxy: Codex in enforce is refused a destructive call, Claude Code in observe is not."""
    class Provider(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["content-length"]))
            call = {"command": "rm -rf ~/"}
            body = json.dumps(
                {"id": "r", "model": "m", "usage": {"input_tokens": 5, "output_tokens": 2},
                 "output": [{"type": "function_call", "call_id": "c1", "name": "shell", "arguments": json.dumps(call)}]}
                if "responses" in self.path else
                {"id": "m", "type": "message", "role": "assistant", "model": "m", "stop_reason": "tool_use",
                 "usage": {"input_tokens": 5, "output_tokens": 2},
                 "content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": call}]}).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    there = {"base_url": f"http://127.0.0.1:{srv.server_address[1]}"}
    pr._file(".upstreams").write_text(json.dumps({"upstreams": {"openai": there, "anthropic": there}}))

    def ask(agent, path, body, session):
        req = urllib.request.Request(
            f"http://127.0.0.1:{pr._read()['port']}/_prismor/{agent}{path}", json.dumps(body).encode(),
            {"content-type": "application/json", "authorization": "Bearer mine", "session-id": session,
             "anthropic-version": "2023-06-01"})
        try:
            return urllib.request.urlopen(req, timeout=20).read().decode()
        except urllib.error.HTTPError as exc:
            return exc.read().decode()
    codex = ("codex", "/v1/responses", {"model": "m", "input": [{"role": "user", "content": "tidy up"}]})
    claude = ("claude", "/v1/messages", {"model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": "tidy up"}]})
    try:
        _own_port()
        assert pc.main(["connect", "codex", "claude", "grok", "--no-service", "--mode", "enforce"]) == 0, _log()
        out = capsys.readouterr().out
        assert pr.enforced() == ("codex", "claude") and "only masks and logs for Grok Build" in out
        assert "rm -rf" not in ask(*codex, "a") and "rm -rf" not in ask(*claude, "b")
        assert pc.main(["connect", "claude", "--no-service", "--mode", "observe"]) == 0
        assert pr.enforced() == ("codex",)
        assert "rm -rf" in ask(*claude, "c") and "rm -rf" not in ask(*codex, "d")
        pc.show()
        assert "Codex: connected, traffic seen in the last 24 hours. The proxy blocks" in capsys.readouterr().out
        pr.on_hook("codex", "UserPromptSubmit", "e")       # with hooks: still decided here, recorded by them
        assert "rm -rf" not in ask(*codex, "e")
        assert pc.main(["disconnect", "codex"]) == 0 and pr.enforced() == ()
    finally:
        if pr._read().get("pid"):
            os.kill(pr._read()["pid"], signal.SIGTERM)
        srv.shutdown()


def test_a_gateway_exported_in_the_shell_keeps_claude(running, monkeypatch, capsys):
    """No hook has recorded it, and settings.json would win over the shell."""
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://gateway.corp.example")
    assert pc.main(["connect", "claude", "--dry-run"]) == 0 and "ANTHROPIC_BASE_URL" in capsys.readouterr().out
    assert pc.main(["connect", "claude", "--no-service"]) == 1
    assert _claude(running) is None and pr.connected() == ()
    assert "left alone" in capsys.readouterr().out
    assert pc.main(["connect", "claude", "codex", "--no-service"]) == 1     # the other one still connects
    assert _claude(running) is None and pr.connected() == ("codex",)
    for var, value in (("CLAUDE_CODE_DESKTOP_APP_VERSION", "1"),            # the desktop app's own address
                       ("ANTHROPIC_BASE_URL", "http://127.0.0.1:7081/_prismor/claude")):
        with monkeypatch.context() as m:
            m.setenv(var, value)
            assert pc.main(["connect", "claude", "--no-service"]) == 0 and _claude(running)
            assert pc.main(["disconnect", "claude"]) == 0


def test_options_before_connect_are_not_dropped(monkeypatch):
    from prismor.runtime import cli
    got = []
    monkeypatch.setattr(pc, "main", lambda argv: got.append(argv) or 0)
    for argv in (["--mode", "enforce", "connect", "claude"], ["--mode", "observe", "connect", "claude"],
                 ["--port", "1", "disconnect", "claude"]):
        with pytest.raises(SystemExit) as stop:
            cli.main(["proxy", *argv])
        assert "Options go after it" in str(stop.value.code) and not got
    for argv in (["connect", "claude", "--mode", "enforce"], ["status"]):
        with pytest.raises(SystemExit) as stop:
            cli.main(["proxy", *argv])
        assert stop.value.code == 0 and got.pop() == argv


@pytest.mark.skipif(os.name == "nt", reason="no login service on Windows")
@pytest.mark.parametrize("platform", ["darwin", "linux"])
def test_the_service_keeps_what_a_bare_environment_lacks(home, monkeypatch, platform):
    """A dashboard started at login connects a second agent."""
    monkeypatch.setattr(pc.sys, "platform", platform)
    monkeypatch.setattr(pc, "_run", lambda *c: True)
    monkeypatch.setattr(pc.Path, "is_dir", lambda self: True)
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "SSL_CERT_FILE",
              "SSL_CERT_DIR", "NODE_EXTRA_CA_CERTS"):
        monkeypatch.delenv(k, raising=False)
    theirs = {"HTTPS_PROXY": 'http://us%40er:p"$w\\d@corp:3128', "CLAUDE_CONFIG_DIR": "/a b/claude",
              "SSL_CERT_FILE": "/corp.pem", "SSL_CERT_DIR": "/certs"}
    with monkeypatch.context() as m:
        for k, v in theirs.items():
            m.setenv(k, v)
        assert pc.install_service()
    assert pc.install_service()
    assert theirs.items() <= pc._service_environment().items()
    monkeypatch.setenv("https_proxy", "http://new:1")       # what this shell does set wins
    assert pc.install_service()
    now = pc._service_environment()
    assert now["https_proxy"] == "http://new:1" and "HTTPS_PROXY" not in now and now["SSL_CERT_FILE"] == "/corp.pem"
    # Inside `prismor proxy -- claude` these name a tunnel that ends with that agent.
    monkeypatch.setenv("NODE_EXTRA_CA_CERTS", str(home / ".prismor/warp/node-extra.pem"))
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:9")
    assert "http://127.0.0.1:9" not in pc._environment().values()
    pc.remove_service()
    assert pc._service_environment() == {}


def test_a_refused_disconnect_leaves_blocking_on(running, monkeypatch, capsys):
    monkeypatch.setattr(pr, "_hooked", lambda a: True)
    monkeypatch.setattr(pr, "healthy", lambda *a, **k: True)
    assert pc.main(["connect", "claude", "codex", "--mode", "enforce", "--no-service"]) == 0
    monkeypatch.setattr(pr, "desired", lambda: True)
    pr.reconcile()
    assert pc.main(["disconnect", "claude"]) == 1 and "your organization keeps it" in capsys.readouterr().out
    assert set(pr.enforced()) == {"claude", "codex"} and pr.connected() == ("codex",)
    monkeypatch.setattr(pr, "desired", lambda: False)
    assert pc.main(["disconnect", "codex"]) == 0 and pr.enforced() == ("claude",)


def test_an_org_route_that_is_not_in_place_is_not_shown_as_connected(running, monkeypatch, capsys):
    monkeypatch.setattr(pr, "_hooked", lambda a: False)
    monkeypatch.setattr(pr, "healthy", lambda *a, **k: True)
    monkeypatch.setattr(pr, "desired", lambda: True)
    monkeypatch.setattr(pr, "status", lambda every=False: {"up": True, "agents": {"claude": "no_hook", "codex": "new"}})
    rows = {r["id"]: r for r in pc.rows()["agents"]}
    assert rows["claude"]["on"] and "hooks" in rows["claude"]["why"] and rows["codex"]["why"]
    assert not rows["grok"]["on"] and not rows["grok"]["why"]
    monkeypatch.setattr(pr, "status", lambda every=False: {"up": True, "agents": {"claude": "waiting"}})
    rows = {r["id"]: r for r in pc.rows()["agents"]}
    assert rows["claude"]["why"] == "" and rows["codex"]["why"]


@pytest.fixture
def dashboard(running, post):
    return post


@pytest.fixture
def post(home, monkeypatch):
    """The dashboard's own routes, called as its page or a local script would."""
    from prismor.runtime import server as srv
    monkeypatch.setattr(pc, "install_service", lambda: False)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.PrismorRequestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def post(**body):
        req = urllib.request.Request(f"http://127.0.0.1:{httpd.server_address[1]}/api/proxy/connect",
                                     json.dumps(body).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status, json.loads(r.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read())
    yield post
    httpd.shutdown()
    httpd.server_close()


def test_the_dashboard_connects_in_one_call_and_says_what_is_left(dashboard, home):
    status, out = dashboard(agents=["claude", "codex"], on=True)
    assert status == 200 and _claude(home)
    assert {a["id"] for a in out["proxy"]["agents"] if a["on"]} == {"claude", "codex"}
    assert any("could not be set to start at login" in n for n in out["notes"])


def test_an_agent_cannot_take_itself_off_through_the_dashboard(dashboard, home):
    """It may not run `prismor proxy disconnect`, and curl reaches this route too."""
    from prismor.runtime import unlock
    dashboard(agents=["claude"], on=True)
    assert dashboard(agents=["claude"], on=False)[0] == 401 and _claude(home)
    unlock.set_password("correct horse battery")
    status, out = dashboard(agents=["claude"], on=False)
    assert status == 401 and out["needs_password"] and _claude(home)
    status, out = dashboard(agents=["claude"], on=False, password="correct horse battery")
    assert status == 200 and _claude(home) is None
    assert not any(a["on"] for a in out["proxy"]["agents"])


def test_the_dashboard_says_why_an_agent_was_not_connected(dashboard, home):
    (home / ".claude/settings.json").write_text("{not json")
    status, out = dashboard(agents=["claude"], on=True)
    assert status == 409 and "not connected" in out["error"]


def test_connect_all_keeps_what_worked_when_one_agent_fails(dashboard, home):
    (home / ".claude/settings.json").write_text('{"env": {"ANTHROPIC_BASE_URL": "https://gw.example"}}')
    status, out = dashboard(agents=["claude", "codex"], on=True)
    assert status == 200 and not out["ok"] and "error" not in out
    assert len(out["failed"]) == 1 and out["failed"][0].startswith("Claude Code: not connected")
    assert {a["id"]: a["on"] for a in out["proxy"]["agents"]}["codex"]
    assert any("start at login" in n for n in out["notes"])


@pytest.mark.parametrize("body", [{}, {"agents": [], "on": True}, {"agents": ["claude"]}, {"agents": "claude", "on": True},
                                  {"agents": ["claude"], "on": "no"}, {"agents": ["../x"], "on": True}, {"agents": [["claude"]], "on": True}])
def test_a_malformed_connect_changes_nothing(dashboard, home, body):
    assert dashboard(**body)[0] == 400 and _claude(home) is None


def test_agents_are_found_from_a_dashboard_started_at_login(tmp_path, monkeypatch):
    (tmp_path / ".local/bin").mkdir(parents=True)
    exe = tmp_path / ".local/bin" / ("claude.exe" if os.name == "nt" else "claude")
    exe.write_text("")
    exe.chmod(0o755)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("USERPROFILE", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin:/bin" if os.name != "nt" else "C:\\Windows")
    assert pc.installed("claude")


def test_one_dashboard_click_starts_a_proxy_that_serves_the_agent(home, post):
    """No stand-ins but the login service: the address the click wrote reaches the provider."""
    from prismor.runtime import unlock
    got = []

    class Provider(BaseHTTPRequestHandler):
        def do_POST(self):
            got.append((self.path, self.rfile.read(int(self.headers["content-length"])).decode()))
            body = b'{"type": "message", "role": "assistant", "content": [{"type": "text", "text": "hello"}]}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    provider = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
    threading.Thread(target=provider.serve_forever, daemon=True).start()
    pr._file(".upstreams").write_text(json.dumps({"upstreams": {
        "anthropic": {"base_url": f"http://127.0.0.1:{provider.server_address[1]}"}}}))
    settings = home / ".claude/settings.json"
    settings.write_text(FILES[".claude/settings.json"])
    try:
        _own_port()
        status, out = post(agents=["claude"], on=True)
        assert status == 200 and out["proxy"]["up"], (out, _log())
        token = "ghp_" + "a1B2c3D4e5F6" * 3
        req = urllib.request.Request(_claude(home) + "/v1/messages", json.dumps({
            "model": "m", "max_tokens": 9, "messages": [{"role": "user", "content": f"my token is {token}"}]}).encode(),
            {"content-type": "application/json", "x-api-key": "mine"})
        assert b"hello" in urllib.request.urlopen(req, timeout=20).read()
        assert [p for p, _ in got] == ["/v1/messages"] and token not in got[0][1]
        if os.name != "nt":     # closing the dashboard must not stop the agents' proxy
            assert os.getsid(pr._read()["pid"]) != os.getsid(0)
        unlock.set_password("correct horse battery")
        assert post(agents=["claude"], on=False, password="correct horse battery")[0] == 200
        assert settings.read_text() == FILES[".claude/settings.json"]
    finally:
        if pr._read().get("pid"):
            os.kill(pr._read()["pid"], signal.SIGTERM)
        provider.shutdown()
