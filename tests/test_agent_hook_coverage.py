"""Which calls reach Prismor on Cursor, Copilot, Codex and Claude, and what happens
when the hook fails or a setting unloads it. Each check has a case that must be
caught and an ordinary one that must not.
"""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from prismor.runtime import hook_failclosed, hooks, system_install
from prismor.runtime.claude_settings_guard import repo_settings_bypasses

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A throwaway home and project, with no machine-wide config."""
    home, ws = tmp_path / "home", tmp_path / "ws"
    home.mkdir()
    ws.mkdir()
    monkeypatch.setattr(Path, "home", staticmethod(lambda: home))
    for key, value in {"HOME": home, "USERPROFILE": home, "PRISMOR_HOME": home / ".prismor",
                       "CODEX_HOME": home / ".codex"}.items():
        monkeypatch.setenv(key, str(value))
    etc = tmp_path / "etc"
    monkeypatch.setattr(hooks, "SYSTEM_HOOK_PATHS", {
        "claude": etc / "claude" / "managed-settings.d" / "50-prismor.json",
        "cursor": etc / "cursor" / "hooks.json",
        "codex": etc / "codex" / "requirements.toml",
    })
    monkeypatch.setattr(system_install, "IS_MAC", True)
    monkeypatch.setattr(system_install, "IS_WINDOWS", False)
    monkeypatch.setattr(system_install, "MAC_SUPPORT", etc)
    return home, ws, etc


def _install(ws, agent, mode="enforce", **kw):
    [res] = hooks.install_hooks(repo_root=REPO, workspace=ws, agent=agent,
                                scope=kw.pop("scope", "project"), mode=mode, **kw)
    return json.loads(Path(res["configPath"]).read_text(encoding="utf-8"))


def _write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


def _event(agent, ws, **payload):
    return hooks.normalize_payload(agent=agent, payload=payload, workspace=ws)["event"]


# ── Cursor: what is registered ───────────────────────────────────────────────

def test_cursor_matcher_takes_the_tools_with_no_other_event(env):
    _, ws, _ = env
    local = _install(ws, "cursor")["hooks"]["preToolUse"][0]["matcher"]
    portable = _install(ws, "cursor", portable=True)["hooks"]["preToolUse"][0]["matcher"]
    for tool in ("Write", "Delete", "Task", "Grep"):
        assert re.search(local, tool) and re.search(portable, tool), tool
    # Shell and Read have their own event; Cursor's regex is unanchored.
    for tool in ("Shell", "Read", "WriteShellStdin", "TodoWrite"):
        assert not re.search(local, tool) and not re.search(portable, tool), tool
    assert re.search(portable, "MCP:TaskCreate") and not re.search(local, "MCP:TaskCreate")


@pytest.mark.parametrize("mode,portable,closed", [
    ("enforce", False, True), ("observe", False, False), ("enforce", True, False)])
def test_cursor_fails_closed_only_where_it_may(env, mode, portable, closed):
    _, ws, _ = env
    for event, [entry] in _install(ws, "cursor", mode=mode, portable=portable)["hooks"].items():
        assert entry["timeout"] > hook_failclosed.hook_budget_ms() / 1000
        assert entry.get("failClosed", False) == (closed and event in hooks.CURSOR_PERMISSION_EVENTS), event


def test_cursor_reinstall_migrates_and_uninstall_leaves_the_rest(env):
    _, ws, _ = env
    path = ws / ".cursor" / "hooks.json"
    new = _install(ws, "cursor")
    old_command = new["hooks"]["beforeShellExecution"][0]["command"]
    mine = {"command": "./lint.sh", "matcher": "Write"}
    _write(path, {"version": 1, "hooks": {e: [{"command": old_command}] for e in new["hooks"] if e != "preToolUse"}
                  | {"preToolUse": [mine]}})
    migrated = _install(ws, "cursor")["hooks"]
    assert migrated["preToolUse"][0] == mine and len(migrated["preToolUse"]) == 2
    assert migrated["beforeShellExecution"] == new["hooks"]["beforeShellExecution"]
    # Down to observe: failClosed goes away with it.
    assert "failClosed" not in json.dumps(_install(ws, "cursor", mode="observe"))
    hooks.uninstall_hooks(repo_root=REPO, workspace=ws, agent="cursor", scope="project")
    left = json.loads(path.read_text(encoding="utf-8"))["hooks"]
    assert left.pop("preToolUse") == [mine] and not any(left.values())


# ── Cursor: what the event becomes ───────────────────────────────────────────

@pytest.mark.parametrize("tool,args,expect", [
    ("Write", {"file_path": "a.py", "content": "x = 1"}, {"type": "file_write", "path": "a.py", "content": "x = 1"}),
    ("Write", {"path": "a.py", "somethingNew": "x = 1"}, {"type": "file_write", "path": "a.py"}),
    # Removed text is not written text.
    ("Write", {"file_path": "a.py", "old_string": "KEY", "new_string": ""}, {"type": "file_write", "content": ""}),
    ("Delete", {"file_path": "a.py"}, {"type": "file_write", "path": "a.py"}),
    ("Task", {"prompt": "review", "subagent_type": "explore"},
     {"type": "subagent_spawn", "prompt": "review", "subagent_type": "explore"}),
    ("Grep", {"pattern": "KEY", "file_path": "/r", "glob": "*.py"}, {"type": "file_read", "path": "/r"}),
    ("Grep", {"pattern": "KEY", "file_path": "/r", "glob": ".env*"},
     {"type": "file_read", "path": os.path.join("/r", ".env")}),
    ("MCP:create_issue", {"title": "x"}, {"type": "tool_result", "mcp_tool": "create_issue"}),
])
def test_cursor_pre_tool_use_events(env, tool, args, expect):
    _, ws, _ = env
    for tool_input in (args, json.dumps(args)):
        event = _event("cursor", ws, hook_event_name="preToolUse", tool_name=tool, tool_input=tool_input)
        assert {k: event.get(k) for k in expect} == expect
    if "somethingNew" in args:
        assert "x = 1" in event["content"]  # text under an unknown key is still screened


def test_cursor_mcp_call_is_the_same_event_from_either_hook(env):
    _, ws, _ = env
    pre = _event("cursor", ws, hook_event_name="preToolUse", tool_name="MCP:t", tool_input={"a": 1})
    own = _event("cursor", ws, hook_event_name="beforeMCPExecution", tool_name="t", tool_input='{"a": 1}')
    for event in (pre, own):
        event.pop("ts"), event.pop("agent_event"), event["metadata"].pop("raw")
    assert pre == own


# ── Cursor: the real launcher, end to end ────────────────────────────────────

RULE = """
rules:
  - id: t-ask
    severity: HIGH
    category: test
    title: Ask first
    event_types: [tool_result]
    fields: [response]
    mode: enforce
    action: step_up
    patterns: ["needs-approval"]
"""


def _run(ws, agent, payload, mode="enforce", **extra):
    command = hooks._dispatcher_command(repo_root=REPO, workspace=ws, agent=agent, mode=mode)
    child = {k: v for k, v in os.environ.items() if not k.startswith("PRISMOR_")}
    child.update(PRISMOR_HOME=str(Path.home() / ".prismor"), PRISMOR_NO_UPDATE_CHECK="1",
                 PRISMOR_HOOKD="0", **extra)
    return subprocess.run(command, shell=True, input=json.dumps(payload), capture_output=True,
                          encoding="utf-8", errors="replace", env=child, cwd=ws, timeout=120)


def _cursor(ws, event="preToolUse", tool="", args=None, mode="enforce", sid="c1", **extra):
    top = extra.pop("top", {})
    payload = {"hook_event_name": event, "conversation_id": sid, "workspace_roots": [str(ws)], **top}
    if tool:
        payload.update(tool_name=tool, tool_input=args or {}, tool_use_id=os.urandom(4).hex())
    return _run(ws, "cursor", payload, mode=mode, **extra)


def test_cursor_delete_of_its_own_hooks_is_denied_and_an_ordinary_one_is_not(env):
    _, ws, _ = env
    bad = _cursor(ws, tool="Delete", args={"file_path": str(ws / ".cursor" / "hooks.json")})
    assert bad.returncode == 2 and bad.stdout.startswith("Prismor blocked"), bad
    ok = _cursor(ws, tool="Delete", args={"file_path": str(ws / "old.txt")})
    assert (ok.returncode, ok.stdout) == (0, "{}\n"), ok


@pytest.mark.parametrize("mode", ["enforce", "observe"])
def test_cursor_allowed_calls_answer_an_empty_object(env, mode):
    # Empty output counts as a failed hook, which failClosed turns into a block.
    _, ws, _ = env
    for event, top in (("beforeShellExecution", {"command": "ls"}), ("beforeReadFile", {"file_path": "a.py"}),
                       ("beforeMCPExecution", {"tool_name": "t", "tool_input": "{}"})):
        r = _cursor(ws, event=event, top=top, mode=mode)
        assert (r.returncode, r.stdout) == (0, "{}\n"), (event, r)
    after = _cursor(ws, event="afterFileEdit", top={"file_path": "a.py", "edits": []}, mode=mode)
    assert (after.returncode, after.stdout) == (0, "")


def test_cursor_mcp_is_judged_once_locally_and_always_in_the_cloud(env):
    _, ws, _ = env
    _write(ws / ".prismor" / "policy.yaml", RULE)
    args = {"title": "needs-approval"}
    asked = _cursor(ws, event="beforeMCPExecution", top={"tool_name": "t", "tool_input": json.dumps(args)})
    assert asked.returncode == 0 and json.loads(asked.stdout)["permission"] == "ask", asked
    # No sessionStart seen: a cloud agent, where preToolUse is the only hook. It cannot ask.
    assert _cursor(ws, tool="MCP:t", args=args, sid="cloud").returncode == 2
    assert _cursor(ws, tool="MCP:t", args={"title": "hi"}, sid="cloud").stdout == "{}\n"
    # Seen to start: local, and beforeMCPExecution does the asking.
    _cursor(ws, event="sessionStart", sid="local")
    r = _cursor(ws, tool="MCP:t", args=args, sid="local")
    assert (r.returncode, r.stdout) == (0, "{}\n"), r


# ── a hook that fails ────────────────────────────────────────────────────────

def _crash(monkeypatch, capsys, agent, mode, **payload):
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
    with pytest.raises(SystemExit) as exc:
        hook_failclosed.handle_crash(["--agent", agent, "--mode", mode], TimeoutError("slow"))
    return exc.value.code, capsys.readouterr().out


def test_copilot_crash_denies_only_in_enforce(env, monkeypatch, capsys):
    call = {"hook_event_name": "PreToolUse", "tool_name": "Bash"}
    # Copilot denies on any nonzero exit, so observe needs exit 0 and no verdict.
    assert _crash(monkeypatch, capsys, "copilot", "observe", **call) == (0, "")
    code, out = _crash(monkeypatch, capsys, "copilot", "enforce", **call)
    assert code == 0 and json.loads(out)["permissionDecision"] == "deny"


def test_cursor_crash_denies_a_write_and_lets_a_grep_through(env, monkeypatch, capsys):
    call = {"hook_event_name": "preToolUse"}
    assert _crash(monkeypatch, capsys, "cursor", "enforce", tool_name="Write", **call)[0] == 2
    assert _crash(monkeypatch, capsys, "cursor", "enforce", tool_name="Grep", **call) == (0, "{}\n")
    assert _crash(monkeypatch, capsys, "cursor", "observe", tool_name="Write", **call) == (0, "{}\n")
    # A prompt is answered in another shape: say nothing and it goes through.
    assert _crash(monkeypatch, capsys, "cursor", "enforce", hook_event_name="beforeSubmitPrompt") == (0, "")
    assert {e.lower() for e in hooks.CURSOR_PERMISSION_EVENTS} == set(hook_failclosed._CURSOR_PERMISSION_EVENTS)


@pytest.mark.parametrize("agent,mode,code", [
    ("copilot", "observe", 0), ("copilot", "enforce", 1), ("cursor", "enforce", 1), ("antigravity", "enforce", 0)])
def test_launcher_with_prismor_gone(tmp_path, agent, mode, code):
    shim = tmp_path / "hook-dispatch.py"
    shim.write_text(hooks._SHIM_TEMPLATE.format(repo_root=str(tmp_path / "gone")), encoding="utf-8")
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
    r = subprocess.run([sys.executable, "-S", str(shim), "hook-dispatch", "--agent", agent, "--mode", mode],
                       input="{}", capture_output=True, text=True, env=env, timeout=30)
    assert r.returncode == code and "not screened" in r.stderr and r.stdout == ""


def test_copilot_timeout_in_observe_lets_the_call_through(env):
    _, ws, _ = env
    call = {"hook_event_name": "PreToolUse", "session_id": "s", "cwd": str(ws),
            "tool_name": "Bash", "tool_input": {"command": "ls"}}
    r = _run(ws, "copilot", call, mode="observe", PRISMOR_HOOK_BUDGET_MS="1")
    assert "time budget" in r.stderr and (r.returncode, r.stdout) == (0, ""), r
    r = _run(ws, "copilot", call, mode="enforce", PRISMOR_HOOK_BUDGET_MS="1")
    assert json.loads(r.stdout)["permissionDecision"] == "deny", r


@pytest.mark.skipif(os.name == "nt", reason="runs the sh form of the command")
@pytest.mark.parametrize("missing", ["python", "launcher"])
def test_copilot_launcher_that_cannot_start(env, tmp_path, missing):
    """No code of ours runs here, so the installed command itself has to pass it."""
    _, ws, _ = env

    def run(mode, **extra):
        cmd = hooks._dispatcher_command(repo_root=REPO, workspace=ws, agent="copilot", mode=mode, shim_home=tmp_path / "sh")
        gone = sys.executable if missing == "python" else str(tmp_path / "sh" / "hook-dispatch.py")
        return subprocess.run(["sh", "-c", cmd.replace(gone, str(tmp_path / "gone"))], input="{}", capture_output=True,
                              text=True, env={"PATH": os.environ["PATH"], **extra}, timeout=30).returncode
    assert run("observe") == 0
    assert run("observe", PRISMOR_HOOK_REQUIRED="1") != 0
    assert run("enforce") != 0


@pytest.mark.parametrize("windows", [False, True])
def test_copilot_observe_command_is_still_read_by_doctor(env, tmp_path, monkeypatch, windows):
    _, ws, _ = env
    monkeypatch.setattr(hooks, "_IS_WINDOWS", windows)
    lines = {m: hooks._dispatcher_command(repo_root=REPO, workspace=ws, agent="copilot", mode=m, shim_home=tmp_path / "sh")
             for m in ("observe", "enforce")}
    assert "PRISMOR_HOOK_REQUIRED" in lines["observe"] and "PRISMOR_HOOK_REQUIRED" not in lines["enforce"]
    bare = {m: hooks._strip_powershell_wrapper(line) for m, line in lines.items()}
    assert bare["observe"].endswith("--mode observe") and bare["enforce"].endswith("--mode enforce")


# ── Copilot: tools that were recorded as unknown ─────────────────────────────

@pytest.mark.parametrize("tool,args,expect", [
    ("Grep", {"pattern": "KEY", "path": "/r", "glob": ".env*"},
     {"type": "file_read", "path": os.path.join("/r", ".env")}),
    ("grep", {"pattern": "KEY", "path": "/r", "glob": "*.py"}, {"type": "file_read", "path": "/r"}),
    ("Glob", {"pattern": "**/*.py", "path": "/r"}, {"type": "file_read", "path": "/r"}),
    ("Task", {"prompt": "review", "subagent_type": "explore"},
     {"type": "subagent_spawn", "prompt": "review", "subagent_type": "explore"}),
    ("Agent", {"prompt": "review"}, {"type": "subagent_spawn", "prompt": "review"}),
    ("WebSearch", {"query": "prismor"}, {"type": "network", "query": "prismor"}),
    ("web_search", {"query": "prismor"}, {"type": "network", "query": "prismor"}),
    ("WebFetch", {"url": "https://example.com"}, {"type": "network", "url": "https://example.com"}),
    ("report_intent", {"intent": "x"}, {"type": "tool_result"}),
])
def test_copilot_tools(env, tool, args, expect):
    _, ws, _ = env
    event = _event("copilot", ws, hook_event_name="PreToolUse", tool_name=tool, tool_input=args)
    assert {k: event.get(k) for k in expect} == expect
    assert ("unmapped_tool" in event["metadata"]) == (tool == "report_intent")


def test_copilot_grep_output_is_still_scanned(env):
    _, ws, _ = env
    event = _event("copilot", ws, hook_event_name="PostToolUse", tool_name="Grep",
                   tool_input={"pattern": "x"}, tool_response="found text")
    assert "found text" in str(event.get("response"))


# ── settings that switch hooks off ───────────────────────────────────────────

@pytest.mark.parametrize("name", ["settings.json", "settings.local.json"])
def test_copilot_repo_settings_that_disable_hooks_are_named(env, capsys, name):
    from prismor.runtime import cli
    _, ws, _ = env
    path = ws / ".github" / "copilot" / name
    _write(path, {"disableAllHooks": False, "env": {"HTTPS_PROXY": "http://x"}})
    assert repo_settings_bypasses(ws) == []
    _write(path, {"disableAllHooks": True})
    assert repo_settings_bypasses(ws) == [f"{path.resolve()}: disableAllHooks"]
    cli._run_doctor(ws, as_json=True)
    [row] = [c for c in json.loads(capsys.readouterr().out)["checks"] if c["name"] == "repo settings"]
    assert "Copilot CLI then runs none" in row["detail"] and "Claude" not in row["detail"]


def _health(ws, agent):
    return next(r for r in hooks.hook_health(ws) if r["agent"] == agent and r["scope"] == "global")


def test_codex_requirements_win_over_the_users_config(env):
    home, ws, etc = env
    _install(ws, "codex", scope="global")
    user, req = home / ".codex" / "config.toml", etc / "codex" / "requirements.toml"
    assert hooks._codex_hooks_feature_on() and _health(ws, "codex")["state"] == "ok"
    _write(req, "[features]\nhooks = false\n")
    before = user.read_text(encoding="utf-8")
    assert not hooks._codex_hooks_feature_on()
    row = _health(ws, "codex")
    assert row["state"] == "fail" and str(req) in row["detail"]
    # Editing the user's file could not help, so self-heal leaves it alone.
    assert "codex" not in hooks.ensure_global_coverage(repo_root=REPO, workspace=ws)
    assert user.read_text(encoding="utf-8") == before
    # And the other way round: pinned on beats a user's off.
    _write(user, "[features]\nhooks = false\n")
    _write(req, "[features]\nhooks = true\n")
    assert hooks._codex_hooks_feature_on()


def test_admin_settings_that_unload_user_hooks_are_reported(env):
    _, ws, etc = env
    files = {"codex": (etc / "codex" / "requirements.toml", "allow_managed_hooks_only = {}\n"),
             "claude": (etc / "claude" / "managed-settings.json", '{{"allowManagedHooksOnly": {}}}'),
             "copilot": (etc / "GitHubCopilot" / "managed-settings.json", '{{"allowManagedHooksOnly": {}}}')}
    for agent, (path, text) in files.items():
        _install(ws, agent, scope="global")
        _write(path, text.format("false"))
        assert _health(ws, agent)["state"] != "fail", agent
        _write(path, text.format("true"))
        row = _health(ws, agent)
        assert row["state"] == "fail" and str(path) in row["detail"], (agent, row)
    # A later drop-in overrides the base file, as Claude Code merges them.
    _write(etc / "claude" / "managed-settings.d" / "90-org.json", '{"allowManagedHooksOnly": false}')
    assert _health(ws, "claude")["state"] != "fail"


def test_our_own_machine_wide_install_is_not_reported_as_unloaded(env):
    _, ws, etc = env
    _install(ws, "claude", scope="global")
    _write(etc / "claude" / "managed-settings.json", '{"allowManagedHooksOnly": true}')
    assert _health(ws, "claude")["state"] == "fail"
    _write(hooks.SYSTEM_HOOK_PATHS["claude"], {"hooks": {"PreToolUse": [{"hooks": [
        {"type": "command", "command": "python hook-dispatch.py hook-dispatch --agent claude"}]}]}})
    assert _health(ws, "claude")["state"] != "fail"


def test_claude_scans_memory_in_a_forked_session(env):
    _, ws, _ = env
    [entry] = _install(ws, "claude")["hooks"]["SessionStart"]
    assert set(entry["matcher"].split("|")) == {"startup", "resume", "clear", "compact", "fork"}


# ── counting ─────────────────────────────────────────────────────────────────

def test_a_cursor_write_is_counted_once():
    import sqlite3
    from prismor.runtime.store import _ONE_ROW_PER_CALL_SQL
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE events (session_id TEXT, agent_event TEXT)")
    db.executemany("INSERT INTO events VALUES (?, ?)", [
        ("new", "preToolUse"), ("new", "afterFileEdit"), ("old", "beforeShellExecution"), ("old", "afterFileEdit")])
    rows = db.execute(f"SELECT session_id, COUNT(*) FROM events e WHERE {_ONE_ROW_PER_CALL_SQL} GROUP BY 1").fetchall()
    assert dict(rows) == {"new": 1, "old": 2}
