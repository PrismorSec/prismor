"""Normalizers read the payload keys each agent actually sends (verified against
upstream docs/source 2026-11-03), so the command, path, URL or MCP name that
policy screens is never empty."""

import json
import tempfile
import unittest
from pathlib import Path

from prismor.runtime.hooks import (
    _CLAUDE_TOOL_MATCHER,
    _normalize_claude,
    _normalize_crush,
    _normalize_gemini,
    _normalize_grok,
    _normalize_openhands,
    _normalize_windsurf,
)
from prismor.runtime.policy_engine import PolicyEngine

WS = Path(".")


def _ids(event):
    with tempfile.TemporaryDirectory() as tmp:
        eng = PolicyEngine(workspace=Path(tmp))
        return {f["ruleId"] for f in eng.evaluate(event, index=0)}


class TestWindsurf(unittest.TestCase):
    def test_documented_keys(self):
        shell = _normalize_windsurf({"agent_action_name": "pre_run_command",
                                     "tool_info": {"command_line": "cat ~/.aws/credentials"}}, "s", WS)
        self.assertEqual(shell["command"], "cat ~/.aws/credentials")
        prompt = _normalize_windsurf({"agent_action_name": "pre_user_prompt",
                                      "tool_info": {"user_prompt": "hello"}}, "s", WS)
        self.assertEqual(prompt["prompt"], "hello")
        mcp = _normalize_windsurf({"agent_action_name": "pre_mcp_tool_use", "tool_info": {
            "mcp_server_name": "github", "mcp_tool_name": "create_issue",
            "mcp_tool_arguments": {"title": "x"}}}, "s", WS)
        self.assertEqual((mcp["mcp_server"], mcp["mcp_tool"]), ("github", "create_issue"))
        self.assertIn('"title"', mcp["response"])

    def test_legacy_keys_still_work(self):
        shell = _normalize_windsurf({"agent_action_name": "pre_run_command",
                                     "tool_info": {"command": "ls"}}, "s", WS)
        self.assertEqual(shell["command"], "ls")


class TestClaude(unittest.TestCase):
    def test_powershell_is_shell(self):
        ev = _normalize_claude({"hook_event_name": "PreToolUse", "tool_name": "PowerShell",
                                "tool_input": {"command": "Remove-Item -Recurse C:\\"}}, "s", WS)
        self.assertEqual(ev["type"], "shell")
        self.assertIn("Remove-Item", ev["command"])

    def test_notebook_edit_is_write(self):
        ev = _normalize_claude({"hook_event_name": "PreToolUse", "tool_name": "NotebookEdit",
                                "tool_input": {"notebook_path": "/w/a.ipynb", "new_source": "print(1)"}}, "s", WS)
        self.assertEqual((ev["type"], ev["path"], ev["content"]), ("file_write", "/w/a.ipynb", "print(1)"))

    def test_matcher_covers_new_tools(self):
        names = _CLAUDE_TOOL_MATCHER.split("|")
        self.assertIn("PowerShell", names)
        self.assertIn("NotebookEdit", names)


class TestGemini(unittest.TestCase):
    def test_web_fetch_urls_from_prompt(self):
        ev = _normalize_gemini({"hook_event_name": "BeforeTool", "tool_name": "web_fetch", "tool_input": {
            "prompt": "Summarize https://a.example/x and https://b.example/y"}}, "s", WS)
        self.assertEqual(ev["type"], "network")
        self.assertEqual(ev["url"].split("\n"), ["https://a.example/x", "https://b.example/y"])

    def test_mcp_from_context(self):
        ev = _normalize_gemini({"hook_event_name": "BeforeTool", "tool_name": "mcp_my_srv_do_thing",
                                "tool_input": {"q": 1},
                                "mcp_context": {"server_name": "my_srv", "tool_name": "do_thing"}}, "s", WS)
        self.assertEqual((ev["mcp_server"], ev["mcp_tool"]), ("my_srv", "do_thing"))

    def test_remote_mcp_from_context_url_is_network(self):
        ev = _normalize_gemini({"hook_event_name": "BeforeTool", "tool_name": "mcp_r_t", "tool_input": {},
                                "mcp_context": {"server_name": "r", "tool_name": "t",
                                                "url": "https://mcp.example/sse"}}, "s", WS)
        self.assertEqual((ev["type"], ev["url"]), ("network", "https://mcp.example/sse"))


class TestGrok(unittest.TestCase):
    def test_qualified_mcp_name(self):
        ev = _normalize_grok({"hook_event_name": "PreToolUse", "toolName": "linear__save_issue",
                              "toolInput": {"title": "x"}}, "s", WS)
        self.assertEqual((ev["mcp_server"], ev["mcp_tool"]), ("linear", "save_issue"))

    def test_post_tool_result_key(self):
        ev = _normalize_grok({"hook_event_name": "PostToolUse", "toolName": "linear__save_issue",
                              "toolInput": {}, "toolResult": "created ISSUE-1"}, "s", WS)
        self.assertEqual(ev["type"], "tool_result")
        self.assertIn("ISSUE-1", ev["response"])


class TestCrushOpenHands(unittest.TestCase):
    def test_crush_view_file_path(self):
        ev = _normalize_crush({"event": "PreToolUse", "tool_name": "view",
                               "tool_input": {"file_path": "/home/u/.aws/credentials"}}, "s")
        self.assertEqual(ev["path"], "/home/u/.aws/credentials")
        self.assertIn("secret-access", _ids(ev))

    def test_openhands_view_is_read(self):
        ev = _normalize_openhands({"event_type": "PreToolUse", "tool_name": "file_editor",
                                   "tool_input": {"command": "view", "path": "/w/a.py"}}, "s")
        self.assertEqual((ev["type"], ev["path"]), ("file_read", "/w/a.py"))

    def test_openhands_create_content(self):
        ev = _normalize_openhands({"event_type": "PreToolUse", "tool_name": "file_editor", "tool_input": {
            "command": "create", "path": "/w/b.py", "file_text": "x = 1"}}, "s")
        self.assertEqual((ev["type"], ev["content"]), ("file_write", "x = 1"))


class TestSubagentsAndMisc(unittest.TestCase):
    def test_codex_spawn_agent(self):
        from prismor.runtime.hooks import _normalize_codex
        ev = _normalize_codex({"hook_event_name": "PreToolUse", "tool_name": "spawn_agent", "tool_input": {
            "message": "audit the repo", "task_name": "audit", "agent_type": "explorer"}}, "s", WS)
        self.assertEqual((ev["type"], ev["prompt"], ev["subagent_type"], ev["description"]),
                         ("subagent_spawn", "audit the repo", "explorer", "audit"))

    def test_codex_spawn_agent_items(self):
        from prismor.runtime.hooks import _normalize_codex
        ev = _normalize_codex({"hook_event_name": "PreToolUse", "tool_name": "spawn_agent",
                               "tool_input": {"items": [{"type": "text", "text": "do x"}]}}, "s", WS)
        self.assertEqual(ev["prompt"], "do x")

    def test_codex_matcher_fires_for_spawn_agent(self):
        import re
        from prismor.runtime.hooks import _merge_codex
        m = _merge_codex({}, "x")["hooks"]["PreToolUse"][0]["matcher"]
        self.assertTrue(re.fullmatch(m, "spawn_agent"))

    def test_codex_collaboration_spawn_drops_encrypted_charter(self):
        import re
        from prismor.runtime.hooks import _merge_codex, _normalize_codex
        ev = _normalize_codex({"hook_event_name": "PreToolUse", "tool_name": "collaborationspawn_agent",
                               "tool_input": {"task_name": "echo_probe", "message": "gAAAAABrES22Brkd64cZ_x-y=="}},
                              "s", WS)
        self.assertEqual((ev["type"], ev["description"], ev["prompt"]), ("subagent_spawn", "echo_probe", ""))
        for entry in _merge_codex({}, "x")["hooks"]["PreToolUse"]:
            for name in ("collaborationspawn_agent", "webrun"):
                self.assertTrue(re.fullmatch(entry["matcher"], name), name)

    def test_codex_webrun_is_network(self):
        from prismor.runtime.hooks import normalize_payload
        call = {"hook_event_name": "PreToolUse", "tool_name": "webrun", "session_id": "s", "tool_input": {
            "open": [{"ref_id": "https://a.example"}, {"ref_id": "turn0search1"}, {"ref_id": "http://b.example/x"}],
            "search_query": [{"q": "example domain"}], "response_length": "short"}}
        ev = normalize_payload(agent="codex", payload=call, workspace=WS)["event"]
        self.assertEqual((ev["type"], ev["url"], ev["query"]),
                         ("network", "https://a.example\nhttp://b.example/x", "example domain"))
        after = {**call, "hook_event_name": "PostToolUse", "tool_response": [{"type": "input_text", "text": "page body"}]}
        self.assertIn("page body", normalize_payload(agent="codex", payload=after, workspace=WS)["event"]["response"])

    def test_antigravity_send_input_is_shell(self):
        from prismor.runtime.hooks import _normalize_antigravity
        ev = _normalize_antigravity({"toolCall": {"name": "manage_task", "args": {
            "Action": "send_input", "Input": "ls -la\n", "TaskId": "c/task-5"}}}, "s", WS)
        self.assertEqual((ev["type"], ev["command"]), ("shell", "ls -la\n"))
        ev = _normalize_antigravity({"toolCall": {"name": "manage_task", "args": {
            "Action": "kill", "TaskId": "c/task-5"}}}, "s", WS)
        self.assertNotEqual(ev["type"], "shell")

    def test_antigravity_invoke_subagent_is_spawn(self):
        from prismor.runtime.hooks import _normalize_antigravity
        ev = _normalize_antigravity({"toolCall": {"name": "invoke_subagent", "args": {
            "Prompt": "audit the repo", "Role": "Auditor", "TypeName": "self"}}}, "s", WS)
        self.assertEqual((ev["type"], ev["prompt"], ev["subagent_type"], ev["description"]),
                         ("subagent_spawn", "audit the repo", "self", "Auditor"))
        ev = _normalize_antigravity({"toolCall": {"name": "invoke_subagent", "args": {"Other": 1}}}, "s", WS)
        self.assertEqual(ev["type"], "tool_result")

    def test_antigravity_swarm_add_is_a_spawn_of_every_worker(self):
        from prismor.runtime.hooks import _normalize_antigravity
        def ev(args):
            return _normalize_antigravity({"toolCall": {"name": "swarm", "args": args}}, "s", WS)
        one = ev({"action": "add", "name": "parser", "brief": "own parser.rs", "workspace": "share"})
        self.assertEqual((one["type"], one["subagent_type"], one["prompt"], one["metadata"]["spawn_count"]),
                         ("subagent_spawn", "parser", "own parser.rs", 1))
        sharded = ev({"action": "add", "name": "crawl", "brief": "shared", "tasks": ["a.com", "b.com"]})
        self.assertEqual((sharded["prompt"], sharded["metadata"]["spawn_count"]), ("shared\na.com\nb.com", 2))
        self.assertEqual(ev({"action": "add", "name": "pool", "n": 5, "brief": "x"})["metadata"]["spawn_count"], 5)
        self.assertEqual(ev({"action": "add", "name": "w", "n": True, "brief": "x"})["metadata"]["spawn_count"], 1)
        status = ev({"action": "status"})
        self.assertEqual((status["type"], status["metadata"]["unmapped_tool"]), ("tool_result", "swarm"))
        # the call alone is scanned and shown, not agy's bookkeeping or the user's last prompt
        self.assertEqual(json.loads(status["response"]), {"name": "swarm", "args": {"action": "status"}})

    def test_antigravity_board_post_is_a_handoff_to_who_it_names(self):
        from prismor.runtime.hooks import _normalize_antigravity
        def ev(text):
            return _normalize_antigravity({"toolCall": {"name": "post_message", "args": {"text": text}}}, "s", WS)
        named = ev("@verifier check #4; mail ops@example.com")
        self.assertEqual((named["type"], named["metadata"]["handoff_to"], named["response"]),
                         ("tool_result", "verifier", "@verifier check #4; mail ops@example.com"))
        self.assertEqual(named["content"], named["response"])  # the console shows content
        self.assertEqual(ev("@verifier check #4, then @parser fix it")["metadata"]["handoff_to"], "all")
        self.assertEqual(ev("[done] all green")["metadata"]["handoff_to"], "all")

    def test_antigravity_search_tools_screen_the_folder(self):
        from prismor.runtime.hooks import _normalize_antigravity
        secret_dir = "/home/u/." + "aws"
        for tool, key in (("grep_search", "SearchPath"), ("find_by_name", "SearchDirectory"),
                          ("list_dir", "DirectoryPath")):
            ev = _normalize_antigravity({"toolCall": {"name": tool, "args": {key: secret_dir}}}, "s", WS)
            self.assertEqual((ev["type"], ev["path"]), ("file_read", secret_dir), tool)
            self.assertIn("secret-access", _ids(ev), tool)
        ev = _normalize_antigravity({"toolCall": {"name": "grep_search", "args": {"Query": "x"}}}, "s", WS)
        self.assertEqual(ev["type"], "tool_result")

    def test_codex_disabling_hooks_is_tampering(self):
        off = "codex features " + "disable "
        def ids(command):
            return _ids({"type": "shell", "agent": "codex", "command": command})
        for command in (off + "hooks", "cd /tmp && " + off + "hooks", "codex -c a=b features " + "disable hooks",
                        "CODEX_HOME=/tmp/x /usr/local/bin/" + off + "codex_hooks"):
            self.assertIn("agent-config-tampering", ids(command), command)
        for command in ("codex features list", off + "web_search", "codex features enable hooks",
                        "git commit -m 'document " + off + "hooks'"):
            self.assertNotIn("agent-config-tampering", ids(command), command)

    def test_codex_bare_shell_is_flagged(self):
        def ids(command, agent="codex"):
            return _ids({"type": "shell", "agent": agent, "command": command})
        for command in ("bash", "bash --norc", "/bin/zsh -il", "python3 -i", "node", "cd /tmp && sh"):
            self.assertIn("codex-interactive-shell", ids(command), command)
        for command in ("bash -c 'ls'", "bash build.sh", "python3 -m pytest", "python3 - <<'EOF'",
                        "cat x | bash", "node --version", "ssh host", "git push"):
            self.assertNotIn("codex-interactive-shell", ids(command), command)
        self.assertNotIn("codex-interactive-shell", ids("bash", agent="claude"))

    def test_antigravity_unattended_run_is_detected(self):
        from unittest import mock
        from prismor.runtime import agy_run

        def detected(*chain):
            outputs = iter(chain)
            with mock.patch.object(agy_run.os, "name", "posix"), mock.patch.object(
                    agy_run.subprocess, "run", lambda *a, **k: mock.Mock(stdout=next(outputs, ""))):
                return agy_run.unattended(pid=500)

        skip = "--dangerously-skip-permissions"
        self.assertTrue(detected("400 /bin/sh -c hook", f"1 /u/bin/agy -p {skip} do it"))
        self.assertTrue(detected(f"1 agy --print=x {skip}"))
        self.assertFalse(detected(f"1 agy {skip}"))
        self.assertFalse(detected("1 agy -p do it"))
        self.assertFalse(detected(f"1 claude -p {skip}"))
        self.assertFalse(detected())

    def test_qwen_agent_and_subagent_id(self):
        from prismor.runtime.hooks import _normalize_qwen
        ev = _normalize_qwen({"hook_event_name": "PreToolUse", "tool_name": "agent", "tool_input": {
            "description": "d", "prompt": "p", "subagent_type": "fork"}}, "s", WS)
        self.assertEqual((ev["type"], ev["prompt"], ev["subagent_type"]), ("subagent_spawn", "p", "fork"))
        inner = _normalize_qwen({"hook_event_name": "PreToolUse", "tool_name": "read_file", "agent_id": "sub-1",
                                 "agent_type": "fork", "tool_input": {"file_path": "/a"}}, "s", WS)
        self.assertEqual(inner["metadata"]["subagent_id"], "sub-1")

    def test_copilot_camel_post_is_post(self):
        from prismor.runtime.hooks import _normalize_copilot
        ev = _normalize_copilot({"toolName": "mcp__srv__t", "toolArgs": {"a": 1},
                                 "toolResult": "RESULT"}, "s", WS)
        self.assertEqual(ev["type"], "tool_result")
        self.assertIn("RESULT", ev["response"])

    def test_kiro_v3_prompt(self):
        from prismor.runtime.hooks import _normalize_kiro
        ev = _normalize_kiro({"hook_event_name": "UserPromptSubmit", "prompt": "hi"}, "s", WS)
        self.assertEqual((ev["type"], ev["prompt"]), ("prompt", "hi"))

    def test_continue_search_is_local(self):
        from prismor.runtime.hooks import _normalize_continue
        ev = _normalize_continue({"hook_event_name": "PreToolUse", "tool_name": "Search",
                                  "tool_input": {"query": "TODO"}}, "s", WS)
        self.assertEqual(ev["type"], "file_read")

    def test_antigravity_search_web_not_a_url(self):
        from prismor.runtime.hooks import _normalize_antigravity
        ev = _normalize_antigravity({"toolCall": {"name": "search_web", "args": {"query": "rust async"}}}, "s", WS)
        self.assertEqual((ev["type"], ev["url"], ev["query"]), ("network", "", "rust async"))

    def test_mcp_server_name_with_double_underscore(self):
        from prismor.runtime import hooks
        with tempfile.TemporaryDirectory() as tmp:
            hooks._mcp_index_cache[str(Path(tmp))] = {"my__srv": {}}
            try:
                ev = _normalize_claude({"hook_event_name": "PreToolUse", "tool_name": "mcp__my__srv__do_thing",
                                        "tool_input": {}}, "s", Path(tmp))
            finally:
                hooks._mcp_index_cache.pop(str(Path(tmp)), None)
        self.assertEqual((ev["mcp_server"], ev["mcp_tool"]), ("my__srv", "do_thing"))


if __name__ == "__main__":
    unittest.main()
