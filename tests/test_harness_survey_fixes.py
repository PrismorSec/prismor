"""Fixes from the 2026-12-08 harness hook survey (AGENT_INTEGRATIONS.md).

- Copilot verdicts carry the flat keys (Copilot CLI) and hookSpecificOutput
  (VS Code agent mode's Local harness reads only the nested form).
- VS Code agent mode sends its model-facing tool names (chatHookService.ts).
- Claude's PreSkillShellCommand (a skill's injected `!` command) is hooked,
  never rewritten, and fails closed under the sandbox.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_r4_decisions import _POLICY, _REPO  # noqa: E402

from prismor.runtime import hook_caps  # noqa: E402
from prismor.runtime.hook_failclosed import copilot_decision  # noqa: E402
from prismor.runtime.hooks import _merge_claude, normalize_payload  # noqa: E402


class CopilotDecision(unittest.TestCase):
    def test_flat_and_nested(self):
        out = json.loads(copilot_decision("deny", "no"))
        self.assertEqual(out["permissionDecision"], "deny")
        self.assertEqual(out["permissionDecisionReason"], "no")
        self.assertEqual(out["hookSpecificOutput"],
                         {"hookEventName": "PreToolUse", "permissionDecision": "deny",
                          "permissionDecisionReason": "no"})


class VSCodeToolNames(unittest.TestCase):
    def _event(self, tool, tool_input):
        payload = {"hook_event_name": "PreToolUse", "session_id": "s", "tool_name": tool,
                   "tool_input": tool_input, "tool_use_id": "u", "cwd": "/w"}
        return normalize_payload(agent="copilot", payload=payload, workspace=Path("/w"))["event"]

    def test_terminal(self):
        e = self._event("run_in_terminal", {"command": "ls -la", "isBackground": False})
        self.assertEqual((e["type"], e["command"]), ("shell", "ls -la"))

    def test_file_edits(self):
        for tool, inp, content in [
            ("create_file", {"filePath": "/w/.env", "content": "A=1"}, "A=1"),
            ("replace_string_in_file", {"filePath": "/w/.env", "oldString": "a", "newString": "b"}, "b"),
            ("insert_edit_into_file", {"filePath": "/w/.env", "code": "x", "explanation": ""}, "x"),
        ]:
            e = self._event(tool, inp)
            self.assertEqual((e["type"], e["path"], e["content"]), ("file_write", "/w/.env", content), tool)

    def test_multi_replace_lists_every_path(self):
        e = self._event("multi_replace_string_in_file", {"replacements": [
            {"filePath": "/w/a.py", "oldString": "a", "newString": "b"},
            {"filePath": "/home/u/.bashrc", "oldString": "", "newString": "c"}]})
        self.assertEqual(e["type"], "file_write")
        self.assertEqual(e["metadata"]["patch_paths"], ["/w/a.py", "/home/u/.bashrc"])

    def test_fetch_and_subagent(self):
        e = self._event("fetch_webpage", {"urls": ["https://a.example", "http://b.example"], "query": "q"})
        self.assertEqual((e["type"], e["url"]), ("network", "https://a.example\nhttp://b.example"))
        e = self._event("runSubagent", {"prompt": "do x", "description": "d"})
        self.assertEqual((e["type"], e["prompt"]), ("subagent_spawn", "do x"))


class PreSkillShellCommand(unittest.TestCase):
    def test_registered(self):
        hooks = _merge_claude({}, "CMD", Path("/w"))["hooks"]
        self.assertEqual(hooks["PreSkillShellCommand"],
                         [{"matcher": "*", "hooks": [{"type": "command", "command": "CMD"}]}])

    def test_never_rewritten(self):
        self.assertTrue(hook_caps.supports_rewrite("claude", {"hook_event_name": "PreToolUse"}))
        self.assertFalse(hook_caps.supports_rewrite("claude", {"hook_event_name": "PreSkillShellCommand"}))

    def _dispatch(self, policy: str, command: str):
        home, ws = Path(tempfile.mkdtemp()), Path(tempfile.mkdtemp())
        (ws / ".prismor").mkdir()
        (ws / ".prismor" / "policy.yaml").write_text(policy)
        payload = {"hook_event_name": "PreSkillShellCommand", "tool_name": "Bash",
                   "tool_input": {"command": command}, "tool_use_id": "t:inner:preamble-0",
                   "command_name": "demo", "command_source": "projectSettings",
                   "invoked_by": "user", "session_id": "pss", "cwd": str(ws)}
        env = dict(os.environ, PRISMOR_HOME=str(home), PRISMOR_SECRETS_DIR=str(home / "secrets"),
                   PYTHONPATH=str(_REPO))
        env.pop("CLAUDE_PROJECT_DIR", None)
        return subprocess.run(
            [sys.executable, "-m", "prismor.runtime.immunity_cli", "hook-dispatch", "--agent", "claude",
             "--workspace", str(ws), "--mode", "enforce"],
            input=json.dumps(payload), capture_output=True, text=True, env=env)

    def test_deny_exits_2(self):
        proc = self._dispatch(_POLICY, "echo R4_DENY_MARKER")
        self.assertEqual(proc.returncode, 2, proc.stderr)

    def test_allow_is_silent(self):
        proc = self._dispatch(_POLICY, "echo plain")
        self.assertEqual((proc.returncode, proc.stdout.strip()), (0, ""), proc.stderr)

    @unittest.skipUnless(sys.platform == "darwin" or sys.platform.startswith("linux"), "no OS sandbox")
    def test_sandbox_fails_closed(self):
        proc = self._dispatch('version: "1.0"\nsettings:\n  sandbox:\n    enabled: true\nrules: []\n',
                              "echo hi > out.txt")
        self.assertEqual(proc.returncode, 2, proc.stdout)
        self.assertIn("skill's shell command", proc.stderr)
        self.assertNotIn("updatedInput", proc.stdout)


if __name__ == "__main__":
    unittest.main()
