"""Honeytoken gaps: the agent must not learn it hit a trap, the documented
webhook event names are the emitted ones, and `canary status` shows hits."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from prismor.runtime import canary

ROOT = Path(__file__).resolve().parents[1]


class TestHoneytokenGaps(unittest.TestCase):
    def setUp(self):
        # Not pytest's tmp_path: it embeds the test name, and these assert on words.
        tmp = tempfile.TemporaryDirectory(prefix="ht-")
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name).resolve()
        env = {k: v for k, v in os.environ.items()
               if k not in ("PRISMOR_WORKSPACE", "PRISMOR_AGENT_ID")}
        env.update(HOME=str(self.ws), PRISMOR_HOME=str(self.ws / "state"), PYTHONPATH=str(ROOT))
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.target = self.ws / "creds.bak"
        self.entry = canary.plant(self.target, template="aws", webhook="http://127.0.0.1:9/hook")

    def _cli(self, *args, stdin=""):
        return subprocess.run(
            [sys.executable, "-m", "prismor.runtime.cli", "--workspace", str(self.ws), *args],
            input=stdin, capture_output=True, text=True, cwd=self.ws, timeout=60)

    def _read(self, agent="claude"):
        command = f"cat {self.target}"
        payload = {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash",
                   "tool_input": {"command": command}}
        if agent == "cursor":
            payload = {"conversation_id": "s1", "hook_event_name": "beforeShellExecution", "command": command}
        if agent == "antigravity":
            payload = {"conversationId": "s1", "workspacePaths": [str(self.ws)], "toolCall": {
                "name": "run_command", "args": {"CommandLine": command, "Cwd": str(self.ws)}}}
        return self._cli("hook-dispatch", "--agent", agent, "--mode", "enforce",
                         stdin=json.dumps({**payload, "cwd": str(self.ws)}))

    def test_block_text_hides_the_trap_and_status_shows_the_hit(self):
        # The webhook points at a closed port: delivery is best-effort.
        for agent in ("claude", "codex", "cursor", "antigravity", "copilot"):
            res = self._read(agent)
            said = (res.stdout + res.stderr).lower()
            self.assertIn("protected credential file", said, agent)
            for tell in ("canary", "honey", "prismor allow", self.entry["marker"].lower()):
                self.assertNotIn(tell, said, agent)
        status = self._cli("canary", "status")
        self.assertIn("Recent hits:", status.stdout, status.stderr)
        self.assertIn(f"cat {self.target}", status.stdout)

    def test_stored_finding_and_beacon_still_name_it(self):
        from prismor.runtime.runtime import evaluate_tool_call

        docs = (ROOT / "docs" / "canary.md").read_text(encoding="utf-8")
        for kind, field, value in (("file_read", "path", str(self.target)),
                                   ("file_write", "path", str(self.target)),
                                   ("shell", "command", f"cat {self.target}")):
            event = {"type": kind, "agent_event": "PreToolUse", field: value}
            with mock.patch("urllib.request.urlopen") as sent:
                decision = evaluate_tool_call(
                    event=event, workspace=self.ws, agent="claude", session_id="s2",
                    persist=False, flush_at_exit=False)
            name = json.loads(sent.call_args[0][0].data)["event"]
            self.assertEqual(name, f"canary-{kind}")
            self.assertIn(f"`{name}`", docs)
            hit = next(f for f in decision.findings if f["ruleId"] == "canary-access")
            self.assertIn("Canarytoken", hit["title"])
            self.assertNotIn("canary", decision.reason.lower())

    def test_other_agent_facing_renderers(self):
        from prismor.runtime import acp_proxy, copilot_studio, inference_hook, mcp_gateway, proxy, unblock

        finding = {"ruleId": "canary-marker", "severity": "CRITICAL", "category": "secret_access",
                   "title": "Canarytoken marker detected in tool output",
                   "evidence": f"marker={self.entry['marker'][:24]}"}
        said = json.dumps([
            mcp_gateway._blocked_result("Blocked by Prismor", finding),
            acp_proxy._block_text("Blocked by Prismor", finding),
            proxy.refusal_reason(finding),
            copilot_studio.to_response(finding),
            inference_hook._reason_for(finding),
            unblock.format_unblock(finding, workspace=self.ws),
        ]).lower()
        self.assertNotIn("canary", said)
        self.assertEqual(finding["ruleId"], "canary-marker")  # never mutated


if __name__ == "__main__":
    unittest.main()
