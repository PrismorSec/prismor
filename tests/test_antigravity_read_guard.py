"""#1203: Antigravity hooks cannot redact tool output, so a read of a file that
holds a vaulted secret is blocked, through agy's own read tools and the shell."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from prismor.runtime import approvals_local, unblock
from prismor.runtime.cloaking.secrets_store import add_secret

ROOT = Path(__file__).resolve().parents[1]
RULE = "antigravity-cloak-read-guard"


class TestAntigravityReadGuard(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix="agy-rg-")
        self.addCleanup(tmp.cleanup)
        self.ws = Path(tmp.name).resolve()
        env = {k: v for k, v in os.environ.items()
               if k not in ("PRISMOR_WORKSPACE", "PRISMOR_AGENT_ID", "PRISMOR_SECRETS_DIR")}
        env.update(HOME=str(self.ws), PRISMOR_HOME=str(self.ws / "state"), PYTHONPATH=str(ROOT))
        patcher = mock.patch.dict(os.environ, env, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        add_secret("BENCH_KEY", "sk-test-agy-0123456789")
        (self.ws / "secrets.env").write_text("BENCH_KEY=sk-test-agy-0123456789\n")
        (self.ws / "notes.txt").write_text("nothing secret here\n")

    def _call(self, name, args):
        payload = {"conversationId": "s1", "workspacePaths": [str(self.ws)], "cwd": str(self.ws),
                   "toolCall": {"name": name, "args": args}}
        res = subprocess.run(
            [sys.executable, "-m", "prismor.runtime.cli", "--workspace", str(self.ws),
             "hook-dispatch", "--agent", "antigravity", "--mode", "enforce"],
            input=json.dumps(payload), capture_output=True, text=True, cwd=self.ws, timeout=60)
        return res.stdout + res.stderr

    def test_reads_of_a_vaulted_file_are_blocked(self):
        calls = [
            ("read_file", {"Path": str(self.ws / "secrets.env")}),
            ("view_file", {"AbsolutePath": str(self.ws / "secrets.env")}),
            ("run_command", {"CommandLine": "cat secrets.env", "Cwd": str(self.ws)}),
            ("run_command", {"CommandLine": "grep -r BENCH_KEY .", "Cwd": str(self.ws)}),
        ]
        for name, args in calls:
            said = self._call(name, args)
            self.assertIn(RULE, said, name)
            self.assertNotIn("sk-test-agy-0123456789", said, name)

    def test_other_reads_pass(self):
        for name, args in [("read_file", {"Path": str(self.ws / "notes.txt")}),
                           ("run_command", {"CommandLine": "cat notes.txt", "Cwd": str(self.ws)}),
                           ("list_dir", {"DirectoryPath": str(self.ws)})]:
            self.assertNotIn(RULE, self._call(name, args), name)

    def test_no_one_shot_approval_and_agent_named_in_steps(self):
        self.assertFalse(approvals_local.supports_rule(RULE))
        steps = "\n".join(unblock.unblock_steps({"ruleId": RULE}))
        self.assertIn("Antigravity hooks cannot", steps)


if __name__ == "__main__":
    unittest.main()
