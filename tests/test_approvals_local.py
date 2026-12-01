"""One-shot human approvals: block -> `prismor approvals approve <id>` -> the
same call runs once, then blocks again. Driven through the real hook
dispatcher, because the bug that mattered (an approval spent but the call
still blocked) only showed up there.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from prismor.runtime import approvals_local  # noqa: E402

_CANARY_POLICY = """rules:
  - id: approval-canary
    severity: CRITICAL
    category: destructive_command
    title: Test canary for one-shot approvals
    event_types: [shell]
    fields: [command]
    patterns: ['approval-canary']
    action: block
"""


class TestHookApprovals(unittest.TestCase):
    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.ws = Path(tempfile.mkdtemp())
        (self.ws / ".prismor").mkdir()
        (self.ws / ".prismor" / "policy.yaml").write_text(_CANARY_POLICY)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PRISMOR_")}
        self.env.update(PRISMOR_HOME=self.home, PYTHONPATH=str(ROOT))
        os.environ["PRISMOR_HOME"] = self.home  # for approvals_local in-process

    def tearDown(self):
        os.environ.pop("PRISMOR_HOME", None)

    def _hook(self, command, agent="codex", call_id=None, workspace_flag=False):
        payload = {"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.ws),
                   "tool_name": "Bash", "tool_input": {"command": command}}
        if call_id:
            payload["tool_use_id"] = call_id
        ws_args = ["--workspace", str(self.ws)] if workspace_flag else []
        return subprocess.run(
            [sys.executable, "-m", "prismor.runtime.immunity_cli", "hook-dispatch",
             "--agent", agent, "--mode", "enforce", *ws_args],
            input=json.dumps(payload), capture_output=True, text=True, cwd=self.ws,
            env=self.env, timeout=120)

    def _pending(self):
        return [r for r in approvals_local.list_requests() if r["status"] == "pending"]

    def test_block_approve_runs_once(self):
        first = self._hook("echo approval-canary")
        self.assertEqual(first.returncode, 2)
        (req,) = self._pending()
        self.assertIn(f"prismor approvals approve {req['id']}", first.stderr)

        approvals_local.decide(req["id"], approve=True)
        self.assertEqual(self._hook("echo approval-canary").returncode, 0)

        again = self._hook("echo approval-canary")
        self.assertEqual(again.returncode, 2, "an approval is spent by the call it lets through")
        self.assertNotEqual(self._pending()[0]["id"], req["id"])

    def test_global_and_project_hook_share_one_approval(self):
        # #752: a global hook (no --workspace) and a project hook both screen
        # each call. The first spent the approval, the second blocked the same
        # call under a new id, forever.
        cmd = "echo approval-canary"
        self.assertEqual(self._hook(cmd, call_id="t1").returncode, 2)
        self.assertEqual(self._hook(cmd, call_id="t1", workspace_flag=True).returncode, 2)
        (req,) = self._pending()
        approvals_local.decide(req["id"], approve=True)
        self.assertEqual(self._hook(cmd, call_id="t2").returncode, 0)
        self.assertEqual(self._hook(cmd, call_id="t2", workspace_flag=True).returncode, 0)
        self.assertEqual(self._hook(cmd, call_id="t3").returncode, 2, "still once only")

    def test_nested_project_and_global_hook_share_one_approval(self):
        # The global hook selects the Git root; --workspace selects the project.
        (self.ws / ".git").mkdir()
        self.ws = self.ws / "project"
        (self.ws / ".prismor").mkdir(parents=True)
        (self.ws / ".prismor" / "policy.yaml").write_text(_CANARY_POLICY)
        cmd = "echo approval-canary"
        for project in (False, True):
            self.assertEqual(self._hook(cmd, agent="claude", call_id="t1",
                                        workspace_flag=project).returncode, 2)
        (req,) = self._pending()
        approvals_local.decide(req["id"], approve=True)
        for project in (True, False):
            self.assertEqual(self._hook(cmd, agent="claude", call_id="t2",
                                        workspace_flag=project).returncode, 0)
        self.assertEqual(self._hook(cmd, agent="claude", call_id="t3").returncode, 2)

    def test_fingerprint_keeps_action_and_session_boundaries(self):
        payload = {"cwd": str(self.ws), "session_id": "s1", "tool_name": "Bash",
                   "tool_input": {"command": "echo approval-canary"}}
        fp = approvals_local.fingerprint("claude", self.ws, payload, {})
        self.assertEqual(fp, approvals_local.fingerprint("claude", self.ws.parent, payload, {}))
        for change in ({"cwd": str(self.ws / "other")}, {"session_id": "s2"},
                       {"tool_name": "Other"}, {"tool_input": {"command": "another call"}}):
            with self.subTest(change=change):
                self.assertNotEqual(fp, approvals_local.fingerprint("claude", self.ws, payload | change, {}))
        self.assertNotEqual(fp, approvals_local.fingerprint("codex", self.ws, payload, {}))
        for change in ({"cwd": ""}, {"cwd": "relative"}, {"cwd": None}, {"session_id": ""}):
            incomplete = payload | change
            self.assertNotEqual(approvals_local.fingerprint("claude", self.ws, incomplete, {}),
                                approvals_local.fingerprint("claude", self.ws.parent, incomplete, {}))

    def test_hold_open_approval_is_shared_only_by_the_same_call(self):
        req = approvals_local.request("fp", agent="claude", session_id="s1", finding={}, summary="test")
        approvals_local.decide(req["id"], approve=True)
        with patch.object(approvals_local.time, "sleep"):
            self.assertTrue(approvals_local.wait(req["id"], 1, call_id="t1"))
            self.assertTrue(approvals_local.wait(req["id"], 1, call_id="t1"))
            self.assertFalse(approvals_local.wait(req["id"], 1, call_id="t2"))
        self.assertIsNotNone(approvals_local.consume("fp", "t1"))
        self.assertIsNone(approvals_local.consume("fp", "t2"))
        req = approvals_local.request("expired", agent="claude", session_id="s1", finding={}, summary="test")
        approvals_local.decide(req["id"], approve=True)
        with patch.object(approvals_local.time, "sleep"), patch.object(
            approvals_local.time, "time", return_value=approvals_local.time.time() + approvals_local.APPROVED_TTL + 1
        ):
            self.assertFalse(approvals_local.wait(req["id"], 1, call_id="t3"))
            self.assertIsNone(approvals_local.consume("expired", "t3"))

    def test_call_allowed_another_way_closes_its_request(self):
        # Allowed in the agent's prompt, by `prismor allow` or a policy change:
        # the call ran, so the dashboard must stop asking about it.
        self._hook("echo approval-canary")
        (req,) = self._pending()
        self.assertEqual(req["tool"], "Bash")
        self.assertEqual(Path(req["workspace"]).resolve(), self.ws.resolve())
        (self.ws / ".prismor" / "policy.yaml").write_text("rules: []\n")
        self.assertEqual(self._hook("echo approval-canary").returncode, 0)
        self.assertEqual(self._pending(), [])

    def test_approval_is_for_that_exact_call(self):
        self._hook("echo approval-canary one")
        approvals_local.decide(self._pending()[0]["id"], approve=True)
        self.assertEqual(self._hook("echo approval-canary two").returncode, 2)

    def test_agent_cannot_approve_or_touch_the_file(self):
        for cmd in ("prismor approvals approve abc123", "cat ~/.prismor/approvals.json"):
            out = self._hook(cmd)
            self.assertEqual(out.returncode, 2, cmd)
            self.assertIn("prismor-self-edit", out.stderr)
        self.assertEqual(self._hook("prismor approvals").returncode, 0, "listing stays open")

    def test_approve_needs_a_terminal(self):
        out = subprocess.run(
            [sys.executable, "-m", "prismor.runtime.immunity_cli", "approvals", "approve", "abc123"],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, env=self.env, timeout=60)
        self.assertEqual(out.returncode, 1)
        self.assertIn("in a terminal", out.stderr)

    def test_hold_open_only_where_verified_and_capped(self):
        os.environ["PRISMOR_APPROVAL_WAIT"] = "999"
        try:
            self.assertEqual(approvals_local.wait_seconds("claude"), approvals_local.MAX_WAIT)
            self.assertEqual(approvals_local.wait_seconds("goose"), 0)
        finally:
            os.environ.pop("PRISMOR_APPROVAL_WAIT")

    def test_list_requests_is_read_only(self):
        # Listing must not open a write lock so read-only sandboxes can still inspect the queue.
        req = approvals_local.request("fp-ro", agent="codex", session_id="s1", finding={"ruleId": "r"}, summary="cmd")
        lock_file = approvals_local.path().with_name(approvals_local.path().name + ".lock")
        if lock_file.exists():
            lock_file.unlink()
        recs = approvals_local.list_requests()
        self.assertEqual([r["id"] for r in recs], [req["id"]])
        self.assertFalse(lock_file.exists(), "list_requests should not create a write lock")

    def test_decide_marks_already_decided_and_empty_prismor_home_falls_back(self):
        req = approvals_local.request("fp-dup", agent="codex", session_id="s1", finding={"ruleId": "r"}, summary="cmd")
        first = approvals_local.decide(req["id"], approve=True)
        self.assertTrue(first["changed"])
        second = approvals_local.decide(req["id"], approve=False)
        self.assertFalse(second["changed"])
        self.assertEqual(second["status"], "approved")

        with patch.dict(os.environ, {"PRISMOR_HOME": ""}):
            self.assertEqual(approvals_local._home(), Path.home() / ".prismor")

    def test_cli_reports_missing_store_path_and_already_decided(self):
        from prismor.runtime import cli as runtime_cli
        import argparse
        from contextlib import redirect_stderr
        from io import StringIO

        req = approvals_local.request("fp-cli", agent="codex", session_id="s1", finding={"ruleId": "r"}, summary="cmd")
        approvals_local.decide(req["id"], approve=True)

        err = StringIO()
        with patch.object(sys.stdin, "isatty", return_value=True), redirect_stderr(err):
            rc = runtime_cli._approvals_cmd(argparse.Namespace(action="approve", id=req["id"]))
        self.assertEqual(rc, 1)
        self.assertIn(f"{req['id']} is already approved.", err.getvalue())

        err2 = StringIO()
        with patch.object(sys.stdin, "isatty", return_value=True), redirect_stderr(err2):
            rc2 = runtime_cli._approvals_cmd(argparse.Namespace(action="approve", id="deadbeef"))
        self.assertEqual(rc2, 1)
        self.assertIn(str(approvals_local.path()), err2.getvalue())
        self.assertIn("prismor approvals --all", err2.getvalue())

    def test_supports_finding_excludes_non_overridable_subsystems(self):
        for finding in (
            {"ruleId": "codex-cloak-placeholder"},
            {"ruleId": "codex-cloak-read-guard"},
            {"ruleId": "agent-disabled"},
            {"ruleId": "org-tool-deny"},
            {"ruleId": "egress-deny", "egressSource": "remote"},
            {"ruleId": "egress-allowlist", "egressSource": "remote"},
        ):
            with self.subTest(finding=finding):
                self.assertFalse(approvals_local.supports_finding(finding))

        for finding in (
            {"ruleId": "approval-canary"},
            {"ruleId": "egress-allowlist", "egressSource": "local"},
        ):
            with self.subTest(finding=finding):
                self.assertTrue(approvals_local.supports_finding(finding))

    def test_approve_command_surfaces_relocated_prismor_home(self):
        # self.home is a temp dir (relocated), so approve_command includes PRISMOR_HOME.
        relocated_cmd = approvals_local.approve_command("abc123")
        self.assertIn(f"PRISMOR_HOME={self.home}", relocated_cmd)
        self.assertTrue(relocated_cmd.endswith("prismor approvals approve abc123"))

        # Default ~/.prismor keeps the clean form.
        with patch.dict(os.environ, {"PRISMOR_HOME": str(Path.home() / ".prismor")}):
            self.assertEqual(approvals_local.approve_command("abc123"), "prismor approvals approve abc123")
        with patch.dict(os.environ, {}, clear=False):
            env_copy = os.environ.copy()
            env_copy.pop("PRISMOR_HOME", None)
            with patch.dict(os.environ, env_copy, clear=True):
                self.assertEqual(approvals_local.approve_command("abc123"), "prismor approvals approve abc123")

    def test_list_requests_surfaces_permission_error_in_cli(self):
        from prismor.runtime import cli as runtime_cli
        import argparse
        from contextlib import redirect_stderr
        from io import StringIO

        err = StringIO()
        with patch.object(approvals_local, "list_requests", side_effect=PermissionError("denied")), redirect_stderr(err):
            rc = runtime_cli._approvals_cmd(argparse.Namespace(action="list", all=False, json=False))
        self.assertEqual(rc, 1)
        self.assertIn("permission denied", err.getvalue())
        self.assertIn(str(approvals_local.path()), err.getvalue())


if __name__ == "__main__":
    unittest.main()
