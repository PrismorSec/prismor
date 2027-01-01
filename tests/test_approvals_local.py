"""One-shot human approvals: block -> `prismor approvals approve <id>` -> the
same call runs once, then blocks again. Driven through the real hook
dispatcher, because the bug that mattered (an approval spent but the call
still blocked) only showed up there.
"""
import json
import os
import shlex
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

    def test_approve_for_window_repeats_same_call_until_it_ends(self):
        self.assertEqual(self._hook("echo approval-canary").returncode, 2)
        (req,) = self._pending()
        rec = approvals_local.decide(req["id"], approve=True, for_seconds=3600)
        self.assertTrue(rec["window"])
        for _ in range(3):
            self.assertEqual(self._hook("echo approval-canary").returncode, 0, "a window is not spent")
        self.assertEqual(self._hook("echo approval-canary other").returncode, 2,
                         "a window still covers only the exact call")
        # Close the window: the next identical call blocks again, and the
        # record ends as used (it let calls through), not as an expiry.
        with approvals_local._locked() as state:
            state["requests"][req["id"]]["valid_until"] = 0
        self.assertEqual(self._hook("echo approval-canary").returncode, 2)
        done = {r["id"]: r for r in approvals_local.list_requests(include_done=True)}
        self.assertEqual(done[req["id"]]["status"], "used")
        self.assertEqual(done[req["id"]]["uses"], 3)

    def test_approve_for_is_capped(self):
        req = approvals_local.request("fp-cap", agent="claude", session_id="s1", finding={}, summary="t")
        rec = approvals_local.decide(req["id"], approve=True, for_seconds=10 * 86400)
        self.assertLessEqual(rec["valid_until"] - rec["decided_at"], approvals_local.MAX_GRANT)
        denied = approvals_local.request("fp-deny", agent="claude", session_id="s1", finding={}, summary="t")
        self.assertNotIn("window", approvals_local.decide(denied["id"], approve=False, for_seconds=3600))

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

    def _raw_hook(self, payload, agent="claude", mode="enforce", workspace_flag=False):
        ws_args = ["--workspace", str(self.ws)] if workspace_flag else []
        return subprocess.run(
            [sys.executable, "-m", "prismor.runtime.immunity_cli", "hook-dispatch",
             "--agent", agent, "--mode", mode, *ws_args],
            input=json.dumps(payload), capture_output=True, text=True, cwd=self.ws,
            env=self.env, timeout=120)

    def test_sibling_observe_hook_does_not_resolve_pending_approval(self):
        # Global enforce + project observe on the same call: the observe hook
        # must never mark the pending request as resolved before the human can
        # run `prismor approvals approve <id>`.
        payload = {"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.ws),
                   "tool_name": "Bash", "tool_use_id": "t1",
                   "tool_input": {"command": "echo approval-canary"}}
        self.assertEqual(self._raw_hook(payload, agent="codex", mode="enforce", workspace_flag=False).returncode, 2)
        self.assertEqual(self._raw_hook(payload, agent="codex", mode="observe", workspace_flag=True).returncode, 0)
        (req,) = self._pending()
        decided = approvals_local.decide(req["id"], approve=True)
        self.assertEqual(decided["status"], "approved")

        retry = {**payload, "tool_use_id": "t2"}
        self.assertEqual(self._raw_hook(retry, agent="codex", mode="enforce", workspace_flag=False).returncode, 0)
        self.assertEqual(self._raw_hook(retry, agent="codex", mode="observe", workspace_flag=True).returncode, 0)

    def test_claude_retry_with_reworded_description_or_timeout_uses_approval(self):
        first_payload = {
            "hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.ws),
            "tool_name": "Bash", "tool_use_id": "t1",
            "tool_input": {"command": "echo approval-canary", "description": "Print canary"},
        }
        self.assertEqual(self._raw_hook(first_payload, agent="claude").returncode, 2)
        (req,) = self._pending()
        approvals_local.decide(req["id"], approve=True)

        retry_payload = {
            "hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.ws),
            "tool_name": "Bash", "tool_use_id": "t2",
            "tool_input": {
                "command": "echo approval-canary",
                "description": "Retry printing canary after approval",
                "timeout": 30000,
            },
        }
        self.assertEqual(self._raw_hook(retry_payload, agent="claude").returncode, 0)
        # Still one-shot: a subsequent call with the same command blocks again.
        third_payload = {**retry_payload, "tool_use_id": "t3"}
        self.assertEqual(self._raw_hook(third_payload, agent="claude").returncode, 2)

    def test_antigravity_dual_hooks_without_call_id_share_one_approval(self):
        # Antigravity sends camelCase toolCall/conversationId/workspacePaths and
        # no tool_use_id. Dual global+project hooks must share one pending id,
        # record the real tool name, and let both hooks allow the approved retry
        # even when toolSummary/WaitMsBeforeAsync change, while still blocking
        # the next call.
        (self.ws / ".git").mkdir()
        sub = self.ws / "sub"
        (sub / ".prismor").mkdir(parents=True)
        (sub / ".prismor" / "policy.yaml").write_text(_CANARY_POLICY)
        self.ws = sub

        def ag_payload(summary, wait_ms=5000):
            return {
                "conversationId": "conv-ag-1",
                "workspacePaths": [str(self.ws)],
                "toolCall": {
                    "name": "run_command",
                    "args": {
                        "CommandLine": "echo approval-canary",
                        "Cwd": str(self.ws),
                        "toolSummary": summary,
                        "WaitMsBeforeAsync": wait_ms,
                    },
                },
            }

        def is_denied(proc):
            if not proc.stdout.strip():
                return False
            return json.loads(proc.stdout).get("decision") == "deny"

        for ws_flag in (False, True):
            res = self._raw_hook(ag_payload("Run canary"), agent="antigravity", workspace_flag=ws_flag)
            self.assertTrue(is_denied(res), f"expected deny (ws_flag={ws_flag}): {res.stdout!r}")
        (req,) = self._pending()
        self.assertEqual(req["tool"], "run_command")

        approvals_local.decide(req["id"], approve=True)
        for ws_flag in (False, True):
            res = self._raw_hook(ag_payload("Retry canary", wait_ms=10000), agent="antigravity", workspace_flag=ws_flag)
            self.assertFalse(is_denied(res), f"expected allow on retry (ws_flag={ws_flag}): {res.stdout!r}")

        # Next call must be blocked again at both scopes.
        for ws_flag in (False, True):
            res = self._raw_hook(ag_payload("Run canary again"), agent="antigravity", workspace_flag=ws_flag)
            self.assertTrue(is_denied(res), f"expected second call to block (ws_flag={ws_flag})")

    def test_codex_permission_request_honors_approval_from_pre_tool_use(self):
        pre = {
            "hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.ws),
            "tool_name": "Bash", "call_id": "exec-1",
            "tool_input": {"command": "echo approval-canary"},
        }
        self.assertEqual(self._raw_hook(pre, agent="codex").returncode, 2)
        (req,) = self._pending()
        approvals_local.decide(req["id"], approve=True)

        pre_retry = {**pre, "call_id": "exec-2"}
        perm_retry = {**pre_retry, "hook_event_name": "PermissionRequest"}
        self.assertEqual(self._raw_hook(pre_retry, agent="codex").returncode, 0)
        self.assertEqual(self._raw_hook(perm_retry, agent="codex").returncode, 0)

    def test_cursor_pre_tool_event_supports_local_approval(self):
        payload = {
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "cur-1",
            "cwd": str(self.ws),
            "command": "echo approval-canary",
        }
        self.assertEqual(self._raw_hook(payload, agent="cursor").returncode, 2)
        (req,) = self._pending()
        approvals_local.decide(req["id"], approve=True)
        self.assertEqual(self._raw_hook(payload, agent="cursor").returncode, 0)
        self.assertEqual(self._raw_hook(payload, agent="cursor").returncode, 2)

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
        with patch.object(runtime_cli, "_confirm_person"), redirect_stderr(err):
            rc = runtime_cli._approvals_cmd(argparse.Namespace(action="approve", id=req["id"]))
        self.assertEqual(rc, 1)
        self.assertIn(f"{req['id']} is already approved.", err.getvalue())

        err2 = StringIO()
        with patch.object(runtime_cli, "_confirm_person"), redirect_stderr(err2):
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

    @unittest.skipIf(os.name == "nt", "POSIX command form")
    def test_printed_command_names_the_store_that_holds_the_request(self):
        # #1062: the terminal has its own $PRISMOR_HOME, $HOME and cwd, so the
        # command must resolve on its own, whatever the hook's environment was.
        other = tempfile.mkdtemp()
        base_env = self.env
        for env in ({"PRISMOR_HOME": "", "HOME": other}, {"PRISMOR_HOME": "state"},
                    {"PRISMOR_HOME": "~/.prismor"}, {"PRISMOR_HOME": str(Path(other) / "a b")}):
            with self.subTest(env=env):
                self.env = {**base_env, **env}
                err = self._hook("echo approval-canary").stderr
                line = next(ln for ln in err.splitlines() if "approvals approve" in ln)
                var, *_, rid = shlex.split(line)
                home = Path(var.split("=", 1)[1])
                self.assertTrue(home.is_absolute(), line)
                self.assertIn(rid, json.loads((home / "approvals.json").read_text())["requests"])

    @unittest.skipUnless(os.name == "nt", "cmd and PowerShell cannot run a VAR=value prefix")
    def test_windows_default_home_keeps_the_bare_command(self):
        with patch.dict(os.environ, {"PRISMOR_HOME": ""}):
            self.assertEqual(approvals_local.approve_command("abc123"), "prismor approvals approve abc123")

    def test_approval_survives_a_full_queue(self):
        # With _KEEP requests waiting, approving one used to prune it at once:
        # the CLI said "Approved once" and the retry was blocked again.
        for i in range(approvals_local._KEEP + 1):
            req = approvals_local.request(f"fp{i}", agent="codex", session_id="s", finding={}, summary="x")
        approvals_local.decide(req["id"], approve=True)
        fp = f"fp{approvals_local._KEEP}"
        self.assertIsNotNone(approvals_local.consume(fp, "t1"))
        self.assertIsNotNone(approvals_local.consume(fp, "t1"), "sibling hook on the same call")
        self.assertIsNone(approvals_local.consume(fp, "t2"), "still once only")
        self.assertEqual(approvals_local.decide(req["id"], approve=True)["status"], "used")

    def test_finished_records_are_still_pruned(self):
        reqs = {str(i): {"id": str(i), "status": "used", "created": float(i)}
                for i in range(approvals_local._KEEP + 5)}
        approvals_local._expire(reqs)
        self.assertEqual(len(reqs), approvals_local._KEEP)
        self.assertNotIn("4", reqs)
        self.assertIn("5", reqs)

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


class TestApproveForFlag(unittest.TestCase):
    """`prismor approvals approve <id> --for 2h` argument handling."""

    def setUp(self):
        self.home = tempfile.mkdtemp()
        os.environ["PRISMOR_HOME"] = self.home

    def tearDown(self):
        os.environ.pop("PRISMOR_HOME", None)

    def _run(self, action, rid, for_):
        from types import SimpleNamespace
        from prismor.runtime import cli
        args = SimpleNamespace(action=action, id=rid, for_=for_, all=False, json=False, since="all")
        # The person check has its own tests (test_self_edit_memory.py).
        with patch.object(cli, "_confirm_person"):
            return cli._approvals_cmd(args)

    def test_for_needs_approve_and_a_sane_duration(self):
        req = approvals_local.request("fp-cli", agent="claude", session_id="s1", finding={}, summary="t")
        self.assertEqual(self._run("deny", req["id"], "1h"), 2)
        self.assertEqual(self._run("approve", req["id"], "soon"), 2)
        self.assertEqual(self._run("approve", req["id"], "3d"), 2)
        self.assertEqual(approvals_local.list_requests()[0]["status"], "pending", "nothing decided on bad input")
        self.assertEqual(self._run("approve", req["id"], "2h"), 0)
        (rec,) = approvals_local.list_requests(include_done=True)
        self.assertTrue(rec["window"])
        self.assertAlmostEqual(rec["valid_until"] - rec["decided_at"], 7200, delta=2)
