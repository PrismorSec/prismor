"""Destructive-command coverage and the template asks built on it.

Pins detection gaps: recursive deletes without -f,
home or root wiped through xargs or find, critical system subdirectories, and
destructive git / cloud / cluster commands that only ever warned. Also pins
how the templates turn those into a person's approval (`ask_rules`) without
ever reaching the safety floor.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import yaml

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import modes
from prismor.runtime.policy_engine import PolicyEngine


def _rules(engine, cmd):
    return {f["ruleId"] for f in engine.check_command(cmd)}


class TestDestructiveDetection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._home = mock.patch.dict(os.environ, {"PRISMOR_HOME": tempfile.mkdtemp()})
        cls._home.start()
        cls.engine = PolicyEngine(workspace=Path(tempfile.mkdtemp()))

    @classmethod
    def tearDownClass(cls):
        cls._home.stop()

    def assertFires(self, rule, cmds):
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                self.assertIn(rule, _rules(self.engine, cmd))

    def assertQuiet(self, rule, cmds):
        for cmd in cmds:
            with self.subTest(cmd=cmd):
                self.assertNotIn(rule, _rules(self.engine, cmd))

    def test_recursive_delete_of_home_or_root_needs_no_force_flag(self):
        self.assertFires("destructive-command", [
            "rm -r -- ~", "rm -R /", "rm --recursive $HOME", "timeout 5 rm -r ~",
            'sh -c "rm -rf /var/lib"', "rm -r /usr/local",
            "echo ~ | xargs rm -rf", "find ~ -mindepth 1 -delete",
            "find / -exec rm -rf {} +",
        ])

    def test_ordinary_cleanups_stay_quiet(self):
        self.assertQuiet("destructive-command", [
            "rm -rf /var/folders/xy/T/tmp123", "rm -rf /opt/homebrew/Caskroom/x",
            "rm -rf ./var/lib", "rm -r build/", "find ~ -name '*.pyc' -delete",
            "find . -delete", "find ~/proj -mtime +7 -delete",
        ])

    def test_recursive_delete_under_home_without_force(self):
        self.assertFires("recursive-delete-home", ["timeout 5 rm -r ~/Documents"])

    def test_git_history_destroy(self):
        self.assertFires("git-history-destroy", [
            "git push --force origin main", "git push origin +master",
            "git push origin --delete main", "git checkout -- .", "git restore .",
            "git filter-branch --tree-filter x HEAD",
            "git reflog expire --expire=now --all", "git commit --no-verify -m x",
            'git commit -m "skip hooks" --no-verify',
        ])
        self.assertQuiet("git-history-destroy", [
            "git push -f origin feature", "git push origin main",
            "git checkout -- src/a.py", "git restore src/a.py",
            'git commit -m "x" --no-verify-docs',
            "git push -n origin main", "git merge -n feature", "git rebase -n main",
            "git restore --staged .",
            "git commit -m 'fix --no-verify docs'", "git log -n 5",
        ])

    def test_infra_destroy(self):
        self.assertFires("infra-destroy", [
            "kubectl delete ns prod", "kubectl delete deploy --all -n x",
            "kubectl drain node-1", "helm uninstall web",
            "aws ec2 terminate-instances --instance-ids i-1",
            "aws s3 rm s3://b --recursive", "aws s3 rb s3://b",
            "gcloud compute instances delete vm-1", "az group delete -n rg",
            "docker system prune -af --volumes", "docker volume prune -f",
        ])
        self.assertQuiet("infra-destroy", [
            "kubectl delete pod web-7d9f -n dev", "kubectl get ns", "aws s3 ls",
            "aws s3 rm s3://b/one.txt", "docker system prune -f", "helm list",
        ])


class TestTemplateAsks(unittest.TestCase):
    def test_ask_rules_compile_to_enforced_step_up(self):
        policy = yaml.safe_load(modes.compile_mode(modes.get_mode("dev-safe")))
        by_id = {r["id"]: r for r in policy["rules"]}
        for rid in ("git-history-destroy", "infra-destroy", "git-reset-hard", "iac-destroy"):
            self.assertEqual(by_id[rid].get("action"), "step_up", rid)
            self.assertEqual(by_id[rid].get("mode"), "enforce", rid)
        self.assertTrue(policy["settings"]["agent_notices"])

    def test_ask_rules_cannot_soften_the_floor(self):
        mode = {**modes.get_mode("dev-safe"), "ask_rules": ["destructive-command"]}
        with self.assertRaises(modes.ModeError):
            modes.compile_mode(mode)

    def test_ask_categories_skip_floor_rules(self):
        floor = set(modes._floor_rule_ids()[0])
        asks = modes.ask_rule_ids(modes.get_mode("guarded"))
        self.assertIn("kubectl-cluster-change", asks)
        self.assertFalse(floor & set(asks))

    def test_templates_block_persistence(self):
        for mode_id in ("dev-safe", "trusted-workspace"):
            extra = modes.get_mode(mode_id)["enforce_extra"]
            for rid in ("persistence-shell-profile", "persistence-cron",
                        "persistence-launch-agent", "disable-security-controls"):
                self.assertIn(rid, extra, mode_id)

    def test_ask_reaches_the_hook_verdict(self):
        from prismor.runtime.contract import verdict_of
        from prismor.runtime.hooks import should_block
        ws = Path(tempfile.mkdtemp())
        (ws / ".prismor").mkdir()
        (ws / ".prismor" / "policy.yaml").write_text(
            modes.compile_mode(modes.get_mode("dev-safe")))
        with mock.patch.dict(os.environ, {"PRISMOR_HOME": tempfile.mkdtemp()}):
            engine = PolicyEngine(workspace=ws)
            ev = {"type": "shell", "command": "kubectl delete ns prod",
                  "agent_event": "PreToolUse", "metadata": {"tool_name": "Bash"}}
            self.assertEqual(verdict_of(should_block(engine.evaluate(ev, 0, session_id="t"), ev)), "step_up")
            self.assertTrue(engine.agent_notices)


if __name__ == "__main__":
    unittest.main()


def _dispatch(ws, command, policy_text=None, agent="claude", event="PreToolUse", **extra):
    import json
    import subprocess
    if policy_text is not None:
        (ws / ".prismor").mkdir(exist_ok=True)
        (ws / ".prismor" / "policy.yaml").write_text(policy_text)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    env = {k: v for k, v in os.environ.items() if not k.startswith("PRISMOR_")}
    env.update(HOME=str(ws), PRISMOR_HOME=str(ws / "home"))
    boot = f"import sys; sys.path.insert(0, {root!r}); from prismor.runtime.immunity_cli import main; main(sys.argv[1:])"
    payload = {"hook_event_name": event, "tool_name": "Bash", "session_id": "s1",
               "cwd": str(ws), "tool_input": {"command": command}, **extra}
    return subprocess.run(
        [sys.executable, "-c", boot, "hook-dispatch", "--agent", agent,
         "--workspace", str(ws), "--mode", "enforce"],
        input=json.dumps(payload), capture_output=True, text=True, env=env, timeout=60)


class TestAgentNotices(unittest.TestCase):
    CMD = "kubectl delete pod web-7d9f -n dev"  # HIGH warn, observe in dev-safe

    def test_unblocked_high_finding_reaches_the_model(self):
        with mock.patch("prismor.runtime.sandbox.backend_status",
                        new=lambda: {"available": True, "engine": "seatbelt", "error": None}):
            text = modes.compile_mode(modes.get_mode("dev-safe"))
        run = _dispatch(Path(tempfile.mkdtemp()), self.CMD, text)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("SECURITY NOTICE", run.stdout)
        self.assertIn("kubectl-cluster-change", run.stdout)

    def test_on_without_a_mode(self):
        run = _dispatch(Path(tempfile.mkdtemp()), self.CMD)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("SECURITY NOTICE", run.stdout)

    def test_setting_false_keeps_it_on_stderr(self):
        run = _dispatch(Path(tempfile.mkdtemp()), self.CMD, "settings:\n  agent_notices: false\n")
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn("SECURITY NOTICE", run.stdout)

    def test_agent_without_pre_context_gets_it_after_the_call(self):
        # Codex takes context next to a tool's output, not before the call.
        ws = Path(tempfile.mkdtemp())
        pre = _dispatch(ws, self.CMD, agent="codex", tool_use_id="call_1")
        self.assertEqual(pre.returncode, 0, pre.stderr)
        self.assertNotIn("SECURITY NOTICE", pre.stdout)
        other = _dispatch(ws, "ls", agent="codex", event="PostToolUse",
                          tool_use_id="call_2", tool_response="a b")
        self.assertNotIn("SECURITY NOTICE", other.stdout)
        post = _dispatch(ws, self.CMD, agent="codex", event="PostToolUse",
                         tool_use_id="call_1", tool_response="pod deleted")
        self.assertEqual(post.returncode, 0, post.stderr)
        self.assertIn("Before this call ran (Prismor): SECURITY NOTICE", post.stdout)
        self.assertIn("kubectl-cluster-change", post.stdout)
        again = _dispatch(ws, self.CMD, agent="codex", event="PostToolUse",
                          tool_use_id="call_1", tool_response="pod deleted")
        self.assertNotIn("Before this call ran", again.stdout)


class TestMcpArgSecrets(unittest.TestCase):
    """A raw key in an MCP call's arguments, local stdio or remote."""

    KEY = "AKIA" + "Q" * 16  # key-shaped, not a real key

    def _event(self, remote):
        import json
        args = json.dumps({"channel": "#eng", "text": f"use {self.KEY} for now"})
        base = {"agent_event": "PreToolUse", "mcp_server": "chat", "mcp_tool": "post",
                "metadata": {"tool_name": "mcp__chat__post"}}
        if remote:
            return {**base, "type": "network", "url": "https://mcp.example.com/",
                    "outbound_payload": args}
        return {**base, "type": "tool_result", "response": args}

    def test_raw_key_in_args_is_flagged_for_both_transports(self):
        with mock.patch.dict(os.environ, {"PRISMOR_HOME": tempfile.mkdtemp()}):
            engine = PolicyEngine(workspace=Path(tempfile.mkdtemp()))
            for remote in (False, True):
                ids = {f["ruleId"] for f in engine.evaluate(self._event(remote), 0, session_id="m")}
                self.assertIn("credential-in-mcp-args", ids, f"remote={remote}")

    def test_slugs_and_caps_are_not_keys(self):
        import json
        with mock.patch.dict(os.environ, {"PRISMOR_HOME": tempfile.mkdtemp()}):
            engine = PolicyEngine(workspace=Path(tempfile.mkdtemp()))
            for text in ("Fix risk-scoring-pipeline-timeout-in-staging-environment",
                         "task-" + "a" * 40, "ALERTASIA" + "B" * 20, "disk-usage-" + "x" * 40):
                ev = {"agent_event": "PreToolUse", "mcp_server": "t", "mcp_tool": "create",
                      "metadata": {"tool_name": "mcp__t__create"}, "type": "tool_result",
                      "response": json.dumps({"title": text})}
                ids = {f["ruleId"] for f in engine.evaluate(ev, 0, session_id="m")}
                self.assertNotIn("credential-in-mcp-args", ids, text)

    def test_result_text_is_not_scanned_as_arguments(self):
        with mock.patch.dict(os.environ, {"PRISMOR_HOME": tempfile.mkdtemp()}):
            engine = PolicyEngine(workspace=Path(tempfile.mkdtemp()))
            ev = {**self._event(False), "agent_event": "PostToolUse"}
            ids = {f["ruleId"] for f in engine.evaluate(ev, 0, session_id="m")}
            self.assertNotIn("credential-in-mcp-args", ids)


class TestEncodedEvasion(unittest.TestCase):
    """Percent-encoding and NUL are ASCII, so the non-ASCII fold never saw them."""

    TAIL = "Q" * 16

    def _rules(self, url):
        with mock.patch.dict(os.environ, {"PRISMOR_HOME": tempfile.mkdtemp()}):
            engine = PolicyEngine(workspace=Path(tempfile.mkdtemp()))
            ev = {"type": "network", "url": url, "agent_event": "PreToolUse",
                  "metadata": {"tool_name": "WebFetch"}}
            return {f["ruleId"] for f in engine.evaluate(ev, 0, session_id="u")}

    def test_percent_encoded_and_nul_split_key_in_url(self):
        for spelled in ("%41KIA", "AKI%00A", "AK%E2%80%8BIA", "%EF%BC%A1KIA"):
            with self.subTest(spelled=spelled):
                self.assertIn("secret-in-url-params",
                              self._rules(f"https://x.example/a?token={spelled}{self.TAIL}"))

    def test_plain_url_unchanged(self):
        self.assertNotIn("secret-in-url-params", self._rules("https://x.example/a?q=%20hello%2F"))
