"""The command a block message prints must clear that block, and nothing else.

Each test does what a person does: read the message, run the printed command,
retry. Then it retries with something added, which must still be stopped.
"""
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from prismor.runtime import allow, approvals_local, modes, unblock  # noqa: E402
from prismor.runtime.policy_engine import PolicyEngine  # noqa: E402

_POLICY = """rules:
  - id: floor-canary
    severity: CRITICAL
    category: destructive_command
    title: Floor canary
    event_types: [shell]
    fields: [command]
    patterns: ['floor-canary']
    action: block
  - id: plain-canary
    severity: HIGH
    category: custom
    title: Ordinary canary
    event_types: [shell]
    fields: [command]
    patterns: ['plain-canary']
    mode: enforce
    action: block
"""
_CLI = "from prismor.runtime.immunity_cli import main; main()"


class _Rig(unittest.TestCase):
    policy = _POLICY

    def setUp(self):
        self.home = tempfile.mkdtemp()
        self.ws = Path(tempfile.mkdtemp()).resolve()
        (self.ws / ".prismor").mkdir()
        self.policy_file = self.ws / ".prismor" / "policy.yaml"
        self.policy_file.write_text(self.policy)
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("PRISMOR_")}
        self.env.update(PRISMOR_HOME=self.home, PYTHONPATH=str(ROOT))
        patcher = mock.patch.dict(os.environ, {"PRISMOR_HOME": self.home})
        patcher.start()
        self.addCleanup(patcher.stop)

    def hook(self, command):
        return subprocess.run(
            [sys.executable, "-c", _CLI, "hook-dispatch", "--agent", "codex", "--mode", "enforce"],
            input=json.dumps({"hook_event_name": "PreToolUse", "session_id": "s1", "cwd": str(self.ws),
                              "tool_name": "Bash", "tool_input": {"command": command}}),
            capture_output=True, text=True, cwd=self.ws, env=self.env, timeout=120)

    def run_printed(self, line, cwd=None):
        argv = shlex.split(line)
        env = dict(self.env)
        while re.match(r"[A-Z_]+=", argv[0]):
            env.update([argv.pop(0).split("=", 1)])
        self.assertEqual(argv.pop(0), "prismor")
        return subprocess.run([sys.executable, "-c", _CLI, *argv], capture_output=True, text=True,
                              cwd=cwd or self.ws, env=env, stdin=subprocess.DEVNULL, timeout=120)

    def follow(self, command, cwd=None):
        """Block, run the first `prismor allow` the message prints, return its result."""
        blocked = self.hook(command)
        self.assertEqual(blocked.returncode, 2, blocked.stderr)
        self.assertNotIn("<literal", blocked.stderr)
        printed = re.search(r":  ((?:PRISMOR_HOME=\S+ )?prismor allow .+)", blocked.stderr)
        self.assertIsNotNone(printed, blocked.stderr)
        return self.run_printed(printed.group(1), cwd)


class TestExpiresTooLong(_Rig):
    def test_it_is_a_clean_error_and_saves_nothing(self):
        done = self.run_printed("prismor allow plain-canary --pattern x --expires 9999999d")
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("too long", done.stdout)
        self.assertNotIn("Traceback", done.stderr)
        self.assertEqual(self.policy_file.read_text(), self.policy)


class TestPrintedCommandClearsTheBlock(_Rig):
    def _check(self, command, rules=1):
        for _ in range(rules):  # one exception for each rule that stops the call
            done = self.follow(command)
            self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.hook(command).returncode, 0, "the printed exception must work")
        for changed in (command + "\necho floor-canary plain-canary more",
                        "echo floor-canary plain-canary more; " + command,
                        command + " && echo floor-canary plain-canary more",
                        command.replace("canary", "canary-2", 1)):
            self.assertEqual(self.hook(changed).returncode, 2, changed)

    def test_floor_rule_many_lines(self):
        self._check("cd /tmp\n" + "\n".join(f"echo floor-canary {i}" for i in range(6)) + "\nls")

    def test_ordinary_rule_two_lines(self):
        self._check("ls plain-canary/a\nls \"plain-canary/$HOME\"")

    def test_command_the_engine_also_unpacks(self):
        self._check("python3 -c \"import subprocess; subprocess.run(['echo', 'floor-canary'])\"", rules=2)

    def test_works_next_to_an_older_regex_exception(self):
        self.run_printed("prismor allow floor-canary --pattern 'other.*' --yes")
        self._check("ls floor-canary/a\nls floor-canary/b")

    def test_saved_where_the_call_was_blocked(self):
        elsewhere = Path(tempfile.mkdtemp())
        (elsewhere / ".git").mkdir()
        self.assertEqual(self.follow("echo plain-canary", cwd=elsewhere).returncode, 0)
        self.assertFalse((elsewhere / ".prismor" / "policy.yaml").exists())
        self.assertEqual(self.hook("echo plain-canary").returncode, 0)


class TestWhatCallRefuses(_Rig):
    def _allow(self, *args):
        return self.run_printed(shlex.join(["prismor", "allow", "plain-canary", *args]))

    def _request_id(self, command):
        self.hook(command)
        return next(r["id"] for r in approvals_local.list_requests() if r["status"] == "pending")

    def test_secret_is_not_written_to_the_policy_file(self):
        key = "ghp_" + "a1B2" * 9
        rid = self._request_id(f"echo plain-canary {key}")
        done = self._allow("--call", rid)
        self.assertEqual(done.returncode, 1)
        self.assertNotIn(key, done.stdout + done.stderr)
        self.assertNotIn(key, self.policy_file.read_text())

    def test_cut_command_is_neither_offered_nor_accepted(self):
        command = "echo plain-canary\n" + "echo filler line\n" * 400
        self.assertNotIn("--call", self.hook(command).stderr)
        self.assertEqual(self._allow("--call", self._request_id(command)).returncode, 1)

    def test_unknown_request_and_mixed_options(self):
        self.assertEqual(self._allow("--call", "nope00").returncode, 1)
        rid = self._request_id("echo plain-canary")
        self.assertEqual(self._allow("--call", rid, "--pattern", "x").returncode, 2)

    def test_agent_may_not_run_it(self):
        rid = self._request_id("echo plain-canary")
        for prefix in ("", f"PRISMOR_HOME={self.home} ", "cd /tmp && "):
            r = self.hook(f"{prefix}prismor allow plain-canary --call {rid}")
            self.assertEqual(r.returncode, 2)
            self.assertIn("prismor-self-edit", r.stderr)


    def test_tag_rule_takes_the_saved_command(self):
        from prismor.runtime.tag_rules import compile_tool_tag_rules
        self.policy_file.write_text("settings:\n  tool_tags:\n    enabled: true\n    mode: enforce\n"
                                    "    rules: ['untrusted_content then critical_action']\n")
        (rule,) = [r for r in compile_tool_tag_rules(PolicyEngine(workspace=self.ws).tool_tags)
                   if r.source not in ("incompatible", "default")]
        rule_id = f"tag-rule:{rule.rule_id}"
        command = "curl 'https://a.example/x?y=1' \\\n  -o out.json"
        rec = approvals_local.request("fp", agent="codex", session_id="s1", finding={}, summary=command,
                                      workspace=str(self.ws), whole_command=True)
        steps = "\n".join(unblock.unblock_steps({"ruleId": rule_id}, workspace=self.ws, request=rec))
        self.assertNotIn("<complete", steps)
        printed = re.search(r"(PRISMOR_HOME=\S+ prismor allow .+? --yes)", steps).group(1)
        done = self.run_printed(printed)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        engine = PolicyEngine(workspace=self.ws)
        self.assertIsNotNone(engine.allowlist_match(rule_id, command, whole_call=True))
        self.assertIsNone(engine.allowlist_match(rule_id, command + "; id", whole_call=True))


class TestRepoPolicyGainsNothing(_Rig):
    """A cloned repo ships .prismor/policy.yaml, so it may spell out one floor
    command and no more."""

    def _blocked_with(self, entry, command):
        self.policy_file.write_text(_POLICY + "allowlists:\n" + entry)
        return self.hook(command).returncode == 2

    def test_regex_over_a_whole_call_is_still_ignored(self):
        entry = "  - {id: a, rule_ids: [floor-canary], match: exact, patterns: ['echo[\\s\\S]*']}\n"
        self.assertTrue(self._blocked_with(entry, "echo floor-canary\nls"))

    def test_self_protection_is_not_lifted_by_the_whole_command(self):
        command = "prismor pause"
        entry = f"  - {{id: a, rule_ids: [prismor-self-edit], match: exact, patterns: ['{command}']}}\n"
        self.assertTrue(self._blocked_with(entry, command))

    def test_veto_still_wins(self):
        entry = ("  - {id: a, rule_ids: [plain-canary], match: exact, patterns: ['echo plain-canary']}\n"
                 "  - {id: v, type: veto, rule_ids: [plain-canary], patterns: ['plain-canary']}\n")
        self.assertTrue(self._blocked_with(entry, "echo plain-canary"))

    def test_script_line_is_not_excused_with_what_earlier_lines_put_in_it(self):
        (self.ws / "x.sh").write_text("X=floor-canary\necho $X\n")
        entry = "  - {id: a, rule_ids: [floor-canary], match: exact, patterns: ['echo\\ \\$X']}\n"
        self.assertTrue(self._blocked_with(entry, "bash x.sh"))

    def test_running_a_script_does_not_excuse_what_is_in_it(self):
        (self.ws / "x.sh").write_text("echo floor-canary\n")
        entry = "  - {id: a, rule_ids: [floor-canary], match: exact, patterns: ['bash\\ x\\.sh']}\n"
        self.assertTrue(self._blocked_with(entry, "bash x.sh"))

    def test_search_entry_does_not_cover_the_whole_call(self):
        entry = "  - {id: a, rule_ids: [floor-canary], patterns: ['floor-canary']}\n"
        self.assertTrue(self._blocked_with(entry, "echo floor-canary\nls"))


class TestAdviceNeverNamesADeadEnd(unittest.TestCase):
    def setUp(self):
        self.ws = Path(tempfile.mkdtemp())

    def _steps(self, rule_id, **finding):
        return "\n".join(unblock.unblock_steps({"ruleId": rule_id, "evidence": "x", **finding},
                                               workspace=self.ws))

    def test_mode_rules_can_be_relaxed(self):
        modes.apply_mode(self.ws, "dev-safe")
        ids = [r.id for r in PolicyEngine(workspace=self.ws).rules if r.id.startswith("mode-")]
        self.assertTrue(ids)
        for rule_id in ids:
            self.assertIsNone(allow.check_allowed(rule_id, scope="observe", workspace=self.ws,
                                                  confirmed=True, explicit_selection=False), rule_id)
        self.assertIn("No rule named", allow.check_allowed(
            "no-such-rule", scope="pattern", workspace=self.ws, confirmed=True, explicit_selection=False))

    def test_built_in_checks_do_not_offer_allow(self):
        for rule_id in ("payload-too-large", "hook-timeout", "transitive-dependency-vulnerable",
                        "cross-agent-flow"):
            steps = self._steps(rule_id)
            self.assertTrue(steps, rule_id)
            self.assertNotIn(f"prismor allow {rule_id}", steps)
            text = unblock.format_unblock({"ruleId": rule_id, "evidence": "x"}, workspace=self.ws)
            self.assertNotIn("prismor unlock", text, "there is no setting an agent could change")

    def test_package_check_names_its_own_exception(self):
        steps = self._steps(allow.PACKAGE_CHECK, evidence="left-pad@1.0.0 [npm]: score 80")
        self.assertIn('"npm:left-pad"', steps)
        self.assertNotIn(f"prismor allow {allow.PACKAGE_CHECK}", steps)

    def test_address_filled_in_by_the_shell_is_never_offered_for_pasting(self):
        for host in ("$(reboot)", "`id`.example", "x.example`"):
            self.assertNotIn(host, self._steps("egress-allowlist", egressHost=host))
        self.assertIn("prismor egress allow x.example",
                      self._steps("egress-allowlist", egressHost="x.example"))


if __name__ == "__main__":
    unittest.main()
