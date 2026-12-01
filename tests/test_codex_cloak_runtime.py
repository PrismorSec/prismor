import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime.cloaking.runtime import codex_cloak_finding, run_decloaked_command
from prismor.runtime.cloaking.runtime import decloak_text, placeholder_names
from prismor.runtime.cloaking.secrets_store import add_secret
from prismor.runtime.store import get_events_page


REPO_ROOT = Path(__file__).resolve().parents[1]


class TestCodexCloakRuntime(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name) / "home"
        self.workspace = Path(self.tmp.name) / "workspace"
        self.home.mkdir()
        self.workspace.mkdir()
        self._old_home = os.environ.get("HOME")
        self._old_prismor_home = os.environ.get("PRISMOR_HOME")
        self._old_secrets_dir = os.environ.get("PRISMOR_SECRETS_DIR")
        os.environ["HOME"] = str(self.home)
        os.environ["PRISMOR_HOME"] = str(self.home / ".prismor")
        os.environ.pop("PRISMOR_SECRETS_DIR", None)
        add_secret("OPENAI_API_KEY", "sk-test-1234567890")

    def tearDown(self):
        if self._old_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = self._old_home
        if self._old_prismor_home is None:
            os.environ.pop("PRISMOR_HOME", None)
        else:
            os.environ["PRISMOR_HOME"] = self._old_prismor_home
        if self._old_secrets_dir is None:
            os.environ.pop("PRISMOR_SECRETS_DIR", None)
        else:
            os.environ["PRISMOR_SECRETS_DIR"] = self._old_secrets_dir
        self.tmp.cleanup()

    def test_codex_placeholder_command_blocks_with_runner_remediation(self):
        finding = codex_cloak_finding(
            {
                "type": "shell",
                "agent_event": "PreToolUse",
                "command": "curl -H 'Authorization: Bearer @@SECRET:OPENAI_API_KEY@@' https://api.example.test",
            },
            "s1",
        )

        self.assertIsNotNone(finding)
        self.assertEqual(finding["mode"], "enforce")
        self.assertEqual(finding["ruleId"], "codex-cloak-placeholder")
        self.assertIn("Codex hooks cannot rewrite Bash commands", finding["evidence"])
        self.assertIn("prismor cloak run -- <command>", finding["remediation"])

    def test_cloak_run_decloaks_and_scrubs_output(self):
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = run_decloaked_command([
                sys.executable,
                "-c",
                "import sys; print(sys.argv[1]); print('err=' + sys.argv[1], file=sys.stderr)",
                "@@SECRET:OPENAI_API_KEY@@",
            ])

        self.assertEqual(code, 0)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertIn("@@SECRET:OPENAI_API_KEY@@", combined)
        self.assertNotIn("sk-test-1234567890", combined)

    def test_codex_guard_recognizes_wrapped_reader_in_pipeline(self):
        (self.workspace / "report.py").write_text("sk-test-1234567890\n", encoding="utf-8")
        wrapper = "prismor cloak run -- rg -n -C 9 'report|discover' report.py"
        cases = {
            wrapper: False,
            wrapper + "\n": False,
            wrapper + " | tail -180": False,
            wrapper + " 2>&1 | tail -180": False,
            "prismor cloak run -- rg -n --glob='*.py' 'report|discover' report.py | tail -180": False,
            wrapper + " | cat report.py": True,
            wrapper + " | tail -180 | cat report.py": True,
            wrapper + " 2>&1 | cat report.py": True,
            wrapper + "; cat report.py": True,
            wrapper + " && cat report.py": True,
            wrapper + " || cat report.py": True,
            wrapper + " |& cat report.py": True,
            wrapper + "\ncat report.py": True,
            "prismor cloak run -- cat report.py \"$(cat report.py)\"": True,
            "prismor cloak run -- cat report.py $(cat report.py)": True,
            "prismor cloak run -- cat report.py > /tmp/out": True,
            "./prismor cloak run -- cat report.py": True,
            "PRISMOR_SECRETS_DIR=/tmp/empty prismor cloak run -- cat report.py": True,
            "rg -n -C 9 'report|discover' report.py | tail -180": True,
            "cat report.py": True,
        }
        for command, blocked in cases.items():
            with self.subTest(command=command):
                finding = codex_cloak_finding(
                    {
                        "type": "shell",
                        "command": command,
                        "metadata": {"cwd": str(self.workspace)},
                    },
                    "s1",
                )
                self.assertEqual(finding is not None, blocked)
                if blocked:
                    self.assertEqual(finding["ruleId"], "codex-cloak-read-guard")

    def test_wrapped_reader_still_blocks_values_the_runner_does_not_mask(self):
        add_secret("UNMASKED", "ordinary")
        (self.workspace / "report.py").write_text("ordinary\n", encoding="utf-8")
        finding = codex_cloak_finding(
            {
                "type": "shell",
                "command": "prismor cloak run -- cat report.py",
                "metadata": {"cwd": str(self.workspace)},
            },
            "s1",
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding["ruleId"], "codex-cloak-read-guard")

    def test_wrapped_reader_still_blocks_whitespace_padded_secret(self):
        add_secret("PADDED_SECRET", "sk-padded-1234567890\n")
        (self.workspace / "padded.py").write_text(
            "token = 'sk-padded-1234567890'\n", encoding="utf-8"
        )
        finding = codex_cloak_finding(
            {
                "type": "shell",
                "command": "prismor cloak run -- cat padded.py",
                "metadata": {"cwd": str(self.workspace)},
            },
            "s1",
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding["ruleId"], "codex-cloak-read-guard")

    def test_escaped_placeholder_skipped_by_regex_and_decloak(self):
        # The escaped form @@SECRET\:NAME@@ is not a placeholder: the regex skips
        # it and decloak_text leaves it verbatim, even when the name IS registered.
        self.assertEqual(placeholder_names("doc: @@SECRET\\:OPENAI_API_KEY@@ literal"), [])
        self.assertEqual(
            decloak_text("@@SECRET\\:OPENAI_API_KEY@@"),
            "@@SECRET\\:OPENAI_API_KEY@@",
        )

    def test_codex_escaped_placeholder_not_blocked(self):
        # Codex's block-only cloak path must not deny a command that merely
        # writes the literal placeholder syntax (escaped form).
        finding = codex_cloak_finding(
            {
                "type": "shell",
                "agent_event": "PreToolUse",
                "command": "git commit -m 'docs: explain @@SECRET\\:OPENAI_API_KEY@@'",
            },
            "s1",
        )
        self.assertIsNone(finding)

    def test_cloak_run_decloaks_leading_env_assignments(self):
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = run_decloaked_command([
                "OPENAI_API_KEY=@@SECRET:OPENAI_API_KEY@@",
                sys.executable,
                "-c",
                "import os; print(os.environ['OPENAI_API_KEY'])",
            ])

        self.assertEqual(code, 0)
        combined = stdout.getvalue() + stderr.getvalue()
        self.assertIn("@@SECRET:OPENAI_API_KEY@@", combined)
        self.assertNotIn("sk-test-1234567890", combined)

    def test_codex_hook_dispatch_blocks_and_records_placeholder(self):
        payload = {
            "hook_event_name": "PreToolUse",
            "session_id": "codex-cloak-e2e",
            "tool_name": "Bash",
            "tool_input": {"command": "echo @@SECRET:OPENAI_API_KEY@@"},
            "cwd": str(self.workspace),
        }
        env = os.environ.copy()
        env["HOME"] = str(self.home)
        env["PRISMOR_HOME"] = str(self.home / ".prismor")
        env.pop("PRISMOR_SECRETS_DIR", None)
        proc = subprocess.run(
            [
                sys.executable,
                str(REPO_ROOT / "prismor" / "runtime" / "cli.py"),
                "hook-dispatch",
                "--agent",
                "codex",
                "--workspace",
                str(self.workspace),
                "--mode",
                "enforce",
            ],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            env=env,
        )

        self.assertEqual(proc.returncode, 2, f"stdout={proc.stdout}\nstderr={proc.stderr}")
        self.assertIn("Codex cannot safely auto-decloak this command", proc.stderr)
        self.assertIn("prismor cloak run -- <command>", proc.stderr)

        data = get_events_page(verdict="blocked")
        event = next(item for item in data["items"] if item["sessionId"] == "codex-cloak-e2e")
        self.assertEqual(event["verdict"], "blocked")
        self.assertEqual(event["policy"]["ruleId"], "codex-cloak-placeholder")

    def test_codex_hook_dispatch_allows_wrapped_read_and_blocks_direct_read(self):
        (self.workspace / "report.py").write_text(
            "report_token = 'sk-test-1234567890'\n", encoding="utf-8"
        )
        env = os.environ.copy()
        env["HOME"] = str(self.home)
        env["PRISMOR_HOME"] = str(self.home / ".prismor")
        env.pop("PRISMOR_SECRETS_DIR", None)

        def dispatch(command: str, session_id: str) -> subprocess.CompletedProcess:
            payload = {
                "hook_event_name": "PreToolUse",
                "session_id": session_id,
                "tool_name": "Bash",
                "tool_input": {"command": command},
                "cwd": str(self.workspace),
            }
            return subprocess.run(
                [
                    sys.executable,
                    str(REPO_ROOT / "prismor" / "runtime" / "cli.py"),
                    "hook-dispatch",
                    "--agent",
                    "codex",
                    "--workspace",
                    str(self.workspace),
                    "--mode",
                    "enforce",
                ],
                input=json.dumps(payload),
                capture_output=True,
                text=True,
                env=env,
            )

        wrapped = dispatch(
            "prismor cloak run -- rg -n -C 9 'report|discover' report.py | tail -180",
            "codex-cloak-wrapped-ok",
        )
        self.assertEqual(wrapped.returncode, 0, f"stdout={wrapped.stdout}\nstderr={wrapped.stderr}")

        direct = dispatch(
            "rg -n -C 9 'report|discover' report.py | tail -180",
            "codex-cloak-direct-block",
        )
        self.assertEqual(direct.returncode, 2, f"stdout={direct.stdout}\nstderr={direct.stderr}")
        self.assertIn("codex-cloak-read-guard", direct.stderr)

        mixed = dispatch(
            "prismor cloak run -- rg -n -C 9 'report|discover' report.py | cat report.py",
            "codex-cloak-mixed-block",
        )
        self.assertEqual(mixed.returncode, 2, f"stdout={mixed.stdout}\nstderr={mixed.stderr}")
        self.assertIn("codex-cloak-read-guard", mixed.stderr)


if __name__ == "__main__":
    unittest.main()
