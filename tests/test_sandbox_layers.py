"""`prismor sandbox on|off` says which folder it changed, and never claims a change another layer undoes."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from prismor.runtime import hooks, sandbox, system_install
from prismor.runtime.cli import main
from prismor.runtime.policy_engine import PolicyEngine

REPO = Path(__file__).resolve().parents[1]
ON = "version: '1.0'\nsettings:\n  sandbox: {enabled: true, mode: enforce}\nrules: []\n"


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


class _Home(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name).resolve() / "home"
        self.ws = self.home / "repo"
        self.etc = Path(tmp.name).resolve() / "etc"
        self.ws.mkdir(parents=True)
        self.policy = self.ws / ".prismor" / "policy.yaml"
        env = mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home),
                                           "PRISMOR_HOME": str(self.home / ".prismor")})
        env.start()
        self.addCleanup(env.stop)
        os.environ.pop("PRISMOR_WORKSPACE", None)

    def _sandbox(self, sub, ws=None):
        out, err, code = io.StringIO(), io.StringIO(), 0
        # `off` needs a person at a terminal, `on` an OS with a sandbox.
        with mock.patch.object(sys, "stdin", mock.Mock(isatty=lambda: True)), \
                mock.patch.object(sandbox, "supported", return_value=True), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                main(["sandbox", "--workspace", str(ws or self.ws), sub])
            except SystemExit as exc:
                code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def _enforcing(self, ws=None):
        return sandbox.enforcing(sandbox.effective_config(PolicyEngine(workspace=ws or self.ws).sandbox_config))


class TestSystemInstall(_Home):
    def setUp(self):
        super().setUp()
        for name, value in (("is_system_managed", True), ("policy_home", self.etc)):
            p = mock.patch.object(system_install, name, return_value=value)
            p.start()
            self.addCleanup(p.stop)

    def test_on_fails_and_changes_nothing_when_project_policy_is_ignored(self):
        _write(self.etc / "policy.yaml", "version: '1.0'\nsettings: {}\nrules: []\n")
        code, out, err = self._sandbox("on")
        self.assertEqual(code, 1, out)
        self.assertIn("allow_project_policy", err)
        self.assertNotIn("sandbox on", out)
        self.assertFalse(self.policy.exists())

    def test_off_fails_and_restores_the_file_when_the_system_policy_enforces(self):
        _write(self.etc / "policy.yaml", ON)
        _write(self.policy, "# mine\n" + ON)
        code, _, _ = self._sandbox("off")
        self.assertEqual(code, 1)
        self.assertTrue(self.policy.read_text(encoding="utf-8").startswith("# mine\n"))

    def test_on_works_when_the_admin_lets_projects_choose(self):
        _write(self.etc / "policy.yaml", "version: '1.0'\nsettings: {allow_project_policy: true}\nrules: []\n")
        code, _, err = self._sandbox("on")
        self.assertEqual(code, 0, err)
        self.assertTrue(self._enforcing())

    def test_status_says_the_project_file_is_ignored(self):
        _write(self.etc / "policy.yaml", "version: '1.0'\nsettings: {}\nrules: []\n")
        _write(self.policy, ON)
        _, out, _ = self._sandbox("status")
        self.assertIn("is ignored", out)


class TestOrgPolicy(_Home):
    def test_off_fails_and_names_the_org_when_its_policy_enforces(self):
        from prismor.runtime.enterprise import remote_policy, workspace_scope
        org = {"settings": {"sandbox": {"enabled": True, "mode": "enforce"}}, "_remote_meta": {"version": 7}}
        with mock.patch.object(workspace_scope, "is_managed", return_value=True), \
                mock.patch.object(remote_policy, "verify_and_load", side_effect=lambda *a, **k: dict(org)):
            code, out, err = self._sandbox("off")
        self.assertEqual(code, 1, out)
        self.assertIn("your organization's policy", err)
        self.assertIn("org v7", err)
        self.assertFalse(self.policy.exists())


class TestWhichFolder(_Home):
    def test_off_in_a_folder_says_the_user_policy_keeps_it_on_elsewhere(self):
        _write(self.home / ".prismor" / "policy.yaml", ON)
        code, out, err = self._sandbox("off")
        self.assertEqual(code, 0, err)
        self.assertIn("~/repo", out)
        self.assertIn("sandbox --workspace ~ off", out)
        self.assertFalse(self._enforcing())
        self.assertTrue(self._enforcing(self.home))

    def test_off_for_home_says_it_is_the_user_policy(self):
        _write(self.home / ".prismor" / "policy.yaml", ON)
        _, out, _ = self._sandbox("off", self.home)
        self.assertIn("user policy", out)

    def test_a_claude_pin_to_another_folder_is_named(self):
        _write(self.home / ".claude" / "settings.json", json.dumps({"env": {"PRISMOR_WORKSPACE": str(self.home)}}))
        for sub in ("off", "status"):
            _, out, _ = self._sandbox(sub)
            self.assertIn("PRISMOR_WORKSPACE", out, sub)
            self.assertIn("install-hooks --agent claude --scope user", out, sub)
        self.assertIsNone(sandbox.claude_pin(self.home))
        # The project's own settings win over the user's, as in Claude Code.
        _write(self.ws / ".claude" / "settings.json", json.dumps({"env": {"PRISMOR_WORKSPACE": str(self.ws)}}))
        self.assertIsNone(sandbox.claude_pin(self.ws))


class TestHomeInstallDoesNotPin(_Home):
    def _install(self, ws, agent="claude"):
        path = Path(hooks.install_hooks(repo_root=REPO, workspace=ws, agent=agent, scope="project",
                                        mode="enforce")[0]["configPath"])
        return path.read_text(encoding="utf-8")

    def test_project_install_in_home_is_the_global_file_so_it_is_not_pinned(self):
        for agent in ("claude", "cursor", "gemini"):
            text = self._install(self.home, agent)
            self.assertIn("hook-dispatch", text)
            self.assertNotIn("--workspace", text, agent)
            self.assertNotIn("PRISMOR_WORKSPACE", text, agent)

    def test_home_install_is_not_reported_as_hooked_twice(self):
        # "Remove one" would remove the only hook.
        self._install(self.home)
        for cmd in ("status", "doctor"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.suppress(SystemExit):
                main([cmd, "--workspace", str(self.home)])
            self.assertIn("claude", out.getvalue(), cmd)
            self.assertNotIn("both scopes", out.getvalue(), cmd)

    def test_reinstall_in_home_drops_an_old_pin(self):
        _write(self.home / ".claude" / "settings.json", json.dumps({"env": {"PRISMOR_WORKSPACE": str(self.home)}}))
        self.assertNotIn("PRISMOR_WORKSPACE", self._install(self.home))

    def test_a_real_project_install_is_still_pinned(self):
        text = self._install(self.ws)
        self.assertIn("--workspace", text)
        self.assertEqual(json.loads(text)["env"]["PRISMOR_WORKSPACE"], str(self.ws))


if __name__ == "__main__":
    unittest.main()
