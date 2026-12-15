"""Landlock fallback: the grant walk and the protected-path snapshot.

The kernel side runs only on Linux with Landlock; it was checked live on an
Ubuntu host whose AppArmor blocks bubblewrap. These parts are plain Python.
"""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import sandbox_landlock as ll
from prismor.runtime import sandbox_native as sn


class TestGrants(unittest.TestCase):
    def setUp(self):
        self.root = os.path.realpath(tempfile.mkdtemp())
        for d in (".aws", ".config/gh", ".config/other", "proj/src"):
            os.makedirs(os.path.join(self.root, d))
        for f in ("notes.txt", ".config/top.txt"):
            open(os.path.join(self.root, f), "w").close()
        os.symlink(os.path.join(self.root, ".aws"), os.path.join(self.root, "aws-link"))

    def test_hidden_paths_and_their_ancestors_are_never_granted(self):
        hidden = [os.path.join(self.root, ".aws"), os.path.join(self.root, ".config/gh")]
        got = set(ll.grants(self.root, hidden))
        j = lambda p: os.path.join(self.root, p)
        self.assertEqual(got, {j("notes.txt"), j("proj"), j(".config/other"), j(".config/top.txt")})

    def test_nothing_hidden_grants_the_root(self):
        self.assertEqual(ll.grants(self.root, ["/elsewhere/.aws"]), [self.root])

    def test_hidden_root_grants_nothing(self):
        self.assertEqual(ll.grants(self.root, [self.root]), [])


class TestSnapshot(unittest.TestCase):
    def test_changed_protected_path_is_restored(self):
        ws = tempfile.mkdtemp()
        hooks = os.path.join(ws, "hooks")
        os.makedirs(hooks)
        with open(os.path.join(hooks, "pre-commit"), "w") as f:
            f.write("ok\n")
        saved = ll.snapshot([hooks, os.path.join(ws, "absent")], tempfile.mkdtemp())
        self.assertEqual(ll.restore(saved), [])
        with open(os.path.join(hooks, "pre-commit"), "w") as f:
            f.write("evil\n")
        open(os.path.join(hooks, "post-checkout"), "w").close()
        self.assertEqual(ll.restore(saved), [hooks])
        self.assertEqual(sorted(os.listdir(hooks)), ["pre-commit"])
        with open(os.path.join(hooks, "pre-commit")) as f:
            self.assertEqual(f.read(), "ok\n")


class TestPrismorConfigPaths(unittest.TestCase):
    def test_only_config_files_of_dot_prismor_are_watched(self):
        ws = os.path.realpath(tempfile.mkdtemp())
        got = sn._config_paths([os.path.join(ws, ".prismor"), os.path.join(ws, ".mcp.json")], ws)
        self.assertIn(os.path.join(ws, ".prismor", "policy.yaml"), got)
        self.assertNotIn(os.path.join(ws, ".prismor"), got)
        self.assertIn(os.path.join(ws, ".mcp.json"), got)


if __name__ == "__main__":
    unittest.main()


class TestDotenvOutside(unittest.TestCase):
    def test_other_projects_env_files_are_listed_not_the_workspaces(self):
        from pathlib import Path
        from prismor.runtime import sandbox
        home = Path(os.path.realpath(tempfile.mkdtemp()))
        for rel in ("proj/.env", "other/.env", "other/.env.local", "other/.env.example",
                    "other/node_modules/x/.env", ".hidden/.env", "a/b/c/d/.env"):
            (home / rel).parent.mkdir(parents=True, exist_ok=True)
            (home / rel).write_text("x")
        got = sorted(os.path.relpath(p, home) for p in sandbox.dotenv_outside(str(home / "proj"), home=home))
        self.assertEqual(got, ["other/.env", "other/.env.local"])
