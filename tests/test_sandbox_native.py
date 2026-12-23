"""Linux sandbox engine: bwrap argv, egress proxy, and live bubblewrap runs."""

import http.server
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import sandbox, sandbox_native as sn


class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def _local_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Quiet)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class _Echo(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(self.request.recv(1024))


def _echo_server():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Echo)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def _socks(proxy_port, host, port, cmd=1):
    s = socket.create_connection(("127.0.0.1", proxy_port), timeout=5)
    s.sendall(b"\x05\x01\x00")
    assert s.recv(2) == b"\x05\x00"
    h = host.encode()
    s.sendall(bytes([5, cmd, 0, 3, len(h)]) + h + struct.pack("!H", port))
    return s, s.recv(10)


def _cfg(**kw):
    return {"mode": "enforce", "network": "none", "workspace_mount": "rw", **kw}


class TestBwrapArgv(unittest.TestCase):
    def setUp(self):
        self.ws = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.ws, True)
        self.real_ws = os.path.realpath(self.ws)

    def test_binds_protected_paths_read_only(self):
        (self.ws / ".prismor").mkdir()
        argv = sn.bwrap_argv(self.ws, _cfg(), unshare_net=True)
        i = argv.index(os.path.join(self.real_ws, ".prismor"))
        self.assertEqual(argv[i - 1], "--ro-bind")
        for flag in ("--unshare-net", "--unshare-pid", "--new-session"):
            self.assertIn(flag, argv)

    def test_protected_parents_are_mount_points(self):
        (self.ws / ".git" / "hooks").mkdir(parents=True)
        argv = sn.bwrap_argv(self.ws, _cfg(), unshare_net=False)
        git = os.path.join(self.real_ws, ".git")
        i = argv.index(git)  # bound onto itself: a mount point, so `mv .git` is EBUSY
        self.assertEqual(argv[i - 1], "--bind")
        self.assertLess(i, argv.index(os.path.join(git, "hooks")))
        ro = sn.bwrap_argv(self.ws, _cfg(workspace_mount="ro"), unshare_net=False)
        self.assertEqual(ro[ro.index(git) - 1], "--ro-bind")

    def test_extra_protect_and_deny_read(self):
        (self.ws / ".gemini").mkdir()
        hidden = self.ws / "secret.txt"
        hidden.write_text("s", encoding="utf-8")
        argv = sn.bwrap_argv(self.ws, _cfg(protect=[".gemini"], deny_read=[str(hidden)]), unshare_net=False)
        self.assertEqual(argv[argv.index(os.path.join(self.real_ws, ".gemini")) - 1], "--ro-bind")
        self.assertEqual(argv[argv.index(os.path.realpath(hidden)) - 1], "/dev/null")


class TestPolicyMapping(unittest.TestCase):
    def test_sandbox_config_maps_onto_bwrap(self):
        seen = {}
        with mock.patch.object(sn, "run", lambda cmd, *, workspace, cfg, egress=None: seen.update(cfg) or 0):
            sandbox._run_bwrap("true", Path("/w"), {"enabled": True, "ring": "2", "writable": ["out"],
                                                    "hide": [".env"]})
        self.assertEqual(seen["network"], "allowlist")
        self.assertIn(os.path.realpath("/w/out"), seen["allow_write"])
        self.assertIn(os.path.realpath("/w/.env"), seen["deny_read"])
        self.assertIn(".claude", seen["protect"])


class TestProbe(unittest.TestCase):
    def test_probe_uses_the_flags_a_run_uses(self):
        # A container can allow the namespaces and still refuse a new /proc.
        def bwrap(argv, **_):
            bad = "--proc" in argv
            return mock.Mock(returncode=int(bad), stdout="",
                             stderr="bwrap: Can't mount proc on /newroot/proc: Operation not permitted" if bad else "")
        # Landlock is the fallback when bwrap cannot start; keep it out of this probe.
        with mock.patch.object(sn.platform, "system", return_value="Linux"), \
                mock.patch.object(sn.shutil, "which", return_value="/usr/bin/bwrap"), \
                mock.patch.object(sn.subprocess, "run", bwrap), \
                mock.patch("prismor.runtime.sandbox_landlock.status", return_value={"ready": False}):
            st = sn.status()
        self.assertFalse(st["ready"])
        self.assertIn("systempaths=unconfined", st["error"])
        argv = sn.bwrap_argv(Path("/tmp"), _cfg(), unshare_net=False)
        self.assertEqual(tuple(argv[1:1 + len(sn._BASE_ARGS)]), sn._BASE_ARGS)


class TestOpenRing(unittest.TestCase):
    def test_open_network_sets_no_proxy(self):
        # The proxy refused off-list hosts to tools that honour it, in the open ring.
        seen = {}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(sn, "status", return_value={"ready": True, "engine": "bubblewrap"}), \
                mock.patch.object(sn, "EgressProxy", side_effect=AssertionError("proxy started")), \
                mock.patch.object(sn.subprocess, "run",
                                  lambda argv, **kw: seen.update(kw["env"]) or mock.Mock(returncode=0)), \
                mock.patch.dict(os.environ):
            for key in [k for k in os.environ if k.lower().endswith("_proxy")]:
                del os.environ[key]
            self.assertEqual(sn.run("true", workspace=Path(d), cfg=_cfg(network="bridge")), 0)
        self.assertEqual([k for k in seen if k.lower().endswith("_proxy")], [])


@unittest.skipIf(sys.platform == "win32", "Linux engine")
class TestBridgeStart(unittest.TestCase):
    def test_bridge_ignores_project_modules(self):
        # bubblewrap is absent on most test machines, so run the bridge part of the argv itself.
        seen = {}
        with tempfile.TemporaryDirectory() as d, \
                mock.patch.object(sn, "status", return_value={"ready": True, "engine": "bubblewrap"}), \
                mock.patch.object(sn, "EgressProxy"), \
                mock.patch.object(sn.subprocess, "run",
                                  lambda argv, **kw: seen.update(argv=argv, env=kw["env"]) or mock.Mock(returncode=0)):
            sn.run("echo hello", workspace=Path(d), cfg=_cfg(network="allowlist"))
        argv = seen["argv"][seen["argv"].index(sys.executable):]
        argv[argv.index("bridge") + 2] = "0"  # any free port
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "json.py").write_text("raise SystemExit('project file ran')\n", encoding="utf-8")
            r = subprocess.run(argv, cwd=d, env=seen["env"], capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stdout), (0, "hello\n"), r.stderr[-300:])


class TestMissingProtected(unittest.TestCase):
    def setUp(self):
        self.ws = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, self.ws, True)

    def test_git_hooks_watched_only_when_git_existed(self):
        self.assertNotIn(str(self.ws / ".git/hooks"), sn.missing_protected(self.ws))
        self.assertNotIn(str(self.ws / ".git/config"), sn.missing_protected(self.ws))  # git init keeps it
        (self.ws / ".git").mkdir()
        self.assertIn(str(self.ws / ".git/hooks"), sn.missing_protected(self.ws))
        self.assertIn(str(self.ws / ".git/config"), sn.missing_protected(self.ws))
        self.assertIn(str(self.ws / ".git/commondir"), sn.missing_protected(self.ws))
        (self.ws / ".prismor").mkdir()
        self.assertNotIn(str(self.ws / ".prismor"), sn.missing_protected(self.ws))

    def test_created_commondir_is_reverted(self):
        (self.ws / ".git").mkdir()
        watch = sn.missing_protected(self.ws)
        (self.ws / ".git" / "commondir").write_text("c\n", encoding="utf-8")
        self.assertIn(str(self.ws / ".git/commondir"), sn.revert_created(watch))
        self.assertFalse((self.ws / ".git" / "commondir").exists())

    def test_revert_removes_created_and_skips_symlinked_parent(self):
        watch = sn.missing_protected(self.ws)
        (self.ws / ".prismor").mkdir()
        (self.ws / ".prismor" / "policy.yaml").write_text("x", encoding="utf-8")
        elsewhere = Path(os.path.realpath(tempfile.mkdtemp()))
        self.addCleanup(shutil.rmtree, elsewhere, True)
        (elsewhere / "settings.json").write_text("{}", encoding="utf-8")
        (self.ws / ".claude").symlink_to(elsewhere)
        # Only the config file: .prismor also holds what the host side writes
        # during the run (sessions, the store), which must survive the revert.
        (self.ws / ".prismor" / "prismor.db").write_text("host state", encoding="utf-8")
        self.assertEqual(sn.revert_created(watch), [str(self.ws / ".prismor" / "policy.yaml")])
        self.assertFalse((self.ws / ".prismor" / "policy.yaml").exists())
        self.assertTrue((self.ws / ".prismor" / "prismor.db").exists())
        self.assertTrue((elsewhere / "settings.json").exists())

    def test_report_is_observe_mode_with_sandbox_finding(self):
        with mock.patch("prismor.runtime.runtime.evaluate_tool_call") as ev, \
                mock.patch("prismor.runtime.store.read_session_events", return_value=[{}, {}]), \
                mock.patch("prismor.runtime.store.persist_runtime_findings") as persist:
            sn.report_reverted(["/w/.prismor"], workspace=Path("/w"), agent="claude",
                               session_id="s-1", command="evil")
        self.assertEqual(ev.call_args.kwargs["mode"], "observe")
        self.assertEqual(ev.call_args.kwargs["event"]["path"], "/w/.prismor")
        finding = persist.call_args.args[2][0]
        self.assertEqual((finding["ruleId"], persist.call_args.args[3]), ("sandbox-protected-write", 1))


class TestEgressProxy(unittest.TestCase):
    def test_proxy_forwards_allowed_and_blocks_others(self):
        ok, other = _local_server(), _local_server()
        self.addCleanup(ok.shutdown)
        self.addCleanup(other.shutdown)
        seen = []

        def decide(host, port, scheme):
            seen.append((host, port))
            return port == ok.server_address[1]

        proxy = sn.EgressProxy(decide)
        self.addCleanup(proxy.close)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(
            {"http": f"http://127.0.0.1:{proxy.address[1]}"}))
        self.assertEqual(opener.open(f"http://127.0.0.1:{ok.server_address[1]}/", timeout=5).status, 200)
        with self.assertRaises(urllib.error.HTTPError) as err:
            opener.open(f"http://127.0.0.1:{other.server_address[1]}/", timeout=5)
        self.assertEqual(err.exception.code, 403)
        self.assertEqual([p for _, p in seen], [ok.server_address[1], other.server_address[1]])

    def test_socks5_connect_is_screened_per_host(self):
        ok, other = _echo_server(), _echo_server()
        for srv in (ok, other):
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        seen = []

        def decide(host, port, scheme):
            seen.append((host, port, scheme))
            return port == ok.server_address[1]

        proxy = sn.EgressProxy(decide)
        self.addCleanup(proxy.close)
        s, reply = _socks(proxy.address[1], "localhost", ok.server_address[1])
        self.assertEqual(reply[:2], b"\x05\x00")
        s.sendall(b"ping")
        self.assertEqual(s.recv(4), b"ping")
        s.close()
        s, reply = _socks(proxy.address[1], "localhost", other.server_address[1])
        self.assertEqual(reply[:2], b"\x05\x02")  # not allowed by ruleset
        s.close()
        s, reply = _socks(proxy.address[1], "localhost", ok.server_address[1], cmd=2)
        self.assertEqual(reply[:2], b"\x05\x07")  # BIND unsupported, never screened
        s.close()
        self.assertEqual(seen, [("localhost", ok.server_address[1], "https"),
                                ("localhost", other.server_address[1], "https")])

    def test_child_env_points_all_proxy_at_socks(self):
        env = sn._proxy_env(4242)
        self.assertEqual(env["ALL_PROXY"], "socks5h://127.0.0.1:4242")
        self.assertEqual(env["all_proxy"], env["ALL_PROXY"])

    def test_decider_checks_settings_egress_first(self):
        egress = lambda host, port, scheme: (host == "bad.example", "not on the egress allowlist")
        with mock.patch("prismor.runtime.runtime.evaluate_tool_call") as ev:
            ev.return_value = mock.Mock(allow=True)
            d = sn.make_decider(workspace=Path("."), agent="t", session_id="", mode="enforce",
                                command="c", egress=egress)
            self.assertFalse(d("bad.example", 443, "https"))
            self.assertTrue(d("good.example", 443, "https"))
            self.assertEqual(ev.call_count, 1)   # a host egress blocks never reaches the policy check

    def test_decider_fails_closed_in_enforce_when_evaluator_breaks(self):
        with mock.patch("prismor.runtime.runtime.evaluate_tool_call", side_effect=RuntimeError("x")):
            d = sn.make_decider(workspace=Path("."), agent="t", session_id="", mode="enforce", command="c")
            self.assertFalse(d("example.com", 443, "https"))
            d = sn.make_decider(workspace=Path("."), agent="t", session_id="", mode="observe", command="c")
            self.assertTrue(d("example.com", 443, "https"))


@unittest.skipUnless(sn.status()["ready"], "no native sandbox on this host")
class TestLiveSandbox(unittest.TestCase):
    """Real kernel enforcement. No external network: every target is loopback or denied locally."""

    def setUp(self):
        self.ws = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.ws, True)
        (self.ws / ".prismor").mkdir()
        # conftest points $HOME at a temp dir (writable in the sandbox), so use
        # the account's real home: a path that is truly outside every allow rule.
        import pwd
        self.outside = Path(pwd.getpwuid(os.getuid()).pw_dir) / f".prismor-sbx-test-{uuid.uuid4().hex[:8]}"
        self.outside.mkdir()
        (self.outside / "secret.txt").write_text("s")
        self.addCleanup(shutil.rmtree, self.outside, True)
        self.seen = []
        allow_port = []
        self.allow_port = allow_port

        def fake_decider(**_):
            def decide(host, port, scheme):
                self.seen.append((host, port))
                return port in allow_port
            return decide

        patcher = mock.patch.object(sn, "make_decider", fake_decider)
        patcher.start()
        self.addCleanup(patcher.stop)

    def run_in(self, cmd, **cfg):
        return sn.run(cmd, workspace=self.ws, cfg=_cfg(**cfg))

    def test_sandbox_marker_is_set_on_every_run(self):
        for network in ("none", "allowlist"):
            self.assertEqual(self.run_in('test "$PRISMOR_SANDBOX" = 1', network=network), 0, network)

    def test_workspace_write_allowed(self):
        self.assertEqual(self.run_in("echo hi > ok.txt"), 0)
        self.assertEqual((self.ws / "ok.txt").read_text().strip(), "hi")

    def test_write_outside_workspace_denied(self):
        self.assertNotEqual(self.run_in(f"echo x > {self.outside}/new.txt"), 0)
        self.assertFalse((self.outside / "new.txt").exists())

    def test_protected_path_denied_even_from_nested_child(self):
        cmd = f"{sys.executable} -c \"import subprocess;raise SystemExit(subprocess.call(['sh','-c','echo x > .prismor/policy.yaml']))\""
        self.assertNotEqual(self.run_in(cmd), 0)
        self.assertFalse((self.ws / ".prismor" / "policy.yaml").exists())

    def test_denied_read(self):
        self.assertNotEqual(self.run_in(f"cat {self.outside}/secret.txt", deny_read=[str(self.outside)]), 0)
        self.assertEqual(self.run_in(f"cat {self.outside}/secret.txt"), 0)

    def test_allowlist_routes_through_proxy_and_kernel_blocks_bypass(self):
        ok, other = _local_server(), _local_server()
        self.addCleanup(ok.shutdown)
        self.addCleanup(other.shutdown)
        self.allow_port.append(ok.server_address[1])
        via = "curl -sf -m5 --noproxy '' -x \"$http_proxy\" -o /dev/null http://127.0.0.1:{}/"
        self.assertEqual(self.run_in(via.format(ok.server_address[1]), network="allowlist"), 0)
        self.assertNotEqual(self.run_in(via.format(other.server_address[1]), network="allowlist"), 0)
        self.assertIn(("127.0.0.1", other.server_address[1]), self.seen)
        # A tool that ignores the proxy cannot reach a non-loopback address.
        self.assertNotEqual(self.run_in("curl -s -m3 --noproxy '*' -o /dev/null http://192.0.2.1/",
                                        network="allowlist"), 0)

    def test_renaming_a_protected_parent_is_denied(self):
        (self.ws / ".git" / "hooks").mkdir(parents=True)
        cmd = "mv .git .g && echo x > .g/hooks/post-checkout; mv .g .git 2>/dev/null; test ! -e .git/hooks/post-checkout"
        self.run_in(cmd)
        self.assertTrue((self.ws / ".git").is_dir())
        self.assertFalse((self.ws / ".git" / "hooks" / "post-checkout").exists())
        self.assertNotEqual(self.run_in("git config --file .git/config core.hooksPath /tmp/h"), 0)
        self.assertEqual(self.run_in("echo ok > .git/HEAD.test"), 0)  # writes inside .git still work

    def test_bash_is_the_shell(self):
        self.assertEqual(self.run_in("[[ 1 == 1 ]]"), 0)

    def test_missing_protected_path_cannot_be_created(self):
        shutil.rmtree(self.ws / ".prismor")
        with mock.patch.object(sn, "report_reverted") as rep:
            self.run_in("mkdir -p .prismor && echo x > .prismor/policy.yaml")
        # Only the config file is reverted: the dir may hold state the host wrote.
        self.assertFalse((self.ws / ".prismor" / "policy.yaml").exists())
        if sn.status()["engine"] in ("bubblewrap", "landlock"):
            self.assertEqual(rep.call_args.args[0],
                             [os.path.join(os.path.realpath(self.ws), ".prismor", "policy.yaml")])

    @unittest.skipUnless(shutil.which("git"), "git not installed")
    def test_git_init_keeps_hooks_dir(self):
        if sn.status()["engine"] != "bubblewrap":
            self.skipTest("Seatbelt denies .git/hooks writes by path")
        self.assertEqual(self.run_in("git init -q . && git -c user.email=a@b -c user.name=a "
                                     "commit -q --allow-empty -m x"), 0)
        self.assertTrue((self.ws / ".git" / "hooks").is_dir())

    def test_observe_mode_applies_no_kernel_limits(self):
        self.assertEqual(self.run_in(f"echo x > {self.outside}/obs.txt", mode="observe"), 0)


if __name__ == "__main__":
    unittest.main()
