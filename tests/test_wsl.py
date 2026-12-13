"""WSL2 coverage: enumerating distros from Windows, provisioning them, and
reporting what each one is covered by. ``wsl.exe`` is faked; the scripts that
run inside a distro are run for real through /bin/sh where that is safe."""
from __future__ import annotations

import io
import json
import subprocess
import tarfile
from types import SimpleNamespace

import pytest
from pathlib import Path

from prismor.runtime import wsl

LIST_VERBOSE = (
    "  NAME                   STATE           VERSION\n"
    "* Ubuntu                 Running         2\n"
    "  Debian                 Stopped         2\n"
    "  Legacy                 Running         1\n"
    "  docker-desktop         Running         2\n"
    "  podman-machine-default Running         2\n"
    "  Alpine                 Running         2\n"
)


def _proc(code=0, out=b"", err=b""):
    return subprocess.CompletedProcess([], code, out, err)


def _utf16(text: str) -> bytes:
    return "\ufeff".encode("utf-16-le") + text.replace("\n", "\r\n").encode("utf-16-le")


class FakeWsl:
    """wsl.exe for one user: --list answers, and a probe/install/mirror per distro."""

    def __init__(self, verbose=LIST_VERBOSE, running=("Ubuntu", "Legacy", "docker-desktop",
                                                     "podman-machine-default", "Alpine"),
                 installed=None, fail_install=False, utf16=True, arch="x86_64"):
        self.verbose, self.running = verbose, running
        self.installed = dict(installed or {})
        self.fail_install, self.utf16, self.arch = fail_install, utf16, arch
        self.calls = []
        self.mirrored = {}

    def _enc(self, text):
        return _utf16(text) if self.utf16 else text.encode()

    def __call__(self, args, *, input=None, timeout=30):
        self.calls.append(list(args))
        if args == ["--list", "--verbose"]:
            return _proc(0, self._enc(self.verbose))
        if args == ["--list", "--running", "--quiet"]:
            return _proc(0, self._enc("\n".join(self.running) + "\n"))
        assert args[:6] == ["--distribution", args[1], "--user", "root", "--cd", "/"], args
        assert args[6:9] == ["--exec", "/bin/sh", "-c"], args
        distro, script = args[1], args[9]
        if "uname -m); [ -r" in script or script.startswith("echo arch="):  # probe
            lines = [f"arch={self.arch}", "tar=1"]
            if distro in self.installed:
                lines += [f"version={self.installed[distro]}", "marker=1", "hooked=claude", "hooked=codex"]
            return _proc(0, ("\n".join(lines) + "\n").encode())
        if "setup --system" in script:  # install
            assert input and input.startswith(b"\x1f\x8b"), "bundle streams over stdin"
            if self.fail_install:
                return _proc(1, b"", b"tar: short read")
            self.installed[distro] = script.split("V=")[1].split(";")[0]
            return _proc(0)
        if "/etc/prismor" in script:  # policy mirror
            with tarfile.open(fileobj=io.BytesIO(input)) as t:
                self.mirrored[distro] = {m.name: t.extractfile(m).read() for m in t.getmembers()}
            self.mirrored[distro]["__script__"] = script.encode()
            return _proc(0)
        raise AssertionError(f"unexpected script: {script}")


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    sysdir = tmp_path / "ProgramData" / "Prismor"
    sysdir.mkdir(parents=True)
    (sysdir / "policy.yaml").write_text("enforce: [destructive-command]\n")
    (sysdir / "remote-policy.yaml").write_text("signed: true\n")
    (sysdir / "identity.json").write_text('{"key": "PRIVATE"}')
    bundle = tmp_path / "prismor-linux-x86_64.tar.gz"
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        t.addfile(tarfile.TarInfo("bin"))
    bundle.write_bytes(buf.getvalue())
    monkeypatch.setattr(wsl, "claude_inherits_windows", lambda *a, **k: False)
    return SimpleNamespace(sysdir=sysdir, bundle=bundle, home=tmp_path / "home")


def _sync(env, fake, **kw):
    return wsl.sync(run=fake, system_dir=env.sysdir, bundle=env.bundle, version="9.9.9",
                    mode="enforce", **kw)


def test_parse_list_verbose_ignores_localized_header_and_marks_default():
    rows = wsl.parse_list_verbose(LIST_VERBOSE)
    assert [(d.name, d.version, d.default) for d in rows][:3] == [
        ("Ubuntu", 2, True), ("Debian", 2, False), ("Legacy", 1, False)]
    german = "  NAME      STATUS        VERSION\n* Ubuntu    Wird ausgeführt   2\n"
    assert [d.name for d in wsl.parse_list_verbose(german)] == ["Ubuntu"]


@pytest.mark.parametrize("utf16", [True, False])
def test_list_distros_decodes_both_encodings_and_skips(utf16):
    distros = {d.name: d for d in wsl.list_distros(FakeWsl(utf16=utf16))}
    assert distros["Ubuntu"].running and not distros["Ubuntu"].skip_reason
    assert not distros["Debian"].running
    assert distros["Legacy"].skip_reason == "WSL1"
    assert distros["docker-desktop"].skip_reason == "vendor distro"
    assert distros["podman-machine-default"].skip_reason == "vendor distro"


def test_list_distros_as_local_system_is_wrong_context():
    def run(args, **_):
        return _proc(0x8004032E, b"", _utf16("Running WSL as local system is not supported."))
    with pytest.raises(wsl.WrongContext):
        wsl.list_distros(run)


def test_names_that_could_inject_are_refused():
    assert wsl.skip_reason("Ubuntu; rm -rf /", 2) == "unsupported name"
    with pytest.raises(ValueError):
        wsl._in_distro("a b", "true", run=FakeWsl())


def test_sync_installs_one_running_wsl2_distro_and_never_wakes_stopped(env):
    fake = FakeWsl()
    res = _sync(env, fake)
    by = {d["name"]: d for d in res.distros}
    assert res.installed == ["Ubuntu"]
    assert by["Ubuntu"]["status"] == "covered"
    assert by["Alpine"]["status"] == "pending"  # one install per run
    assert by["Debian"]["status"] == "stopped"
    assert by["Legacy"]["status"] == "skipped"
    assert by["docker-desktop"]["status"] == "skipped"
    touched = {c[1] for c in fake.calls if c[0] == "--distribution"}
    assert touched == {"Ubuntu", "Alpine"}  # nothing stopped, WSL1 or vendor-owned
    # The next run gets to Alpine.
    res = _sync(env, fake)
    assert res.installed == ["Alpine"]
    assert {d["name"]: d["status"] for d in res.distros}["Alpine"] == "covered"
    cov = json.loads((env.home / "wsl-coverage.json").read_text())
    assert {d["name"] for d in cov["distros"] if d.get("status") == "covered"} == {"Ubuntu", "Alpine"}


def test_mirror_carries_policy_but_never_the_device_key(env):
    fake = FakeWsl(installed={"Ubuntu": "9.9.9"})
    _sync(env, fake)
    mirrored = fake.mirrored["Ubuntu"]
    assert mirrored["policy.yaml"] == b"enforce: [destructive-command]\n"
    assert mirrored["remote-policy.yaml"] == b"signed: true\n"
    assert "identity.json" not in mirrored
    # Absent on Windows -> removed in the distro (e.g. observe mode drops policy.yaml).
    assert b"rm -f /etc/prismor/remote-policy.meta.json" in mirrored["__script__"]


def test_up_to_date_distro_is_not_reinstalled(env):
    fake = FakeWsl(installed={"Ubuntu": "9.9.9", "Alpine": "9.9.9"})
    res = _sync(env, fake)
    assert res.installed == []
    assert not any("setup --system" in c[-1] for c in fake.calls if c[0] == "--distribution")


def test_old_version_is_upgraded(env):
    fake = FakeWsl(installed={"Ubuntu": "1.0.0", "Alpine": "9.9.9"})
    assert _sync(env, fake).installed == ["Ubuntu"]


def test_failed_install_backs_off(env):
    fake = FakeWsl(running=("Ubuntu",), fail_install=True)
    clock = [1000.0]
    res = _sync(env, fake, now=lambda: clock[0])
    assert res.errors and "short read" in res.errors[0]
    installs = lambda: sum("setup --system" in c[-1] for c in fake.calls if c[0] == "--distribution")  # noqa: E731
    assert installs() == 1
    res = _sync(env, fake, now=lambda: clock[0] + 10)
    assert {d["name"]: d["status"] for d in res.distros}["Ubuntu"] == "backoff"
    assert installs() == 1
    clock[0] += 3600
    _sync(env, fake, now=lambda: clock[0])
    assert installs() == 2


def test_other_architectures_are_reported_not_installed(env):
    fake = FakeWsl(running=("Ubuntu",), arch="aarch64")
    res = _sync(env, fake)
    assert res.installed == []
    assert {d["name"]: d for d in res.distros}["Ubuntu"]["status"] == "unsupported"


def test_inherited_windows_policy_is_a_conflict(env, monkeypatch):
    monkeypatch.setattr(wsl, "claude_inherits_windows", lambda *a, **k: True)
    monkeypatch.setattr(wsl.sys, "platform", "win32")
    res = _sync(env, FakeWsl(running=("Ubuntu",), installed={"Ubuntu": "9.9.9"}))
    assert {d["name"]: d for d in res.distros}["Ubuntu"]["status"] == "conflict"
    assert any("wslInheritsWindowsSettings" in e for e in res.errors)


def test_claude_inherits_windows_reads_registry_and_files(tmp_path):
    pf = tmp_path / "Program Files"
    assert not wsl.claude_inherits_windows(pf, registry=lambda: None)
    assert wsl.claude_inherits_windows(pf, registry=lambda: '{"wslInheritsWindowsSettings": true}')
    d = pf / "ClaudeCode" / "managed-settings.d"
    d.mkdir(parents=True)
    (d / "10-org.json").write_text('{"wslInheritsWindowsSettings": false}')
    assert not wsl.claude_inherits_windows(pf, registry=lambda: None)
    (d / "20-org.json").write_text('{"wslInheritsWindowsSettings": true}')
    assert wsl.claude_inherits_windows(pf, registry=lambda: None)


def test_scripts_are_valid_sh_without_double_quotes():
    for script in (wsl._probe_script(), wsl._install_script("1.2.3", "enforce"),
                   wsl._install_script("1.2.3", "observe")):
        assert '"' not in script  # passes through the Windows command line
        assert subprocess.run(["/bin/sh", "-n", "-c", script]).returncode == 0
    with pytest.raises(ValueError):
        wsl._install_script("1.0; reboot", "enforce")


def test_probe_script_runs_read_only():
    out = subprocess.run(["/bin/sh", "-c", wsl._probe_script()], capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout.startswith("arch=")


def test_task_runs_as_each_signed_in_user_not_system():
    xml = wsl.task_xml(r"C:\Program Files\Prismor\current\pythonw.exe", "-m prismor.runtime.cli wsl-sync --quiet")
    assert "<GroupId>S-1-5-32-545</GroupId>" in xml and "LeastPrivilege" in xml
    assert "S-1-5-18" not in xml
    assert f"PT{wsl.INTERVAL_MINUTES}M" in xml


def test_endpoint_wsl_reports_uncovered_distro(tmp_path):
    from prismor.runtime.inventory.collectors import endpoint_wsl
    from prismor.runtime.inventory.context import ScanContext
    root = tmp_path / "wsl"
    (root / "Ubuntu" / "home" / "dev").mkdir(parents=True)
    covered = root / "Covered"
    drop = covered / "etc" / "claude-code" / "managed-settings.d" / "50-prismor.json"
    drop.parent.mkdir(parents=True)
    drop.write_text('{"hooks": {"PreToolUse": [{"hooks": [{"command": "py -I x hook-dispatch"}]}]}}')
    (root / "docker-desktop").mkdir()
    ctx = ScanContext(os_name="windows", workspace=tmp_path, wsl_root=root)
    diags = {r.name: r for r in endpoint_wsl.collect(ctx) if r.kind == "diagnostic"}
    assert diags["Ubuntu"].attributes["error_code"] == "wsl_uncovered"
    assert "claude" in diags["Ubuntu"].attributes["hint"]
    assert "claude" not in diags["Covered"].attributes["hint"]  # codex etc. still missing
    assert "docker-desktop" not in diags


def test_endpoint_wsl_as_system_uses_recorded_coverage(tmp_path, monkeypatch):
    from prismor.runtime import system_install
    from prismor.runtime.inventory import homes
    from prismor.runtime.inventory.collectors import endpoint_wsl
    from prismor.runtime.inventory.context import ScanContext

    def wrong(ctx):
        raise wsl.WrongContext("local system")
    monkeypatch.setattr(endpoint_wsl, "running_wsl_distros", wrong)
    user = tmp_path / "alice" / ".prismor"
    user.mkdir(parents=True)
    (user / "wsl-coverage.json").write_text(json.dumps({"distros": [
        {"name": "Ubuntu", "status": "covered"},
        {"name": "Alpine", "status": "failed", "reason": "tar: short read"}]}))
    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: [user])
    recs = list(endpoint_wsl.collect(ScanContext(os_name="windows", workspace=tmp_path)))
    assert [(r.name, r.attributes["error_code"]) for r in recs] == [("Alpine", "wsl_failed")]
    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: [])
    recs = list(endpoint_wsl.collect(ScanContext(os_name="windows", workspace=tmp_path)))
    assert recs[0].attributes["error_code"] == "wsl_wrong_context"
    assert homes  # imported for the monkeypatch target's module


def test_in_wsl_and_platform(monkeypatch):
    monkeypatch.setattr(wsl.os.path, "exists", lambda p: p == "/proc/sys/fs/binfmt_misc/WSLInterop")
    monkeypatch.setattr(wsl.sys, "platform", "linux")
    assert wsl.in_wsl() and wsl.platform_name() == "wsl"
    monkeypatch.setattr(wsl.os.path, "exists", lambda p: False)
    monkeypatch.setattr(wsl.os.path, "isdir", lambda p: False)
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    monkeypatch.delenv("WSL_INTEROP", raising=False)
    monkeypatch.setattr("builtins.open", lambda *a, **k: io.StringIO("6.1.0-generic"))
    assert not wsl.in_wsl()


def test_probe_failure_is_an_error_not_an_install(env):
    fake = FakeWsl(running=("Ubuntu",))
    orig = fake.__call__

    def run(args, **kw):
        if args[0] == "--distribution" and "setup --system" not in args[-1]:
            return _proc(1, b"", b"/bin/sh: not found")
        return orig(args, **kw)
    res = _sync(env, run)
    assert {d["name"]: d for d in res.distros}["Ubuntu"]["status"] == "error"
    assert not fake.installed


def test_codex_requirements_path_follows_codex(monkeypatch, tmp_path):
    """Codex uses HKLM RequirementsPath as is when it is absolute, else ProgramData."""
    import sys
    import types
    from prismor.runtime import hooks

    values = {}

    class Key:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def query(_k, name):
        if name not in values:
            raise OSError("missing")
        return values[name], 1
    fake = types.SimpleNamespace(HKEY_LOCAL_MACHINE=0, KEY_READ=1, KEY_WOW64_64KEY=2,
                                 OpenKey=lambda *a: Key(), QueryValueEx=query)
    monkeypatch.setitem(sys.modules, "winreg", fake)
    pd = tmp_path / "ProgramData"
    assert hooks._codex_windows_requirements(pd) == pd / "OpenAI" / "Codex" / "requirements.toml"
    values["RequirementsPath"] = "/srv/policy/requirements.toml"
    assert hooks._codex_windows_requirements(pd) == Path("/srv/policy/requirements.toml")
    values["RequirementsPath"] = "relative\\requirements.toml"
    assert hooks._codex_windows_requirements(pd) == pd / "OpenAI" / "Codex" / "requirements.toml"
