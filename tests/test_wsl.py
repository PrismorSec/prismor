"""WSL: detection inside a distro, and provisioning distros from a Windows
system install the way endpoint agents (Aikido, Defender) do."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from prismor.runtime import wsl


def _utf16(text: str) -> bytes:
    return b"\xff\xfe" + text.encode("utf-16-le")


# ── detection ────────────────────────────────────────────────────────────────

def test_is_wsl_from_env_then_kernel(tmp_path):
    osr = tmp_path / "osrelease"
    osr.write_text("6.6.36.6-generic\n")
    assert not wsl.is_wsl({}, osr)
    assert wsl.is_wsl({"WSL_DISTRO_NAME": "Ubuntu"}, osr)
    assert wsl.is_wsl({"WSL_INTEROP": "/run/WSL/1_interop"}, osr)
    # sudo / a stripped hook env drops the variables; the kernel string stays.
    osr.write_text("5.15.167.4-microsoft-standard-WSL2\n")
    assert wsl.is_wsl({}, osr)
    osr.write_text("4.4.0-19041-Microsoft\n")  # WSL1
    assert wsl.is_wsl({}, osr)
    assert not wsl.is_wsl({}, tmp_path / "missing")


def test_platform_name_reports_wsl_not_linux(tmp_path, monkeypatch):
    import platform
    osr = tmp_path / "osrelease"
    osr.write_text("5.15.167.4-microsoft-standard-WSL2\n")
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert wsl.platform_name({}, osr) == "wsl"
    osr.write_text("6.6.0\n")
    assert wsl.platform_name({}, osr) == "linux"
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    assert wsl.platform_name({"WSL_DISTRO_NAME": "x"}, osr) == "darwin"


def test_device_status_tags_wsl_platform_and_distro(monkeypatch):
    from prismor.runtime.enterprise import heartbeat
    monkeypatch.setattr(wsl, "platform_name", lambda *a, **k: "wsl")
    monkeypatch.setattr(wsl, "distro_name", lambda *a, **k: "Ubuntu-24.04")
    detail = heartbeat.device_status_record()["detail"]
    assert detail["platform"] == "wsl"
    assert detail["wsl_distro"] == "Ubuntu-24.04"


# ── listing ──────────────────────────────────────────────────────────────────

_VERBOSE = (
    "  NAME                   STATE           VERSION\r\n"
    "* Ubuntu                 Running         2\r\n"
    "  Legacy                 Running         1\r\n"
    "  docker-desktop         Running         2\r\n"
    "  docker-desktop-data    Stopped         2\r\n"
    "  podman-machine-default Running         2\r\n"
    "  Debian                 Stopped         2\r\n"
)


def test_parse_list_verbose_ignores_localized_header_and_state():
    german = _VERBOSE.replace("NAME", "NAME").replace("Running", "Wird ausgeführt")
    assert wsl.parse_list_verbose(german) == {
        "Ubuntu": 2, "Legacy": 1, "docker-desktop": 2, "docker-desktop-data": 2,
        "podman-machine-default": 2, "Debian": 2,
    }


@pytest.mark.parametrize("name", ["docker-desktop", "docker-desktop-data", "rancher-desktop",
                                  "rancher-desktop-data", "podman-machine-default", "podman-machine"])
def test_container_engine_vms_are_excluded(name):
    assert wsl.is_excluded(name)


@pytest.mark.parametrize("name", ["Ubuntu", "Ubuntu-24.04", "Debian", "kali-linux", "my-docker", "podman"])
def test_developer_distros_are_not_excluded(name):
    assert not wsl.is_excluded(name)


def _fake_wsl(running: str, verbose: str = _VERBOSE, calls=None, provision_rc=0, healthy=()):
    """provision_rc: exit code of an install; a distro in ``healthy`` passes
    the health check, any other fails it (exit 1 under check_only)."""
    def run(argv, timeout=30, input=None):
        if calls is not None:
            calls.append((argv, input))
        if argv[1:] == ["-l", "--running", "-q"]:
            return SimpleNamespace(stdout=_utf16(running), stderr=b"", returncode=0)
        if argv[1:] == ["-l", "-v"]:
            return SimpleNamespace(stdout=_utf16(verbose), stderr=b"", returncode=0)
        if argv[2] in healthy:
            return SimpleNamespace(stdout=b"", stderr=b"", returncode=wsl.EXIT_HEALTHY)
        if input and input.rstrip().endswith(b"exit 1"):
            return SimpleNamespace(stdout=b"", stderr=b"", returncode=1)
        return SimpleNamespace(stdout=b"", stderr=b"boom\n", returncode=provision_rc)
    return run


def test_eligible_keeps_running_wsl2_developer_distros_only():
    distros = wsl.running_distros(_fake_wsl("Ubuntu\r\nLegacy\r\ndocker-desktop\r\npodman-machine-default\r\n"))
    assert [(d.name, d.version) for d in distros] == [
        ("Ubuntu", 2), ("Legacy", 1), ("docker-desktop", 2), ("podman-machine-default", 2)]
    assert [d.name for d in wsl.eligible(distros)] == ["Ubuntu"]


def test_no_running_distro_never_asks_for_versions():
    calls = []
    assert wsl.running_distros(_fake_wsl("", calls=calls)) == []
    assert [c[0][1:] for c in calls] == [["-l", "--running", "-q"]]


def test_discovery_skips_container_engine_distros(tmp_path):
    from prismor.runtime.inventory.context import ScanContext
    from prismor.runtime.inventory.homes import running_wsl_distros
    ctx = ScanContext(os_name="windows", workspace=tmp_path)
    ctx.run = lambda argv, timeout=15: SimpleNamespace(
        stdout=_utf16("Ubuntu\r\ndocker-desktop\r\nrancher-desktop\r\n"), returncode=0)
    assert running_wsl_distros(ctx) == ["Ubuntu"]


# ── provisioning ─────────────────────────────────────────────────────────────

def _pass(tmp_path, run, **kw):
    kw.setdefault("marker", {"mode": "observe"})
    return wsl.provision_all(system_dir=tmp_path, state_path=tmp_path / "user" / "wsl.json", run=run, **kw)


def test_provision_runs_as_root_through_stdin_and_never_starts_a_distro(tmp_path):
    calls = []
    report = _pass(tmp_path, _fake_wsl("Ubuntu\r\nLegacy\r\ndocker-desktop\r\n", calls=calls), now=1000)
    installs = [c for c in calls if "-u" in c[0]]
    assert [c[0] for c in installs] == [["wsl.exe", "-d", "Ubuntu", "-u", "root", "--exec", "sh", "-s"]]
    assert b"setup --system --mode observe" in installs[0][1]
    by = {d["distro"]: d for d in report["distros"]}
    assert by["Ubuntu"]["status"] == "installed"
    assert by["Legacy"] == {"distro": "Legacy", "status": "skipped", "detail": "WSL1"}
    assert by["docker-desktop"]["detail"] == "container engine"
    assert "Debian" not in by  # stopped: not listed, not booted
    saved = json.loads((tmp_path / "user" / "wsl.json").read_text())
    assert saved["distros"] == report["distros"]


def test_healthy_distros_are_left_alone_and_one_install_per_pass(tmp_path):
    calls = []
    run = _fake_wsl("Ubuntu\r\nDebian\r\nArch\r\nAlpine\r\n", calls=calls, healthy=("Debian",),
                    verbose="NAME STATE VERSION\n* Ubuntu R 2\n Debian R 2\n Arch R 2\n Alpine R 2\n")
    report = _pass(tmp_path, run, now=1000)
    assert [(d["distro"], d["status"]) for d in report["distros"]] == [
        ("Ubuntu", "installed"), ("Debian", "healthy"), ("Arch", "needs_install"), ("Alpine", "needs_install")]
    full = [c for c in calls if "-u" in c[0] and b"setup --system" in c[1]]
    assert [c[0][2] for c in full] == ["Ubuntu"]


def test_failed_install_backs_off_up_to_30_minutes(tmp_path):
    run = _fake_wsl("Ubuntu\r\n", provision_rc=1)
    t = 1000.0
    waits = []
    for _ in range(5):
        r = _pass(tmp_path, run, now=t, force=False)
        assert r["distros"][0]["status"] == "error"
        nxt = r["retry"]["Ubuntu"]["next"]
        waits.append(nxt - t)
        # the next pass before the retry is due only checks
        early = _pass(tmp_path, run, now=t + wsl.INTERVAL_SECONDS, force=False) if nxt - t > wsl.INTERVAL_SECONDS else None
        if early:
            assert early["distros"][0] == {"distro": "Ubuntu", "status": "needs_install", "detail": "waiting for retry"}
        t = nxt + wsl.INTERVAL_SECONDS
    assert waits == [600, 1200, 1800, 1800, 1800]
    ok = _pass(tmp_path, _fake_wsl("Ubuntu\r\n"), now=t + 10_000)
    assert ok["distros"][0]["status"] == "installed" and ok["retry"] == {}


def test_provision_is_throttled_disabled_and_forced(tmp_path):
    run = _fake_wsl("Ubuntu\r\n")
    assert _pass(tmp_path, run, marker={}, now=1000) is not None
    assert _pass(tmp_path, run, marker={}, now=1000 + 60) is None
    assert _pass(tmp_path, run, marker={}, now=1000 + 60, force=True) is not None
    assert _pass(tmp_path, run, marker={}, now=1000 + wsl.INTERVAL_SECONDS + 61) is not None
    assert _pass(tmp_path, run, marker={"wsl": False}, force=True) is None


def test_provision_reports_missing_python_and_errors(tmp_path):
    r = _pass(tmp_path, _fake_wsl("Ubuntu\r\n", provision_rc=3), force=True, now=1)
    assert r["distros"][0]["status"] == "no_python"
    r = _pass(tmp_path, _fake_wsl("Ubuntu\r\n", provision_rc=1), force=True, now=2)
    assert r["distros"][0] == {"distro": "Ubuntu", "status": "error", "detail": "boom"}


def _sandbox_script(tmp_path, installed: str, script: str):
    """Run a provisioning script with /opt/prismor, /etc/prismor and
    /etc/claude-code moved into tmp and stub prismor/pip binaries."""
    prefix, etc, cc, log = tmp_path / "opt", tmp_path / "etc", tmp_path / "cc", tmp_path / "log"
    (prefix / "bin").mkdir(parents=True, exist_ok=True)
    etc.mkdir(exist_ok=True)
    (cc / "managed-settings.d").mkdir(parents=True, exist_ok=True)
    (prefix / "bin" / "python3").write_text("#!/bin/sh\n")
    # The stub setup does what the real one does to the files the check reads.
    setup = (f'case "$*" in "setup --system --mode "*) m=${{4}}; '
             f'printf \'{{\\n  "mode": "%s"\\n}}\\n\' "$m" > "{etc}/system.json"; '
             f'echo hook-dispatch > "{cc}/managed-settings.d/50-prismor.json"; '
             f'if [ "$m" = observe ]; then rm -f "{etc}/policy.yaml"; fi; esac\n')
    for name, body in {
        "prismor": f'if [ "$1" = --version ]; then cat "{tmp_path}/ver" 2>/dev/null || echo "prismor {installed}"; exit 0; fi\n'
                   f'echo "prismor $*" >> "{log}"\n' + setup,
        "pip": f'echo "pip $*" >> "{log}"\necho "prismor 9.9.9" > "{tmp_path}/ver"\n',
    }.items():
        (prefix / "bin" / name).write_text("#!/bin/sh\n" + body)
    for f in (prefix / "bin").iterdir():
        f.chmod(0o755)
    script = (script.replace(wsl.LINUX_PREFIX, str(prefix)).replace("/etc/prismor", str(etc))
              .replace("/etc/claude-code", str(cc)))
    proc = subprocess.run(["sh", "-s"], input=script, text=True, capture_output=True)
    calls = log.read_text().splitlines() if log.exists() else []
    return proc, calls, etc


_POLICY = 'version: "1.0"\nrules:\n  - {id: destructive-command, mode: enforce}\n# it\'s "quoted" $HOME\n'


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("sha256sum"), reason="runs the POSIX script")
@pytest.mark.parametrize("installed", ["0.0.1", "9.9.9"])
def test_provision_script_installs_pinned_version_and_copies_policy(tmp_path, installed):
    proc, calls, etc = _sandbox_script(tmp_path, installed, wsl._provision_script("9.9.9", "enforce", _POLICY))
    assert proc.returncode == 0, proc.stderr
    pinned = [c for c in calls if c.startswith("pip install")]
    assert len(pinned) == (0 if installed == "9.9.9" else 1)
    assert all("prismor==9.9.9" in c for c in pinned)
    assert "prismor setup --system --mode enforce" in calls
    assert (etc / "policy.yaml").read_text() == _POLICY
    assert oct((etc / "policy.yaml").stat().st_mode & 0o777) == "0o644"
    # Second pass: healthy, nothing runs.
    proc, calls2, _ = _sandbox_script(tmp_path, "9.9.9", wsl._provision_script("9.9.9", "enforce", _POLICY))
    assert proc.returncode == wsl.EXIT_HEALTHY and calls2 == calls
    # A policy change on Windows makes it unhealthy again.
    proc, _, _ = _sandbox_script(tmp_path, "9.9.9", wsl._provision_script(
        "9.9.9", "enforce", _POLICY + "# more\n", check_only=True))
    assert proc.returncode == wsl.EXIT_SAME_VERSION


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("sha256sum"), reason="runs the POSIX script")
def test_provision_script_mode_change_is_unhealthy(tmp_path):
    _sandbox_script(tmp_path, "9.9.9", wsl._provision_script("9.9.9", "enforce", _POLICY))
    proc, _, etc = _sandbox_script(tmp_path, "9.9.9", wsl._provision_script("9.9.9", "observe", None))
    assert proc.returncode == 0 and not (etc / "policy.yaml").exists()
    proc, _, _ = _sandbox_script(tmp_path, "9.9.9", wsl._provision_script("9.9.9", "observe", None))
    assert proc.returncode == wsl.EXIT_HEALTHY


def test_provision_script_observe_writes_no_policy():
    assert "base64" not in wsl._provision_script("1.0.0", "observe", "rules: []\n")


def test_wsl_sync_needs_a_windows_system_install(capsys):
    from prismor.runtime import cli
    with pytest.raises(SystemExit):
        cli.main(["wsl-sync"]) if hasattr(cli, "main") else cli._cmd_wsl_sync(SimpleNamespace())
    assert "system install" in capsys.readouterr().err


def test_wsl_sync_runs_in_the_users_home_with_the_system_marker(tmp_path, monkeypatch, capsys):
    from prismor.runtime import cli, system_install
    from prismor.runtime import store
    monkeypatch.setattr(system_install, "IS_WINDOWS", True)
    monkeypatch.setattr(system_install, "is_system_managed", lambda: True)
    monkeypatch.setattr(system_install, "info", lambda: {"mode": "enforce", "wsl": True})
    monkeypatch.setattr(store, "prismor_home", lambda: tmp_path / "home")
    monkeypatch.setattr(wsl, "claude_inherits_windows", lambda: True)
    seen = {}

    def fake(**kw):
        seen.update(kw)
        return {"distros": [{"distro": "Ubuntu", "status": "no_python", "detail": "x"}]}
    monkeypatch.setattr(wsl, "provision_all", fake)
    cli._cmd_wsl_sync(SimpleNamespace(force=True, quiet=False, json=False))
    out = capsys.readouterr()
    assert "Ubuntu" in out.out and "no_python" in out.out
    assert "wslInheritsWindowsSettings" in out.err
    assert seen["state_path"] == tmp_path / "home" / "wsl.json"
    assert seen["marker"]["mode"] == "enforce" and seen["force"] is True


@pytest.mark.parametrize("doc,expected", [
    ({"wslInheritsWindowsSettings": True}, True),
    ({"wslInheritsWindowsSettings": "true"}, True),
    ({"wslInheritsWindowsSettings": False}, False),
    ({"hooks": {}}, False),
])
def test_claude_inherits_windows_reads_program_files_dropins(tmp_path, doc, expected):
    d = tmp_path / "ClaudeCode" / "managed-settings.d"
    d.mkdir(parents=True)
    (d / "10-org.json").write_text(json.dumps(doc), encoding="utf-8")
    (d / "notes.txt").write_text('{"wslInheritsWindowsSettings": true}')
    assert wsl.claude_inherits_windows(tmp_path) is expected


def test_claude_inherits_windows_reads_bom_main_file(tmp_path):
    (tmp_path / "ClaudeCode").mkdir()
    (tmp_path / "ClaudeCode" / "managed-settings.json").write_bytes(
        b"\xef\xbb\xbf" + json.dumps({"wslInheritsWindowsSettings": True}).encode())
    assert wsl.claude_inherits_windows(tmp_path)


def test_user_task_runs_as_builtin_users_and_every_10_minutes(monkeypatch):
    seen = []
    monkeypatch.setattr(wsl.subprocess, "run", lambda argv, **kw: seen.append(argv))
    wsl.install_user_task(r"C:\Program Files\Prismor\current\python.exe")
    ps = seen[0][-1]
    assert "-GroupId 'S-1-5-32-545'" in ps and "-RunLevel Limited" in ps
    assert "-AtLogOn" in ps and "-Minutes 10" in ps
    assert r"-Execute 'C:\Program Files\Prismor\current\python.exe'" in ps
    assert "wsl-sync --quiet" in ps


def test_setup_flags_wsl_tristate():
    from prismor.runtime import cli
    parser = cli.build_parser()
    assert parser.parse_args(["setup", "--system"]).wsl is None
    assert parser.parse_args(["setup", "--system", "--no-wsl"]).wsl is False
    assert parser.parse_args(["setup", "--system", "--wsl"]).wsl is True


def test_marker_records_wsl_choice(tmp_path, monkeypatch):
    from prismor.runtime import system_install
    monkeypatch.setattr(system_install, "SYSTEM_DIR", tmp_path / "sys")
    system_install.write_marker(mode="observe", selected=0, wsl=False)
    assert system_install.info()["wsl"] is False


# ── SYSTEM context and Codex RequirementsPath ────────────────────────────────

_LOCAL_SYSTEM = _utf16("The operation is not supported for LocalSystem.\r\n"
                       "Error code: Wsl/WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED\r\n")


def test_listing_as_local_system_is_refused_not_read_as_names(tmp_path):
    from prismor.runtime.inventory.context import ScanContext
    from prismor.runtime.inventory.homes import running_wsl_distros
    ctx = ScanContext(os_name="windows", workspace=tmp_path)
    ctx.run = lambda argv, timeout=15: SimpleNamespace(
        stdout=_LOCAL_SYSTEM, stderr=b"", returncode=-2147220690)  # 0x8004032E signed
    with pytest.raises(wsl.ListingRefused):
        running_wsl_distros(ctx)


def test_other_wsl_failure_lists_nothing(tmp_path):
    from prismor.runtime.inventory.context import ScanContext
    from prismor.runtime.inventory.homes import running_wsl_distros
    ctx = ScanContext(os_name="windows", workspace=tmp_path)
    ctx.run = lambda argv, timeout=15: SimpleNamespace(
        stdout=_utf16("There is no distribution with the supplied name.\r\n"), stderr=b"", returncode=1)
    assert running_wsl_distros(ctx) == []


def test_system_scan_reports_each_users_last_wsl_sync(tmp_path, monkeypatch):
    from prismor.runtime import system_install
    from prismor.runtime.inventory.collectors import endpoint_wsl
    from prismor.runtime.inventory.context import ScanContext
    alice, bob = tmp_path / "alice" / ".prismor", tmp_path / "bob" / ".prismor"
    alice.mkdir(parents=True)
    bob.mkdir(parents=True)
    (alice / "wsl.json").write_text(json.dumps({"distros": [
        {"distro": "Ubuntu", "status": "healthy"},
        {"distro": "Debian", "status": "no_python", "detail": "install python3 and python3-venv in the distro"},
        {"distro": "docker-desktop", "status": "skipped"}]}))
    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: [alice, bob])
    ctx = ScanContext(os_name="windows", workspace=tmp_path)
    ctx.run = lambda argv, timeout=15: SimpleNamespace(stdout=_LOCAL_SYSTEM, stderr=b"", returncode=-2147220690)
    recs = [r.to_dict() if hasattr(r, "to_dict") else r for r in endpoint_wsl.collect(ctx)]
    text = json.dumps(recs, default=str)
    assert "wsl_no_python" in text and "Debian" in text
    assert "Ubuntu" not in text and "docker-desktop" not in text

    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: [bob])
    text = json.dumps([r.to_dict() if hasattr(r, "to_dict") else r for r in endpoint_wsl.collect(ctx)], default=str)
    assert "wsl_not_reported" in text


@pytest.mark.parametrize("value,expected_default", [
    (r"D:\Policies\codex\requirements.toml", False),
    (r"%ProgramData%\x\requirements.toml", True),   # Codex does not expand variables
    ("requirements.toml", True),                    # nor accept a relative path
])
def test_codex_requirements_path_from_hklm(monkeypatch, tmp_path, value, expected_default):
    import types
    from prismor.runtime import hooks

    class _Key:
        def __enter__(self): return self
        def __exit__(self, *a): return False

    fake = types.SimpleNamespace(HKEY_LOCAL_MACHINE=0, KEY_READ=1, KEY_WOW64_64KEY=2,
                                 OpenKey=lambda *a: _Key(), QueryValueEx=lambda k, n: (value, 1))
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.setattr(hooks.os.path, "isabs", lambda p: len(p) > 2 and p[1:3] == ":\\")
    got = hooks._codex_windows_requirements(tmp_path)
    default = tmp_path / "OpenAI" / "Codex" / "requirements.toml"
    assert (got == default) is expected_default
    if not expected_default:
        assert str(got) == value


def test_codex_requirements_default_without_registry(monkeypatch, tmp_path):
    from prismor.runtime import hooks
    monkeypatch.setitem(sys.modules, "winreg", None)
    assert hooks._codex_windows_requirements(tmp_path) == tmp_path / "OpenAI" / "Codex" / "requirements.toml"


# ── packaged Linux runtime, org policy mirror, unhooked agents ──────────────

def _make_bundle(tmp_path, version="9.9.9"):
    """A stand-in for prismor-linux-x86_64.tar.gz: bin/prismor reports
    ``version`` and logs its calls."""
    import io
    import tarfile
    log = tmp_path / "log"
    stub = (f'#!/bin/sh\nif [ "$1" = --version ]; then echo "prismor {version}"; exit 0; fi\n'
            f'echo "bundle-prismor $*" >> "{log}"\n').encode()
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data, mode in (("bin/prismor", stub, 0o755), ("bin/python3", b"#!/bin/sh\n", 0o755)):
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode = len(data), mode
            tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


_X86 = pytest.mark.skipif(sys.platform == "win32" or os.uname().machine != "x86_64"
                          or not shutil.which("sha256sum"), reason="runs the POSIX script on x86_64")


def _staged_script(tmp_path, script):
    return script.replace(wsl._STAGED, str(tmp_path / "staged.tgz"))


@_X86
def test_bundle_installs_without_pip_and_is_removed_after(tmp_path):
    import hashlib
    bundle = _make_bundle(tmp_path)
    (tmp_path / "staged.tgz").write_bytes(bundle)
    script = _staged_script(tmp_path, wsl._provision_script(
        "9.9.9", "observe", None, bundle_sha=hashlib.sha256(bundle).hexdigest()))
    proc, calls, _ = _sandbox_script(tmp_path, "0.0.1", script)
    assert proc.returncode == 0, proc.stderr
    assert not any(c.startswith("pip ") for c in calls)
    assert "bundle-prismor setup --system --mode observe" in calls
    assert not (tmp_path / "staged.tgz").exists()
    assert not (tmp_path / "opt.new").exists() and not (tmp_path / "opt.old").exists()


@_X86
def test_bundle_with_wrong_checksum_is_not_unpacked(tmp_path):
    bundle = _make_bundle(tmp_path)
    (tmp_path / "staged.tgz").write_bytes(bundle)
    script = _staged_script(tmp_path, wsl._provision_script("9.9.9", "observe", None, bundle_sha="0" * 64))
    proc, calls, _ = _sandbox_script(tmp_path, "0.0.1", script)
    assert proc.returncode == 0, proc.stderr
    assert any(c.startswith("pip install") for c in calls)  # fell back to PyPI
    assert not any(c.startswith("bundle-prismor") for c in calls)
    assert not (tmp_path / "staged.tgz").exists()


def _probe_runner(check_rc, calls):
    def run(argv, timeout=30, input=None):
        calls.append((argv, input))
        if argv[-2:] == ["-c", f"umask 077; cat > {wsl._STAGED}"]:
            return SimpleNamespace(stdout=b"", stderr=b"", returncode=0)
        if input and input.rstrip().endswith(b"exit 1"):
            return SimpleNamespace(stdout=b"", stderr=b"", returncode=check_rc)
        return SimpleNamespace(stdout=b"unhooked codex\n", stderr=b"", returncode=0)
    return run


@pytest.mark.parametrize("check_rc,staged", [
    (1, True),                         # older version, x86_64: copy the runtime in
    (wsl.EXIT_SAME_VERSION, False),    # only policy or mode drifted
    (wsl.EXIT_FOREIGN_ARCH, False),    # arm64 distro: pip fallback
])
def test_bundle_is_copied_only_when_the_version_is_stale_on_x86_64(check_rc, staged):
    calls = []
    res = wsl.provision("Ubuntu", version="9.9.9", mode="observe", run=_probe_runner(check_rc, calls),
                        mirror={}, bundle=b"RUNTIME")
    copies = [c for c in calls if c[1] == b"RUNTIME"]
    assert bool(copies) is staged
    if staged:
        argv = copies[0][0]
        assert argv[:6] == ["wsl.exe", "-d", "Ubuntu", "-u", "root", "--exec"]
        assert res["via"] == "bundle"
        import hashlib
        assert hashlib.sha256(b"RUNTIME").hexdigest().encode() in calls[-1][1]
    assert res["status"] == "installed" and res["unhooked"] == ["codex"]


def test_mirror_never_carries_the_device_key_and_drops_policy_when_revoked(tmp_path):
    for name in wsl.MIRROR_FILES + ("identity.json", "device-revoked.json"):
        (tmp_path / name).write_text(name)
    mirror = wsl.mirror_files(tmp_path)
    assert set(mirror) == set(wsl.MIRROR_FILES)
    assert "identity.json" not in mirror and all(v is not None for v in mirror.values())
    revoked = wsl.mirror_files(tmp_path, revoked=True)
    assert revoked["identity-public.json"] is not None
    assert all(v is None for k, v in revoked.items() if k.startswith("remote-policy"))


@pytest.mark.skipif(sys.platform == "win32" or not shutil.which("sha256sum"), reason="runs the POSIX script")
def test_org_policy_is_mirrored_and_its_change_is_drift(tmp_path):
    mirror = {"remote-policy.yaml": b"rules: []\n", "remote-policy.yaml.sig": b"c2ln\n",
              "remote-policy.meta.json": None, "identity-public.json": b'{"device_id": "d"}'}
    etc = tmp_path / "etc"
    etc.mkdir()
    (etc / "remote-policy.meta.json").write_text("stale")
    proc, _, etc = _sandbox_script(tmp_path, "9.9.9", wsl._provision_script("9.9.9", "observe", None, mirror=mirror))
    assert proc.returncode == 0, proc.stderr
    assert (etc / "remote-policy.yaml").read_bytes() == b"rules: []\n"
    assert (etc / "remote-policy.yaml.sig").read_bytes() == b"c2ln\n"
    assert not (etc / "remote-policy.meta.json").exists()
    assert oct((etc / "identity-public.json").stat().st_mode & 0o777) == "0o644"
    proc, _, _ = _sandbox_script(tmp_path, "9.9.9", wsl._provision_script("9.9.9", "observe", None, mirror=mirror))
    assert proc.returncode == wsl.EXIT_HEALTHY
    changed = dict(mirror, **{"remote-policy.yaml": b"rules: [x]\n"})
    proc, _, _ = _sandbox_script(tmp_path, "9.9.9", wsl._provision_script(
        "9.9.9", "observe", None, mirror=changed, check_only=True))
    assert proc.returncode == wsl.EXIT_SAME_VERSION


def test_system_scan_reports_unhooked_agents_in_a_distro(tmp_path, monkeypatch):
    from prismor.runtime import system_install
    from prismor.runtime.inventory.collectors import endpoint_wsl
    from prismor.runtime.inventory.context import ScanContext
    home = tmp_path / "u" / ".prismor"
    home.mkdir(parents=True)
    (home / "wsl.json").write_text(json.dumps({"distros": [
        {"distro": "Ubuntu", "status": "healthy", "unhooked": ["codex", "gemini"]}]}))
    monkeypatch.setattr(system_install, "user_prismor_homes", lambda: [home])
    ctx = ScanContext(os_name="windows", workspace=tmp_path)
    ctx.run = lambda argv, timeout=15: SimpleNamespace(stdout=_LOCAL_SYSTEM, stderr=b"", returncode=-2147220690)
    text = json.dumps([r.to_dict() if hasattr(r, "to_dict") else r for r in endpoint_wsl.collect(ctx)], default=str)
    assert "wsl_unhooked" in text and "codex, gemini" in text


def test_bundle_path_is_none_off_windows(monkeypatch):
    from prismor.runtime import system_install
    monkeypatch.setattr(system_install, "PROGRAM_FILES", None)
    assert wsl.bundle_path() is None


def test_provision_all_copies_the_bundle_once_per_pass(tmp_path):
    bundle = tmp_path / "rt.tgz"
    bundle.write_bytes(b"RUNTIME")
    calls = []
    run = _probe_runner(1, calls)

    def listing(argv, timeout=30, input=None):
        if argv[1:] == ["-l", "--running", "-q"]:
            return SimpleNamespace(stdout=_utf16("Ubuntu\r\nDebian\r\n"), stderr=b"", returncode=0)
        if argv[1:] == ["-l", "-v"]:
            return SimpleNamespace(stdout=_utf16("  NAME STATE VERSION\r\n* Ubuntu Running 2\r\n  Debian Running 2\r\n"),
                                   stderr=b"", returncode=0)
        return run(argv, timeout, input)

    r = _pass(tmp_path, listing, force=True, now=5, bundle=bundle, revoked=False)
    statuses = {d["distro"]: d["status"] for d in r["distros"]}
    assert statuses == {"Ubuntu": "installed", "Debian": "needs_install"}
    assert sum(1 for c in calls if c[1] == b"RUNTIME") == 1
