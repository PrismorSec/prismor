"""WSL2: covering the Linux distros on a Windows machine.

A WSL distro is a Linux machine. Claude Code, Codex, Cursor and Gemini CLI
running there read the distro's ``/etc`` (``/etc/claude-code/...``), not the
Windows ``C:\\Program Files\\ClaudeCode`` the Windows system install writes, so
without this module an agent in WSL runs unscreened.

How it works, after the endpoint agents that cover WSL today (Aikido's WSL2
support, Rancher Desktop's distro integration):

* ``wsl.exe`` refuses to run as LocalSystem (``WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED``,
  0x8004032E): distros are registered per Windows user. The SYSTEM sync task
  therefore can't see them, and a second task, ``Prismor WSL Sync``, runs
  ``prismor wsl-sync`` in each signed-in user's own context.
* Only running WSL2 distros are touched. ``wsl.exe -d X`` boots a stopped
  distro (and the VM), so stopped ones are left for a later run. WSL1 and the
  vendor distros (docker-desktop, rancher-desktop, podman-machine-*) are skipped.
* Install is offline: the Windows package carries a Linux runtime, streamed
  into the distro over stdin (``tar -xzf -``) as root, so the distro needs no
  network, curl, Python or ``/mnt/c`` automount. Then ``prismor setup --system``
  runs inside the distro and writes the same managed hook files a Linux
  system install does. One install per run, with backoff on failure.
* Every run mirrors the Windows system policy (rule selection, signed org
  policy, public identity) into the distro's ``/etc/prismor``. The org policy
  is signed, so a copy edited inside the distro fails verification.

Root inside WSL is the developer, so the distro layer can be removed by its
user. That is why each run re-checks every running distro and reports
coverage per distro instead of claiming it is locked.
"""
from __future__ import annotations

import io
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

#: HRESULT wsl.exe exits with when called as LocalSystem.
LOCAL_SYSTEM_NOT_SUPPORTED = 0x8004032E
#: Distros that belong to other products. They are WSL2 VMs, but nobody
#: runs an agent in them, and writing to them can break their owner.
SKIP_NAMES = frozenset({"docker-desktop", "docker-desktop-data", "rancher-desktop",
                        "rancher-desktop-data", "wsl-vpnkit"})
SKIP_PREFIXES = ("podman-machine",)
#: WSL names: letters, digits, '.', '_' and '-'. Anything else is not passed on.
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
#: Files mirrored from the Windows system folder into the distro's /etc/prismor.
#: Never identity.json: the device key stays on Windows.
MIRROR_FILES = ("policy.yaml", "remote-policy.yaml", "remote-policy.meta.json",
                "identity-public.json", "device-revoked.json")
INSTALL_ROOT = "/opt/prismor"
BUNDLE_NAME = "prismor-linux-x86_64.tar.gz"
SUPPORTED_ARCH = "x86_64"
TASK_NAME = "Prismor WSL Sync"
#: Minutes between runs of the per-user task. Aikido checks every 10.
INTERVAL_MINUTES = 10
_BACKOFF_CAP = 30 * 60
_INSTALL_TIMEOUT = 300
_PROBE_TIMEOUT = 60

Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


# ── inside a distro ──────────────────────────────────────────────────────────

def in_wsl() -> bool:
    """True inside a WSL distro. Filesystem first: ``wsl.exe -e`` and services
    don't get WSL_DISTRO_NAME / WSL_INTEROP. Same signals as Claude Code."""
    if not sys.platform.startswith("linux"):
        return False
    if os.path.exists("/proc/sys/fs/binfmt_misc/WSLInterop") or os.path.isdir("/run/WSL"):
        return True
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        with open("/proc/sys/kernel/osrelease", encoding="utf-8") as f:
            return "microsoft" in f.read().lower()
    except OSError:
        return False


def wsl_version() -> Optional[int]:
    """1 or 2 inside WSL (from the kernel release), else None."""
    if not in_wsl():
        return None
    try:
        with open("/proc/sys/kernel/osrelease", encoding="utf-8") as f:
            rel = f.read().strip().lower()
    except OSError:
        return 2
    # WSL2: "5.15.x-microsoft-standard-WSL2"; WSL1: "4.4.0-19041-Microsoft".
    return 1 if rel.endswith("-microsoft") else 2


def platform_name() -> str:
    """``wsl`` inside a distro, else ``platform.system().lower()``. Claude Code
    reports WSL as its own platform too."""
    import platform
    return "wsl" if in_wsl() else platform.system().lower()


# ── the Windows side ─────────────────────────────────────────────────────────

class WrongContext(OSError):
    """wsl.exe was run as LocalSystem, where it lists nothing."""


@dataclass
class Distro:
    name: str
    version: int
    running: bool = False
    default: bool = False
    skip_reason: str = ""


def wsl_exe() -> str:
    """System32\\wsl.exe by absolute path (a planted wsl.exe on PATH is not run).
    A 32-bit Python is redirected away from System32; Sysnative gets past it."""
    root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    sub = "Sysnative" if sys.maxsize < 2 ** 32 and os.path.isdir(os.path.join(root, "Sysnative")) else "System32"
    return os.path.join(root, sub, "wsl.exe")


def decode(raw: bytes) -> str:
    from prismor.runtime.inventory.homes import decode_wsl_output
    return decode_wsl_output(raw or b"").replace("\r", "").replace("\x00", "")


def _default_run(args: List[str], *, input: Optional[bytes] = None, timeout: float = 30
                 ) -> "subprocess.CompletedProcess[bytes]":
    env = dict(os.environ, WSL_UTF8="1")  # honoured by Store WSL; decode() handles UTF-16 otherwise
    flags = 0x08000000 if sys.platform == "win32" else 0  # CREATE_NO_WINDOW
    return subprocess.run([wsl_exe(), *args], input=input,
                          stdin=None if input is not None else subprocess.DEVNULL,
                          capture_output=True, timeout=timeout, env=env, creationflags=flags)


def is_local_system_error(proc: "subprocess.CompletedProcess[bytes]") -> bool:
    code = proc.returncode & 0xFFFFFFFF if isinstance(proc.returncode, int) else 0
    if code == LOCAL_SYSTEM_NOT_SUPPORTED:
        return True
    text = (decode(proc.stdout or b"") + decode(proc.stderr or b"")).lower()
    return "local system is not supported" in text or "wsl_e_local_system_not_supported" in text


def skip_reason(name: str, version: int) -> str:
    low = name.lower()
    if low in SKIP_NAMES or low.startswith(SKIP_PREFIXES):
        return "vendor distro"
    if version != 2:
        return "WSL1"
    if not _NAME_RE.match(name):
        return "unsupported name"
    return ""


def parse_list_verbose(text: str) -> List[Distro]:
    """``wsl -l -v``: name (first field; WSL names hold no spaces) and version
    (last field). The STATE column is localized and can be several words
    ("Wird ausgeführt"), so it is never read; nor is the localized header."""
    out = []
    for line in text.splitlines():
        default = line.lstrip().startswith("*")
        fields = line.replace("*", " ", 1).split() if default else line.split()
        if len(fields) < 3 or not fields[-1].isdigit():
            continue  # header ("NAME STATE VERSION") and blank lines
        out.append(Distro(name=fields[0], version=int(fields[-1]), default=default))
    return out


def list_distros(run: Optional[Runner] = None) -> List[Distro]:
    """Every distro of the calling user, with running ones marked.

    Raises WrongContext as LocalSystem, OSError when WSL is absent or off."""
    run = run or _default_run
    verbose = run(["--list", "--verbose"], timeout=30)
    if is_local_system_error(verbose):
        raise WrongContext("wsl.exe does not run as LocalSystem; WSL distros are per user")
    if verbose.returncode != 0:
        return []  # no distros installed, or WSL disabled by policy
    distros = parse_list_verbose(decode(verbose.stdout))
    running = run(["--list", "--running", "--quiet"], timeout=30)
    names = {n.strip().lstrip("*").strip() for n in decode(running.stdout).splitlines()}
    for d in distros:
        d.running = running.returncode == 0 and d.name in names
        d.skip_reason = skip_reason(d.name, d.version)
    return distros


def _in_distro(distro: str, script: str, *, run: Runner, input: Optional[bytes] = None,
               timeout: float = _PROBE_TIMEOUT) -> "subprocess.CompletedProcess[bytes]":
    """``script`` as root inside ``distro``, through /bin/sh with no login
    shell (the user's profile never runs as root on our behalf)."""
    if not _NAME_RE.match(distro):
        raise ValueError(f"refusing WSL distro name {distro!r}")
    return run(["--distribution", distro, "--user", "root", "--cd", "/", "--exec",
                "/bin/sh", "-c", script], input=input, timeout=timeout)


def _probe_script() -> str:
    from prismor.runtime.hooks import LINUX_SYSTEM_HOOK_PATHS
    checks = " ".join(f"{a}={p}" for a, p in LINUX_SYSTEM_HOOK_PATHS.items())
    return ("echo arch=$(uname -m); "
            f"[ -r {INSTALL_ROOT}/VERSION ] && echo version=$(cat {INSTALL_ROOT}/VERSION); "
            "[ -r /etc/prismor/system.json ] && echo marker=1; "
            "command -v tar >/dev/null 2>&1 && command -v gzip >/dev/null 2>&1 && echo tar=1; "
            f"for kv in {checks}; do grep -qs hook-dispatch ${{kv#*=}} && echo hooked=${{kv%%=*}}; done; "
            "true")


def probe(distro: str, *, run: Runner) -> Dict[str, Any]:
    """What is installed in ``distro``: Prismor's version, and which agents'
    machine-wide hook files route to Prismor."""
    proc = _in_distro(distro, _probe_script(), run=run)
    info: Dict[str, Any] = {"ok": proc.returncode == 0, "hooked": []}
    for line in decode(proc.stdout).splitlines():
        key, _, value = line.strip().partition("=")
        if key == "hooked":
            info["hooked"].append(value)
        elif key in ("arch", "version", "marker", "tar"):
            info[key] = value
    if not info["ok"]:
        info["error"] = decode(proc.stderr).strip()[-300:]
    return info


def _install_script(version: str, mode: str) -> str:
    if not re.fullmatch(r"[0-9A-Za-z.+-]+", version) or mode not in ("enforce", "observe"):
        raise ValueError("bad version or mode")
    r = INSTALL_ROOT
    rules = "--recommended" if mode == "enforce" else ""
    # No double quotes: the line passes through the Windows command line.
    return (
        "set -e; umask 022; "
        f"[ $(uname -m) = {SUPPORTED_ARCH} ] || {{ echo unsupported architecture $(uname -m) >&2; exit 3; }}; "
        f"V={version}; mkdir -p {r}/runtime; rm -rf {r}/runtime/$V.tmp; mkdir {r}/runtime/$V.tmp; "
        f"tar -xzf - -C {r}/runtime/$V.tmp; rm -rf {r}/runtime/$V; mv {r}/runtime/$V.tmp {r}/runtime/$V; "
        f"ln -sfn {r}/runtime/$V {r}/current; mkdir -p /usr/local/bin; "
        f"ln -sfn {r}/current/bin/prismor /usr/local/bin/prismor; "
        # Managed from Windows: no in-distro sync timer (it has no device key).
        f"PRISMOR_NO_UPDATE_CHECK=1 PRISMOR_WSL_MANAGED=1 {r}/current/bin/python3 "
        f"-m prismor.runtime.immunity_cli setup --system --mode {mode} {rules} </dev/null; "
        f"echo $V > {r}/VERSION; "
        f"for d in {r}/runtime/*; do [ $d = {r}/runtime/$V ] || rm -rf $d; done"
    )


def install(distro: str, bundle: Path, version: str, mode: str, *, run: Runner
            ) -> "subprocess.CompletedProcess[bytes]":
    """Unpack the bundled Linux runtime into ``distro`` and run a system
    install there. The bundle travels over stdin."""
    return _in_distro(distro, _install_script(version, mode), run=run,
                      input=bundle.read_bytes(), timeout=_INSTALL_TIMEOUT)


def _mirror_tar(system_dir: Path) -> tuple:
    buf = io.BytesIO()
    present, absent = [], []
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in MIRROR_FILES:
            try:
                data = (system_dir / name).read_bytes()
            except OSError:
                absent.append(name)
                continue
            ti = tarfile.TarInfo(name)
            ti.size, ti.mode, ti.mtime = len(data), 0o644, int(time.time())
            tar.addfile(ti, io.BytesIO(data))
            present.append(name)
    return buf.getvalue(), present, absent


def push_policy(distro: str, system_dir: Path, *, run: Runner) -> "subprocess.CompletedProcess[bytes]":
    """Make the distro's /etc/prismor match the Windows system folder: the
    rule selection, the signed org policy, the public identity. A file absent
    on Windows (observe mode has no policy.yaml) is removed in the distro."""
    data, _present, absent = _mirror_tar(system_dir)
    rm = "".join(f" /etc/prismor/{n}" for n in absent)
    script = ("set -e; umask 022; mkdir -p /etc/prismor; "
              "tar -xf - -C /etc/prismor --no-same-owner --no-same-permissions; "
              + (f"rm -f{rm}; " if rm else "") + "true")
    return _in_distro(distro, script, run=run, input=data)


def claude_inherits_windows(program_files: Optional[Path] = None,
                            registry: Optional[Callable[[], Optional[str]]] = None) -> bool:
    """True when a Windows admin source sets Claude Code's
    ``wslInheritsWindowsSettings``. Claude Code in WSL then reads the Windows
    chain (HKLM, then ``C:\\Program Files\\ClaudeCode``) and skips the
    distro's /etc/claude-code whenever a Windows admin document exists. Prismor's
    own Windows drop-in is one, so the hook WSL runs is the Windows command
    (a ``C:\\...\\python.exe`` path under ``sh -c``), and the distro's
    Linux hook is never read."""
    texts: List[str] = []
    reg = registry if registry is not None else _hklm_claude_settings
    try:
        value = reg()
        if value:
            texts.append(value)
    except OSError:
        pass
    if program_files is None:
        from prismor.runtime import system_install
        program_files = system_install.PROGRAM_FILES
    if program_files is not None:
        base = Path(program_files) / "ClaudeCode"
        files = [base / "managed-settings.json"]
        try:
            files += sorted((base / "managed-settings.d").glob("*.json"))
        except OSError:
            pass
        for f in files:
            try:
                texts.append(f.read_text(encoding="utf-8"))
            except OSError:
                continue
    for text in texts:
        try:
            data = json.loads(text)
        except ValueError:
            continue
        if isinstance(data, dict) and data.get("wslInheritsWindowsSettings") is True:
            return True
    return False


def _hklm_claude_settings() -> Optional[str]:
    if sys.platform != "win32":
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\ClaudeCode", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            value, _ = winreg.QueryValueEx(k, "Settings")
            return str(value)
    except OSError:
        return None


# ── the per-user sync ────────────────────────────────────────────────────────

def bundle_path() -> Optional[Path]:
    """The Linux runtime the Windows package ships, or None (pip installs)."""
    from prismor.runtime import system_install
    if system_install.PROGRAM_FILES is None:
        return None
    p = system_install.PROGRAM_FILES / "Prismor" / "wsl" / BUNDLE_NAME
    return p if p.is_file() else None


def _state_path() -> Path:
    from prismor.runtime.store import prismor_home
    return prismor_home() / "wsl-sync.json"


def coverage_path() -> Path:
    from prismor.runtime.store import prismor_home
    return prismor_home() / "wsl-coverage.json"


def _load(path: Path) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(path: Path, data: Dict[str, Any]) -> None:
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except OSError:
        pass


@dataclass
class SyncResult:
    distros: List[Dict[str, Any]] = field(default_factory=list)
    installed: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    skipped: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {"distros": self.distros, "installed": self.installed,
                "errors": self.errors, **({"skipped": self.skipped} if self.skipped else {})}


def sync(*, run: Optional[Runner] = None, system_dir: Optional[Path] = None,
         bundle: Optional[Path] = None, version: Optional[str] = None,
         mode: Optional[str] = None, now: Callable[[], float] = time.time) -> SyncResult:
    """``prismor wsl-sync``: bring every running WSL2 distro of this user in
    line with the Windows system install, then record per-distro coverage.

    Arguments other than ``run`` default to the live machine; tests pass them."""
    from prismor.runtime import system_install
    from prismor.runtime import __version__
    res = SyncResult()
    run = run or _default_run
    info = system_install.info()
    if system_dir is None:
        if not system_install.is_system_managed() or info is None:
            res.skipped = "no Windows system install"
            return res
        system_dir = system_install.system_dir()
    mode = mode or str((info or {}).get("mode") or "enforce")
    version = version or __version__
    bundle = bundle if bundle is not None else bundle_path()
    try:
        distros = list_distros(run)
    except WrongContext as exc:
        res.skipped = str(exc)
        return res
    except (OSError, subprocess.TimeoutExpired) as exc:
        res.skipped = f"WSL not available ({exc.__class__.__name__})"
        return res

    state = _load(_state_path())
    t = now()
    inherits = claude_inherits_windows() if sys.platform == "win32" else False
    if inherits:
        res.errors.append(
            "Claude Code's wslInheritsWindowsSettings is on: in WSL it runs the Windows "
            "hook command and ignores the distro's /etc/claude-code. Turn the key off for "
            "Prismor's WSL coverage (see docs/deploy-wsl.md).")
    installed_one = False
    for d in distros:
        rec: Dict[str, Any] = {"name": d.name, "wsl_version": d.version, "running": d.running}
        res.distros.append(rec)
        if d.skip_reason:
            rec["status"] = "skipped"
            rec["reason"] = d.skip_reason
            continue
        if not d.running:
            # Never boot a stopped distro: it starts the VM and the user's boot
            # scripts. It is checked again on a later run.
            rec["status"] = "stopped"
            continue
        try:
            p = probe(d.name, run=run)
            current = p.get("version") == version and p.get("marker") == "1" and "claude" in p["hooked"]
            st = state.get(d.name, {})
            if not p["ok"]:
                rec.update(status="error", reason=p.get("error") or "could not run /bin/sh as root")
                res.errors.append(f"{d.name}: probe failed: {rec['reason']}")
                continue
            if not current:
                if p.get("arch") and p["arch"] != SUPPORTED_ARCH:
                    rec.update(status="unsupported", reason=f"architecture {p['arch']}")
                elif bundle is None:
                    rec.update(status="uncovered", reason="no Linux runtime in this install")
                elif not p.get("tar"):
                    rec.update(status="uncovered", reason="tar/gzip missing in the distro")
                elif installed_one:
                    rec.update(status="pending", reason="one install per run")
                elif t < float(st.get("next_try", 0)):
                    rec.update(status="backoff", reason=st.get("error", ""))
                else:
                    installed_one = True
                    proc = install(d.name, bundle, version, mode, run=run)
                    if proc.returncode == 0:
                        res.installed.append(d.name)
                        state.pop(d.name, None)
                        p = probe(d.name, run=run)
                        current = p.get("version") == version and "claude" in p["hooked"]
                    else:
                        fails = int(st.get("failures", 0)) + 1
                        err = decode(proc.stderr).strip()[-300:] or f"exit {proc.returncode}"
                        state[d.name] = {"failures": fails, "error": err,
                                         "next_try": t + min(_BACKOFF_CAP, 60 * 2 ** fails)}
                        rec.update(status="failed", reason=err)
                        res.errors.append(f"{d.name}: install failed: {err}")
            if current:
                pushed = push_policy(d.name, system_dir, run=run)
                rec["status"] = "covered" if pushed.returncode == 0 else "policy-stale"
                if pushed.returncode != 0:
                    res.errors.append(f"{d.name}: policy mirror failed: {decode(pushed.stderr).strip()[-200:]}")
            if inherits and rec.get("status") == "covered":
                rec["status"] = "conflict"
                rec["reason"] = "wslInheritsWindowsSettings: Claude Code reads Windows policy"
            rec["prismor_version"] = p.get("version")
            rec["hooked"] = sorted(p.get("hooked", []))
        except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
            rec.update(status="error", reason=exc.__class__.__name__)
            res.errors.append(f"{d.name}: {exc.__class__.__name__}: {exc}")
    _save(_state_path(), state)
    _save(coverage_path(), {"checked_at": t, "prismor_version": version,
                            "claude_inherits_windows": inherits, "distros": res.distros})
    return res


# ── the scheduled task ───────────────────────────────────────────────────────

def task_xml(command: str, arguments: str) -> str:
    """A Task Scheduler definition that runs in every signed-in user's own
    session (principal: the BUILTIN\\Users group, interactive token, least
    privilege), at logon and every INTERVAL_MINUTES. Created by SYSTEM, so a
    user can neither edit nor delete it."""
    from xml.sax.saxutils import escape
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Prismor: cover this user's WSL2 distros (prismor wsl-sync)</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><Delay>PT2M</Delay></LogonTrigger>
    <TimeTrigger>
      <StartBoundary>2020-01-01T00:00:00</StartBoundary><Enabled>true</Enabled>
      <Repetition><Interval>PT{INTERVAL_MINUTES}M</Interval><StopAtDurationEnd>false</StopAtDurationEnd></Repetition>
      <RandomDelay>PT2M</RandomDelay>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Users"><GroupId>S-1-5-32-545</GroupId><RunLevel>LeastPrivilege</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT15M</ExecutionTimeLimit>
    <Hidden>true</Hidden>
  </Settings>
  <Actions Context="Users">
    <Exec><Command>{escape(command)}</Command><Arguments>{escape(arguments)}</Arguments></Exec>
  </Actions>
</Task>
"""


def install_task() -> Optional[str]:
    """Register ``Prismor WSL Sync`` when this install ships a Linux runtime.
    Returns what it did, or None when there is nothing to schedule."""
    if sys.platform != "win32" or bundle_path() is None:
        return None
    from prismor.runtime import system_install
    exe = Path(sys.executable)
    gui = exe.with_name("pythonw.exe")  # no console window flashing up every 10 minutes
    command = str(gui if gui.is_file() else exe)
    xml = system_install.system_dir() / "wsl-sync-task.xml"
    xml.write_text(task_xml(command, "-m prismor.runtime.cli wsl-sync --quiet"), encoding="utf-16")
    try:
        subprocess.run(["schtasks", "/Create", "/TN", TASK_NAME, "/XML", str(xml), "/F"],
                       check=True, capture_output=True)
    finally:
        try:
            xml.unlink()
        except OSError:
            pass
    return f"scheduled task '{TASK_NAME}' (each signed-in user, every {INTERVAL_MINUTES} min)"


def remove_task() -> None:
    if sys.platform == "win32":
        subprocess.run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], capture_output=True)
