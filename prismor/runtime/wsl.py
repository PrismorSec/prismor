"""Windows Subsystem for Linux: detection and in-distro provisioning.

Every agent Prismor hooks reads policy from the OS it runs on, so a copy
inside WSL is a Linux process reading the distro's ``/etc``. A Windows system
install never reaches there. Endpoint agents that do cover WSL (Aikido Device
Protection, Defender for Endpoint's WSL plugin) do it the same way: the
Windows agent lists running WSL2 distros, skips the container-engine VMs, and
installs its Linux agent inside each one as root. ``provision_all`` is that
step for Prismor, run from ``prismor system-sync`` on a Windows system
install. It never starts a stopped distro.

Root inside a distro is usually the developer, so this layer is
tamper-evident rather than locked: drift is re-provisioned on the next pass
and reported, not prevented.
"""
from __future__ import annotations

import os
import re
import shlex
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional

# ── Detection (inside a distro) ───────────────────────────────────────────────

_OSRELEASE = Path("/proc/sys/kernel/osrelease")


def is_wsl(env: Optional[Mapping[str, str]] = None, osrelease: Path = _OSRELEASE) -> bool:
    """True inside WSL. Same order as Claude Code: the variables WSL sets for
    every process (``WSL_DISTRO_NAME``, ``WSL_INTEROP``), then the kernel
    release string, which says ``microsoft`` on WSL1 and WSL2 kernels. The
    variables are gone under ``sudo`` or a stripped hook environment; the
    kernel string is not."""
    env = os.environ if env is None else env
    if env.get("WSL_DISTRO_NAME") or env.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in osrelease.read_text(encoding="utf-8", errors="replace").lower()
    except OSError:
        return False


def distro_name(env: Optional[Mapping[str, str]] = None) -> str:
    env = os.environ if env is None else env
    return env.get("WSL_DISTRO_NAME", "")


def platform_name(env: Optional[Mapping[str, str]] = None, osrelease: Path = _OSRELEASE) -> str:
    """``platform.system().lower()``, except ``wsl`` inside WSL, the way
    Claude Code reports it: a WSL session is governed by the distro's /etc,
    not by the Windows host's policy, so the console must tell them apart."""
    import platform
    name = platform.system().lower()
    if name == "linux" and is_wsl(env, osrelease):
        return "wsl"
    return name


# ── Listing (from Windows) ────────────────────────────────────────────────────

# Container-engine VMs, not developer distros: no agent runs there, and
# writing into them can break the engine. Aikido skips docker-desktop,
# rancher-desktop and podman-machine-*; the -data volumes are never running
# shells but other scanners skip them too.
_EXCLUDED = re.compile(r"^(docker-desktop(-data)?|rancher-desktop(-data)?|podman-machine(-.*)?)$", re.I)

Runner = Callable[..., Any]


def _default_run(argv: List[str], timeout: float = 30, input: Optional[bytes] = None) -> Any:
    return subprocess.run(argv, capture_output=True, timeout=timeout, input=input,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))


def _decode(raw: Any) -> str:
    from prismor.runtime.inventory.homes import decode_wsl_output
    if isinstance(raw, str):
        return raw
    return decode_wsl_output(bytes(raw or b""))


# wsl.exe refuses LocalSystem (WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED): distros
# are registered per user, so a SYSTEM scan cannot list them.
LOCAL_SYSTEM_NOT_SUPPORTED = 0x8004032E


class ListingRefused(OSError):
    """wsl.exe would not list distros in this context (LocalSystem)."""


def is_local_system_error(proc: Any) -> bool:
    code = getattr(proc, "returncode", 0)
    if isinstance(code, int) and code & 0xFFFFFFFF == LOCAL_SYSTEM_NOT_SUPPORTED:
        return True
    text = (_decode(getattr(proc, "stdout", b"")) + _decode(getattr(proc, "stderr", b""))).lower()
    return "local_system_not_supported" in text or "localsystem" in text.replace(" ", "")


def is_excluded(name: str) -> bool:
    return bool(_EXCLUDED.match(name.strip()))


@dataclass
class Distro:
    name: str
    version: int  # 1 or 2; 0 if wsl.exe did not say


def parse_list_verbose(text: str) -> Dict[str, int]:
    """``wsl.exe -l -v`` → {name: version}. The header and the STATE column
    are localized, so only the first token (the name, after the ``*`` default
    marker) and the last (the version number) are read. Distro names have no
    spaces."""
    out: Dict[str, int] = {}
    for line in text.splitlines():
        parts = line.replace("\x00", "").replace("*", " ", 1).split()
        if len(parts) >= 3 and parts[-1].isdigit():
            out[parts[0]] = int(parts[-1])
    return out


def parse_list_quiet(text: str) -> List[str]:
    names = []
    for line in text.splitlines():
        name = line.strip().strip("\x00")
        if name and " " not in name:
            names.append(name)
    return names


def running_distros(run: Runner = _default_run) -> List[Distro]:
    """Running distros with their WSL version. Never starts one: ``--running``
    lists without booting, and nothing here opens a distro's filesystem."""
    try:
        running = parse_list_quiet(_decode(run(["wsl.exe", "-l", "--running", "-q"], timeout=15).stdout))
    except (OSError, subprocess.SubprocessError):
        return []
    if not running:
        return []
    try:
        versions = parse_list_verbose(_decode(run(["wsl.exe", "-l", "-v"], timeout=15).stdout))
    except (OSError, subprocess.SubprocessError):
        versions = {}
    return [Distro(n, versions.get(n, 0)) for n in running]


def eligible(distros: List[Distro]) -> List[Distro]:
    """WSL2 distros that are not container-engine VMs. WSL1 is skipped: it
    has no Linux kernel of its own, and Claude Code no longer runs on it
    (Exec format error from 2.1.83)."""
    return [d for d in distros if d.version == 2 and not is_excluded(d.name)]


# ── Provisioning (from Windows, as the signed-in user) ────────────────────────
#
# WSL distros are registered per Windows user, so ``wsl.exe`` run as SYSTEM
# lists none. Like Aikido, the check runs in the signed-in user's session (a
# scheduled task for BUILTIN\Users, see install_user_task) and uses
# ``wsl -u root``, which needs no Windows admin rights. Aikido's cadence too:
# every 10 minutes, healthy distros left alone, at most one install per pass,
# failed installs retried with backoff up to 30 minutes.

LINUX_PREFIX = "/opt/prismor"  # docs/system-install.md's Linux layout
INTERVAL_SECONDS = 600
MAX_BACKOFF_SECONDS = 1800
_STATE = "wsl.json"
EXIT_HEALTHY, EXIT_NO_PYTHON = 10, 3
# check_only exits: the version is current (only mode, policy or hooks
# drifted), or it is not and the bundle cannot serve this CPU.
EXIT_SAME_VERSION, EXIT_FOREIGN_ARCH = 11, 12

# The Linux runtime the Windows package carries (build_package.py), like
# Aikido's own Linux agent: an install needs no python3, venv or PyPI in the
# distro. Without it (a wheel install, or an arm64 distro) pip is the fallback.
BUNDLE_NAME = "prismor-linux-x86_64.tar.gz"
BUNDLE_ARCH = "x86_64"
# Root-only directory: in a world-writable one (/var/tmp) another distro
# user could plant a symlink for root's write to follow.
_STAGE_DIR = "/var/lib/prismor-wsl"
_STAGED = _STAGE_DIR + "/runtime.tar.gz"
_STAGE_CMD = f"umask 077; mkdir -p {_STAGE_DIR} && chmod 700 {_STAGE_DIR} && rm -f {_STAGED} && cat > {_STAGED}"

# The org policy the Windows system-sync pulled, as Linux reads it from
# /etc/prismor. Never identity.json: the device key stays on Windows, so the
# distro applies the org policy but cannot call the control plane.
MIRROR_FILES = ("remote-policy.yaml", "remote-policy.yaml.sig", "remote-policy.meta.json",
                "identity-public.json")
_MIRROR_STAMP = "/etc/prismor/wsl-mirror.sha256"

# Machine-wide hook files `setup --system` writes inside a distro.
LINUX_HOOK_FILES = {
    "claude": "/etc/claude-code/managed-settings.d/50-prismor.json",
    "cursor": "/etc/cursor/hooks.json",
    "gemini": "/etc/gemini-cli/settings.json",
    "codex": "/etc/codex/requirements.toml",
    "copilot": "/etc/github-copilot/policy.d/50-prismor.json",
}


def bundle_path() -> Optional[Path]:
    """The packaged Linux runtime, when the MSI carried one."""
    from prismor.runtime import system_install
    if system_install.PROGRAM_FILES is None:
        return None
    path = Path(system_install.PROGRAM_FILES) / "Prismor" / "wsl" / BUNDLE_NAME
    return path if path.is_file() else None


def _sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


def _policy_digest(policy: Optional[str]) -> str:
    return _sha256(policy.encode("utf-8")) if policy is not None else "-"


def mirror_files(system_dir: Path, *, revoked: bool = False) -> Dict[str, Optional[bytes]]:
    """What /etc/prismor in each distro should hold, by name; None removes
    it. A revoked device mirrors no org policy: the distro has no key to
    check revocation itself."""
    out: Dict[str, Optional[bytes]] = {}
    for name in MIRROR_FILES:
        data: Optional[bytes] = None
        if not (revoked and name.startswith("remote-policy")):
            try:
                data = (system_dir / name).read_bytes()
            except OSError:
                data = None
        out[name] = data
    return out


def _mirror_digest(mirror: Mapping[str, Optional[bytes]]) -> str:
    return _sha256("\n".join(f"{n} {_sha256(d) if d is not None else '-'}"
                             for n, d in sorted(mirror.items())).encode("utf-8"))


def _hook_report() -> List[str]:
    """Print the agents whose machine-wide hook file does not route to Prismor."""
    files = " ".join(f"{a}:{p}" for a, p in LINUX_HOOK_FILES.items())
    return [
        f"for e in {files}; do",
        "  grep -q hook-dispatch \"${e#*:}\" 2>/dev/null || echo \"unhooked ${e%%:*}\"",
        "done",
    ]


def _health_script(version: str, mode: str, policy: Optional[str],
                   mirror: Optional[Mapping[str, Optional[bytes]]] = None) -> List[str]:
    """Exit EXIT_HEALTHY when the distro already has this version, mode,
    policy and org policy and Claude Code's drop-in; otherwise fall through
    to install."""
    import json
    q = shlex.quote
    p = LINUX_PREFIX
    want = _policy_digest(policy if mode == "enforce" else None)
    mirror_ok = (f"   && [ \"$(cat {_MIRROR_STAMP} 2>/dev/null)\" = {q(_mirror_digest(mirror))} ] \\"
                 if mirror is not None else None)
    return [
        f"v=$({p}/bin/prismor --version 2>/dev/null | sed 's/^prismor //')",
        "d=-; [ -f /etc/prismor/policy.yaml ] && d=$(sha256sum /etc/prismor/policy.yaml | cut -d' ' -f1)",
        f"if [ \"$v\" = {q(version)} ] && [ \"$d\" = {q(want)} ] \\",
        f"   && grep -q {q(json.dumps({'mode': mode})[1:-1])} /etc/prismor/system.json 2>/dev/null \\",
        *([mirror_ok] if mirror_ok else []),
        "   && grep -q hook-dispatch /etc/claude-code/managed-settings.d/50-prismor.json 2>/dev/null; then",
        *("  " + line for line in _hook_report()),
        f"  exit {EXIT_HEALTHY}",
        "fi",
    ]


def _bundle_install(bundle_sha: str) -> List[str]:
    """Unpack the staged runtime as /opt/prismor, swapped in whole so a
    failed unpack leaves the old install working."""
    q = shlex.quote
    p = LINUX_PREFIX
    return [
        f"  if [ \"$(uname -m)\" = {BUNDLE_ARCH} ] && [ -f {_STAGED} ] \\",
        f"     && echo {q(bundle_sha + '  ' + _STAGED)} | sha256sum -c - >/dev/null 2>&1; then",
        f"    rm -rf {p}.new {p}.old && mkdir -p {p}.new",
        f"    tar -xzf {_STAGED} -C {p}.new --no-same-owner",
        f"    rm -f {_STAGED}",
        f"    if [ -e {p} ]; then mv {p} {p}.old; fi",
        f"    mv {p}.new {p} && rm -rf {p}.old",
        "    staged=1",
        "  fi",
        f"  rm -f {_STAGED}",
    ]


def _provision_script(version: str, mode: str, policy: Optional[str], *, check_only: bool = False,
                      mirror: Optional[Mapping[str, Optional[bytes]]] = None,
                      bundle_sha: Optional[str] = None) -> str:
    """POSIX sh run as root inside the distro. The Windows install's
    policy.yaml is copied verbatim, so the rule selection and any `prismor
    allow` exceptions match on both sides, and so is the org policy the
    Windows sync pulled. Exits EXIT_HEALTHY with nothing to do,
    EXIT_NO_PYTHON when neither the bundle nor python3 + venv can install,
    0 after an install. Prints ``unhooked <agent>`` for each agent whose
    machine-wide hook file does not route to Prismor."""
    import base64
    q = shlex.quote
    p = LINUX_PREFIX
    lines = ["set -e", "umask 022", *_health_script(version, mode, policy, mirror)]
    if check_only:
        return "\n".join(lines + [
            f"[ \"$v\" = {q(version)} ] && exit {EXIT_SAME_VERSION}",
            f"[ \"$(uname -m)\" = {BUNDLE_ARCH} ] || exit {EXIT_FOREIGN_ARCH}",
            "exit 1"]) + "\n"
    lines += [
        f"if [ \"$v\" != {q(version)} ]; then",
        "  staged=",
        *(_bundle_install(bundle_sha) if bundle_sha else []),
        "  if [ -z \"$staged\" ]; then",
        f"    command -v python3 >/dev/null 2>&1 || exit {EXIT_NO_PYTHON}",
        f"    [ -x {p}/bin/pip ] || python3 -m venv {p} >/dev/null 2>&1 || exit {EXIT_NO_PYTHON}",
        f"    PRISMOR_NO_UPDATE_CHECK=1 {p}/bin/pip install --disable-pip-version-check -q {q('prismor==' + version)}",
        "  fi",
        "fi",
        f"PRISMOR_NO_UPDATE_CHECK=1 {p}/bin/prismor setup --system --mode {q(mode)} </dev/null >/dev/null",
    ]

    def _put(name: str, data: bytes) -> List[str]:
        b64 = base64.b64encode(data).decode("ascii")
        return [f"printf %s {b64} | base64 -d > /etc/prismor/{name}.tmp",
                f"chmod 0644 /etc/prismor/{name}.tmp",
                f"mv -f /etc/prismor/{name}.tmp /etc/prismor/{name}"]

    if mode == "enforce" and policy is not None:
        lines += _put("policy.yaml", policy.encode("utf-8"))
    if mirror is not None:
        for name, data in sorted(mirror.items()):
            lines += _put(name, data) if data is not None else [f"rm -f /etc/prismor/{name}"]
        lines += [f"printf %s {q(_mirror_digest(mirror))} > {_MIRROR_STAMP}"]
    lines += _hook_report()
    return "\n".join(lines) + "\n"


def _in_distro(distro: str, script: str, run: Runner, timeout: float) -> Any:
    argv = ["wsl.exe", "-d", distro, "-u", "root", "--exec", "sh", "-s"]
    return run(argv, timeout=timeout, input=script.encode("utf-8"))


def _stage_bundle(distro: str, bundle: bytes, run: Runner, timeout: float) -> bool:
    """Copy the runtime into the distro over stdin: it needs no network and
    no /mnt/c automount. The install script checks its sha256 before use."""
    argv = ["wsl.exe", "-d", distro, "-u", "root", "--exec", "sh", "-c", _STAGE_CMD]
    proc = run(argv, timeout=timeout, input=bundle)
    return getattr(proc, "returncode", 1) == 0


def _unhooked(proc: Any) -> List[str]:
    return [line.split(None, 1)[1].strip() for line in _decode(getattr(proc, "stdout", b"")).splitlines()
            if line.startswith("unhooked ") and len(line.split()) == 2]


def provision(distro: str, *, version: str, mode: str, policy: Optional[str] = None,
              run: Runner = _default_run, timeout: float = 600, check_only: bool = False,
              mirror: Optional[Mapping[str, Optional[bytes]]] = None,
              bundle: Optional[bytes] = None) -> Dict[str, Any]:
    """Check, and unless ``check_only`` install or repair, one distro.
    ``bundle`` is the packaged Linux runtime; it is copied in only when the
    distro's version is out of date and its CPU can run it."""
    def _run(script: str, limit: float) -> Any:
        return _in_distro(distro, script, run, limit)

    bundle_sha = None
    try:
        if bundle is not None and not check_only:
            code = getattr(_run(_provision_script(version, mode, policy, check_only=True,
                                                  mirror=mirror), 60), "returncode", 1)
            if code == 1 and _stage_bundle(distro, bundle, run, timeout):
                bundle_sha = _sha256(bundle)
        script = _provision_script(version, mode, policy, check_only=check_only,
                                   mirror=mirror, bundle_sha=bundle_sha)
        proc = _run(script, 60 if check_only else timeout)
    except subprocess.TimeoutExpired:
        return {"distro": distro, "status": "timeout"}
    except OSError as exc:
        return {"distro": distro, "status": "error", "detail": str(exc)[:200]}
    code = getattr(proc, "returncode", 1)
    res: Dict[str, Any]
    if code == EXIT_HEALTHY:
        res = {"distro": distro, "status": "healthy"}
    elif check_only:
        return {"distro": distro, "status": "needs_install"}
    elif code == 0:
        res = {"distro": distro, "status": "installed"}
        if bundle_sha:
            res["via"] = "bundle"
    elif code == EXIT_NO_PYTHON:
        return {"distro": distro, "status": "no_python",
                "detail": "install python3 and python3-venv in the distro"
                          + ("" if bundle is not None else ", or deploy the Windows package with its WSL runtime")}
    else:
        tail = _decode(getattr(proc, "stderr", b"")).strip().splitlines()[-1:] or [""]
        return {"distro": distro, "status": "error", "detail": tail[0][:200]}
    unhooked = _unhooked(proc)
    if unhooked:
        res["unhooked"] = unhooked
    return res


def provision_all(*, system_dir: Path, marker: Dict[str, Any], state_path: Path,
                  run: Runner = _default_run, now: Optional[float] = None,
                  force: bool = False, bundle: Optional[Path] = None,
                  revoked: Optional[bool] = None) -> Optional[Dict[str, Any]]:
    """One pass over the signed-in user's running WSL2 distros. Returns None
    when skipped (WSL coverage off, or the pass is not due unless ``force``)."""
    import json
    import time
    if marker.get("wsl") is False:
        return None
    now = time.time() if now is None else now
    try:
        state = json.loads(state_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    if not force and now - float(state.get("checked_at", 0)) < INTERVAL_SECONDS:
        return None
    from prismor.runtime import __version__
    mode = str(marker.get("mode") or "observe")
    try:
        policy = (system_dir / "policy.yaml").read_text(encoding="utf-8") if mode == "enforce" else None
    except OSError:
        policy = None
    if revoked is None:
        try:
            from prismor.runtime.enterprise import identity
            revoked = identity.policy_revoked()
        except Exception:
            revoked = False
    mirror = mirror_files(system_dir, revoked=bool(revoked))
    bundle_bytes: Optional[bytes] = None
    retry: Dict[str, Any] = state.get("retry") or {}
    distros = running_distros(run)
    results: List[Dict[str, Any]] = []
    installed_one = False
    for d in eligible(distros):
        r = retry.get(d.name) or {}
        due = force or now >= float(r.get("next", 0))
        check_only = installed_one or not due
        if bundle is not None and bundle_bytes is None and not check_only:
            try:
                bundle_bytes = bundle.read_bytes()
            except OSError:
                bundle = None
        res = provision(d.name, version=__version__, mode=mode, policy=policy, run=run,
                        check_only=check_only, mirror=mirror, bundle=bundle_bytes)
        if res["status"] == "needs_install":
            res["detail"] = "waiting for retry" if not due else "next pass (one install per pass)"
        elif res["status"] in ("installed", "healthy"):
            retry.pop(d.name, None)
            installed_one = installed_one or res["status"] == "installed"
        else:
            installed_one = True  # an attempt was made this pass
            n = int(r.get("failures", 0)) + 1
            retry[d.name] = {"failures": n,
                             "next": now + min(INTERVAL_SECONDS * 2 ** (n - 1), MAX_BACKOFF_SECONDS)}
        results.append(res)
    targets = {d.name for d in eligible(distros)}
    results += [{"distro": d.name, "status": "skipped",
                 "detail": "WSL1" if d.version == 1 else ("container engine" if is_excluded(d.name)
                                                          else "unknown WSL version")}
                for d in distros if d.name not in targets]
    report = {"checked_at": now, "version": __version__, "mode": mode, "distros": results,
              "retry": retry}
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except OSError:
        pass
    return report


# ── Claude Code's wslInheritsWindowsSettings ──────────────────────────────────

def claude_inherits_windows(system_root: Optional[Path] = None) -> bool:
    """True when an admin source on this Windows machine sets Claude Code's
    ``wslInheritsWindowsSettings``. Claude Code in WSL then reads the Windows
    policy chain instead of the distro's /etc/claude-code, so the Linux
    drop-in installed here is ignored and the Windows hook command (a
    Windows path, run by ``sh -c`` in WSL) cannot start. Prismor does not set
    the key itself for that reason; this reports it when an org has."""
    import json
    docs: List[str] = []
    try:
        import winreg  # type: ignore[import-not-found]
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\ClaudeCode") as k:
            docs.append(str(winreg.QueryValueEx(k, "Settings")[0]))
    except Exception:
        pass
    if system_root is None:
        from prismor.runtime import system_install
        system_root = system_install.PROGRAM_FILES
    if system_root is not None:
        base = Path(system_root) / "ClaudeCode"
        files = [base / "managed-settings.json"]
        try:
            files += sorted((base / "managed-settings.d").glob("*.json"))
        except OSError:
            pass
        for f in files:
            try:
                docs.append(f.read_text(encoding="utf-8-sig"))
            except OSError:
                pass
    for doc in docs:
        try:
            v = json.loads(doc).get("wslInheritsWindowsSettings")
        except (ValueError, AttributeError):
            continue
        if v is True or (isinstance(v, str) and v.lower() == "true"):
            return True
    return False


# ── The per-user scheduled task ───────────────────────────────────────────────

USER_TASK = "Prismor WSL Sync"


def install_user_task(python: str) -> str:
    """A task for BUILTIN\\Users (S-1-5-32-545) that runs `prismor wsl-sync`
    in the signed-in user's session at logon and every 10 minutes. Users run
    it but can't change it: an admin registered it, under Program Files."""
    args = subprocess.list2cmdline(["-m", "prismor.runtime.cli", "wsl-sync", "--quiet"])
    ps = "; ".join([
        f"$a = New-ScheduledTaskAction -Execute {_ps_quote(python)} -Argument {_ps_quote(args)}",
        "$t1 = New-ScheduledTaskTrigger -AtLogOn",
        "$t2 = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 10)",
        "$p = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited",
        "$s = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries "
        "-ExecutionTimeLimit (New-TimeSpan -Minutes 30) -MultipleInstances IgnoreNew",
        f"Register-ScheduledTask -TaskName {_ps_quote(USER_TASK)} -Action $a -Trigger $t1,$t2 "
        "-Principal $p -Settings $s -Force | Out-Null",
    ])
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps],
                   check=True, capture_output=True)
    return f"scheduled task '{USER_TASK}' (signed-in user, every 10 minutes)"


def remove_user_task() -> None:
    subprocess.run(["schtasks", "/Delete", "/TN", USER_TASK, "/F"], capture_output=True)


def _ps_quote(text: str) -> str:
    return "'" + text.replace("'", "''") + "'"
