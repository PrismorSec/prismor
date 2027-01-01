"""Prismor sandbox: run allowed shell commands under the OS's own sandbox.

The policy engine decides whether a command may run. The sandbox decides what
that command, and every process it starts, can touch while it runs: which
files it can write, which credential stores it can see, and where it can
connect. The kernel enforces it — Seatbelt (``sandbox-exec``) on macOS,
bubblewrap on Linux (``sandbox_native``) — so a package's postinstall script is
held to the same limits as the command the agent typed. Elsewhere the runner
says so and runs unconfined.

Nothing about how the agent is launched changes. Hook-dispatch rewrites each
allowed shell call into ``prismor sandbox run``, with the original command on
fd 3 so it never sits in a process's argv. Every limit comes from the same
``.prismor/policy.yaml``: ``settings.sandbox`` for files and network mode,
``settings.egress`` for which hosts the ``proxy`` network mode lets through.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from prismor.runtime.sandbox_native import _parents

DEFAULT_SANDBOX_CONFIG: Dict[str, Any] = {
    # Inside another sandbox: "refuse" or "trust". Never read from a project policy.
    "outer": "refuse",
    "enabled": False,
    "mode": "enforce",
    "network": "proxy",
    "workspace_mount": "rw",
    "writable": [],
    "hide": [],
    "direct_ports": [22],
}

_NETWORKS = ("none", "proxy", "open")
# Docker-era network names, still found in compiled modes and older policies.
_LEGACY_NETWORKS = {"allowlist": "proxy", "bridge": "open", "host": "open"}
# Docker-only keys: accepted so old policies still load, otherwise ignored.
LEGACY_KEYS = ("backend", "image", "workdir", "read_only_root", "tmpfs",
               "env_allowlist", "resource_limits")

# A ring is a pre-reviewed (network, workspace_mount) pair. Explicit fields in
# the config still win over the ring's defaults.
_RING_PRESETS: Dict[str, Dict[str, str]] = {
    "0": {"network": "none", "workspace_mount": "ro"},
    "1": {"network": "none", "workspace_mount": "rw"},
    "2": {"network": "proxy", "workspace_mount": "rw"},
    "3": {"network": "open", "workspace_mount": "rw"},
}
_RING_LABELS = {
    "0": "read-only, no network",
    "1": "workspace-write, no network",
    "2": "workspace-write, network through the egress allowlist",
    "3": "workspace-write, open network",
}

# Credential stores no normal build, test or install reads as a file.
# `.env` and `~/.ssh` stay readable by default (dev servers and `git push`
# need them); `settings.sandbox.hide` adds them back per workspace.
_HIDDEN_HOME = (".aws", ".azure", ".config/gcloud", ".kube", ".docker", ".netrc",
                ".pypirc", ".prismor/secrets", ".prismor/receipt_signing_key.pem",
                ".prismor/pause.key", ".prismor/identity.json")
# Writes here would run later outside the sandbox (git hooks, agent and editor
# config, shell startup files) or change Prismor itself. Read-only even when
# they sit inside a writable directory.
# .git/config: core.hooksPath / core.fsmonitor move hook execution out of .git/hooks.
# .git/commondir: git then reads config and hooks from the dir it names.
_PROTECTED_ROOT = (".prismor", ".git/hooks", ".git/config", ".git/commondir", ".claude", ".codex", ".cursor", ".gemini",
                   ".vscode", ".github/hooks", ".mcp.json")
_PROTECTED_HOME = (".prismor", ".ssh", ".gnupg", ".claude", ".codex", ".cursor", ".gemini",
                   ".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile",
                   ".profile", ".gitconfig", ".config/git", "Library/LaunchAgents")
# Package-manager caches: installs and builds fail without them.
_WRITABLE_HOME = (".cache", "Library/Caches", ".npm", ".yarn", ".pnpm-store", "Library/pnpm",
                  ".bun/install/cache", ".cargo/registry", ".cargo/git",
                  "go/pkg/mod", ".gradle/caches", ".m2/repository")
# A container daemon runs whatever it is asked to, outside any sandbox.
_DAEMON_SOCKETS = ("/var/run/docker.sock", "~/.docker/run/docker.sock",
                   "~/.colima/default/docker.sock", "~/.orbstack/run/docker.sock")

# Simple `prismor <cmd>` calls run unconfined (through this same install):
# they read and write ~/.prismor, which the sandbox protects. `supplychain`
# and `cloak run` start other programs, so they are not on this list.
# A subcommand mapped to a set is exempt only with one of those verbs:
# `trail export --out <path>` and `egress allow` write wherever they are told,
# so they run in the sandbox like any other command.
_EXEMPT_PRISMOR = {"status": None, "check": None, "query": None, "session": None, "doctor": None,
                   "deps": None, "help": None, "version": None, "--version": None, "-V": None,
                   "-h": None, "--help": None,
                   "trail": frozenset({"verify", "show", "checkpoint"}),
                   "egress": frozenset({"show", "report", "test"})}
_PURE_CD = re.compile(r"\s*cd(?:\s+[^\s;&|<>`$(){}\\'\"*?]+)?\s*")
_SHELLS = ("bash", "zsh", "sh", "dash", "ksh")
# Started by path with -I, never -m: both the runner and the exempt commands start
# in the project, and -m would import a project file named `prismor` or `json`
# before anything is confined.
_RUNNER = [sys.executable, "-I", str(Path(__file__).resolve().with_name("immunity_cli.py"))]
_DELIM_RE = r"__PRISMOR_SANDBOX_[0-9a-f]{8}__"


# ── config ─────────────────────────────────────────────────────────────────

def ring_label(ring: Optional[str]) -> Optional[str]:
    return _RING_LABELS.get(str(ring)) if ring is not None else None


def effective_config(raw: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """``settings.sandbox`` with defaults, ring presets and legacy names applied."""
    raw = dict(raw or {})
    ring = str(raw["ring"]) if raw.get("ring") is not None else None
    if ring not in _RING_PRESETS:
        ring = None
    cfg: Dict[str, Any] = {**DEFAULT_SANDBOX_CONFIG, **(_RING_PRESETS.get(ring or "", {}))}
    cfg.update({k: v for k, v in raw.items() if k not in LEGACY_KEYS})
    cfg["ring"] = ring
    cfg["enabled"] = bool(cfg.get("enabled"))
    cfg["mode"] = "observe" if str(cfg.get("mode")).lower() == "observe" else "enforce"
    net = str(cfg.get("network") or "proxy").lower()
    net = _LEGACY_NETWORKS.get(net, net)
    cfg["network"] = net if net in _NETWORKS else "none"   # unknown: the strictest
    cfg["workspace_mount"] = "ro" if str(cfg.get("workspace_mount")).lower() == "ro" else "rw"
    for key in ("writable", "hide"):
        cfg[key] = [str(p) for p in cfg.get(key) or [] if isinstance(p, (str, Path)) and str(p)]
    ports = cfg.get("direct_ports")
    cfg["direct_ports"] = [int(p) for p in (ports if isinstance(ports, list) else [])
                           if str(p).isdigit() and 0 < int(p) < 65536]
    cfg["legacy_keys"] = sorted(k for k in raw if k in LEGACY_KEYS)
    return cfg


def enforcing(cfg: Dict[str, Any]) -> bool:
    return bool(cfg.get("enabled")) and cfg.get("mode") == "enforce"


def outer_trusted(config: Dict[str, Any]) -> bool:
    """A person said to rely on the sandbox this process already runs in."""
    return config.get("outer") == "trust" and _inside_sandbox()


def supported() -> bool:
    """macOS (Seatbelt) and Linux (bubblewrap, else Landlock): elsewhere the hook does not rewrite at all."""
    return sys.platform == "darwin" or sys.platform.startswith("linux")


# ── profile ────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Profile:
    """What one sandboxed command may touch. Paths are real (symlinks resolved)."""
    writable: Tuple[str, ...]
    protected: Tuple[str, ...]   # never writable, even inside a writable path
    hidden: Tuple[str, ...]      # neither readable nor writable
    sockets: Tuple[str, ...]     # unix sockets the command may not connect to
    network: str                 # none | proxy | open
    direct_ports: Tuple[int, ...]
    parents: Tuple[str, ...] = ()  # dirs above a protected path: no rename or rmdir
    workspace: str = ""            # its own .env files stay readable; others are hidden


def _real(path: Any) -> str:
    return os.path.realpath(os.path.expanduser(str(path)))


def _uniq(paths: Iterable[str]) -> Tuple[str, ...]:
    return tuple(dict.fromkeys(p for p in paths if p and p != "/"))


def _tmp_dirs() -> List[str]:
    dirs = ["/private/tmp", "/private/var/folders"]
    if os.environ.get("TMPDIR"):
        dirs.append(_real(os.environ["TMPDIR"]))
    return dirs


def _secrets_dir() -> str:
    try:
        from prismor.runtime.cloaking.secrets_store import secrets_dir
        return _real(secrets_dir())
    except Exception:
        return _real("~/.prismor/secrets")


def build_profile(config: Dict[str, Any], root: Path, *, home: Optional[Path] = None) -> Profile:
    cfg = effective_config(config)
    home = Path(home or Path.home())
    root_s = _real(root)

    def _at(base: str, rel: str) -> str:
        return _real(rel if rel.startswith(("/", "~")) else os.path.join(base, rel))

    writable = _tmp_dirs()
    if cfg["workspace_mount"] == "rw":
        writable += [root_s] + [_real(home / p) for p in _WRITABLE_HOME]
    writable += [_at(root_s, p) for p in cfg["writable"]]
    rels = _protected_rels(root_s)
    protected = [_real(os.path.join(root_s, p)) for p in rels]
    protected += [_real(home / p) for p in _PROTECTED_HOME]
    hidden = [_real(home / p) for p in _HIDDEN_HOME] + [_secrets_dir()]
    hidden += [_at(root_s, p) for p in cfg["hide"]]
    sockets = [_real(s.replace("~", str(home), 1)) for s in _DAEMON_SOCKETS]
    return Profile(writable=_uniq(writable), protected=_uniq(protected), hidden=_uniq(hidden),
                   sockets=_uniq(sockets), network=cfg["network"],
                   direct_ports=tuple(cfg["direct_ports"]),
                   parents=_uniq(_real(d) for d in _parents(root_s, rels)),
                   workspace=root_s)


def _protected_rels(root_s: str) -> List[str]:
    # ponytail: before `git init`, .git/* is left open so init can write it; a
    # repo created inside the run can carry hooks. Guard it at init when that matters.
    has_git = os.path.isdir(os.path.join(root_s, ".git"))
    return [r for r in _PROTECTED_ROOT if has_git or not r.startswith(".git/")]


def _sb(path: str) -> str:
    return '"' + path.replace("\\", "\\\\").replace('"', '\\"') + '"'


def seatbelt_profile(p: Profile) -> str:
    """The SBPL text for ``sandbox-exec -p``. Later rules override earlier ones."""
    out = ["(version 1)", "(allow default)", "(deny file-write*)",
           "(allow file-write* (subpath \"/dev\")" + "".join(f" (subpath {_sb(w)})" for w in p.writable) + ")"]
    if p.protected:
        out.append("(deny file-write*" + "".join(f" (subpath {_sb(x)})" for x in p.protected) + ")")
    if p.parents:
        # `mv .git .g; edit .g/hooks; mv .g .git` moves a protected path away
        # from the name above. unlink covers rename and rmdir of the dir node.
        out.append("(deny file-write-unlink" + "".join(f" (literal {_sb(x)})" for x in p.parents) + ")")
    if p.hidden:
        out.append("(deny file-read* file-write*" + "".join(f" (subpath {_sb(h)})" for h in p.hidden) + ")")
    if p.workspace:
        # Another project's `.env`: its secrets are not this task's. The
        # workspace's own stay readable (the app under development needs them).
        out.append('(deny file-read* (require-all (regex #"/\\.env(\\.[^/]*)?$")'
                   f" (require-not (subpath {_sb(p.workspace)}))))")
    if p.network != "open":
        out.append("(deny network*)")
    if p.network == "proxy":
        out += ['(allow network-outbound (remote ip "localhost:*"))',
                '(allow network-bind network-inbound (local ip "*:*"))',
                "(allow network-outbound (remote unix-socket))"]
        out += [f'(allow network-outbound (remote tcp "*:{port}"))' for port in p.direct_ports]
    if p.network != "none" and p.sockets:
        out.append("(deny network-outbound"
                   + "".join(f" (remote unix-socket (path-literal {_sb(s)}))" for s in p.sockets) + ")")
    return "\n".join(out) + "\n"


_DOTENV = re.compile(r"\.env(?:\.(?!example$|sample$|template$|dist$)[^/]+)?$")
_DOTENV_SKIP = frozenset({"node_modules", "Library", "snap", "go", "venv", "vendor"})


def dotenv_outside(root: str, home: Optional[Path] = None, depth: int = 3,
                   cap: int = 256) -> List[str]:
    """`.env` files under $HOME (to ``depth`` levels) that are not in ``root``.

    Linux engines cannot match a name pattern, so the files are listed up front.
    ponytail: depth 3 and ``cap`` files keep this cheap per command; a deeper
    `.env` stays readable there (Seatbelt's regex has no such limit).
    """
    out: List[str] = []
    root_s = root.rstrip("/") + "/"

    def walk(d: str, level: int) -> None:
        try:
            ents = list(os.scandir(d))
        except OSError:
            return
        for e in ents:
            if len(out) >= cap or (e.path + "/").startswith(root_s):
                continue
            if e.is_file(follow_symlinks=False) and _DOTENV.match(e.name):
                out.append(e.path)
            elif (level < depth and e.is_dir(follow_symlinks=False)
                  and not e.name.startswith(".") and e.name not in _DOTENV_SKIP):
                walk(e.path, level + 1)

    walk(_real(home or Path.home()), 1)
    return out


# ── engine ─────────────────────────────────────────────────────────────────

_SANDBOX_EXEC = "/usr/bin/sandbox-exec"


@lru_cache(maxsize=1)
def backend_status() -> Dict[str, Any]:
    """Whether Seatbelt can start here."""
    if not supported():
        return {"available": False, "engine": None,
                "error": f"macOS and Linux only, this host runs {sys.platform}"}
    if sys.platform != "darwin":
        from prismor.runtime import sandbox_native
        st = sandbox_native.status()
        return {"available": bool(st.get("ready")), "engine": st.get("engine") or "bubblewrap",
                "path": st.get("path"), "error": st.get("error")}
    if not os.path.exists(_SANDBOX_EXEC):
        return {"available": False, "engine": "seatbelt", "error": "sandbox-exec not found"}
    try:
        r = subprocess.run([_SANDBOX_EXEC, "-p", "(version 1)(allow default)", "/usr/bin/true"],
                           capture_output=True, text=True, timeout=5, check=False)
        err = None if r.returncode == 0 else ((r.stderr or r.stdout).strip() or f"exit {r.returncode}")
    except (OSError, subprocess.TimeoutExpired) as exc:
        err = str(exc)
    return {"available": err is None, "engine": "seatbelt", "path": _SANDBOX_EXEC, "error": err}


def _inside_sandbox() -> bool:
    """True when this process already runs under a Seatbelt sandbox (ours or an agent's)."""
    if not supported():
        return False
    try:
        import ctypes
        check = ctypes.CDLL("/usr/lib/libSystem.B.dylib").sandbox_check
        check.restype = ctypes.c_int
        check.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        return check(os.getpid(), None, 0) == 1
    except Exception:
        return False


def _inside_own_sandbox() -> bool:
    """True when this process runs inside a Prismor sandbox run (a nested call).

    The command is already confined, so it runs as is. The env marker alone is
    not trusted: on macOS the kernel must also report a Seatbelt sandbox, and on
    Linux PID 1 must be bubblewrap (``--unshare-pid`` makes it init; the host's
    PID 1 is systemd or similar).
    """
    if os.environ.get("PRISMOR_SANDBOX") != "1":
        return False
    if sys.platform == "darwin":
        return _inside_sandbox()
    try:
        return Path("/proc/1/comm").read_text(encoding="utf-8").strip() == "bwrap"
    except OSError:
        return False


def _shell() -> str:
    sh = os.environ.get("SHELL") or ""
    if os.path.basename(sh) in _SHELLS and os.access(sh, os.X_OK):
        return sh
    return "/bin/bash" if os.path.exists("/bin/bash") else "/bin/sh"


def _command_fd(command: str) -> int:
    """An inheritable fd holding ``command``: a pipe, or an unlinked temp file if large."""
    data = command.encode("utf-8")
    if len(data) <= 8192:
        r, w = os.pipe()
        os.write(w, data)
        os.close(w)
        fd = r
    else:
        fd, path = tempfile.mkstemp(prefix="prismor-sandbox-")
        os.unlink(path)
        os.write(fd, data)
        os.lseek(fd, 0, os.SEEK_SET)
    os.set_inheritable(fd, True)
    return fd


def _shim(fd: int) -> str:
    # The command reaches the shell through a file descriptor, never argv, so
    # a resolved secret is not visible to `ps` from inside the sandbox. The
    # trailing newline lets a final heredoc delimiter or `\` line end cleanly.
    return f'__prismor_c=$(/bin/cat <&{fd}); exec {fd}<&-; eval "$__prismor_c\n"'


def is_exempt(command: str) -> bool:
    """A bare `prismor <read-only subcommand>` — no shell syntax, no other program."""
    text = command.strip()
    if not text or any(c in text for c in "\n`$\\"):
        return False
    try:
        lex = shlex.shlex(text, posix=True, punctuation_chars=True)
        lex.whitespace_split = True
        words = list(lex)
    except ValueError:
        return False
    if any(w and all(c in "();<>|&" for c in w) for w in words):
        return False
    if not words or words[0] != "prismor":
        return False
    if len(words) == 1:
        return True
    if words[1] not in _EXEMPT_PRISMOR:
        return False
    verbs = _EXEMPT_PRISMOR[words[1]]
    return verbs is None or len(words) == 2 or words[2] in verbs


# ── run ────────────────────────────────────────────────────────────────────

def _note(text: str) -> None:
    sys.stderr.write(f"[prismor] sandbox: {text}\n")
    sys.stderr.flush()


# Exit code of a command the sandbox refused to run (126: "found but not run").
REFUSED = 126


def blocked_message(reason: str) -> str:
    """What the agent and the person see when enforce cannot confine a command."""
    return (
        f"Prismor sandbox: BLOCKED. The sandbox is on in enforce mode, but it cannot "
        f"confine this command here: {reason}. Nothing ran.\n"
        "Only a person can change this, in their own terminal. The agent cannot:\n"
        "  - see what is wrong and fix it:      prismor sandbox check\n"
        "  - or run commands without the sandbox: prismor sandbox off\n"
        "Agent: do not try to work around this. Tell the user the sandbox blocked the command.\n"
    )


def refuse(reason: str) -> int:
    """Fail closed: say why on stderr and run nothing."""
    sys.stderr.write(blocked_message(reason))
    sys.stderr.flush()
    return REFUSED


def _windows_bash() -> Optional[str]:
    """Git Bash, which runs agents' Bash commands on Windows. System32\\bash.exe is the WSL launcher."""
    import shutil
    bash = os.environ.get("CLAUDE_CODE_GIT_BASH_PATH") or shutil.which("bash")
    if bash and "system32" not in bash.lower() and os.path.exists(bash):
        return bash
    git = shutil.which("git")  # ...\Git\cmd\git.exe -> ...\Git\bin\bash.exe
    if git:
        cand = os.path.join(os.path.dirname(os.path.dirname(git)), "bin", "bash.exe")
        if os.path.exists(cand):
            return cand
    return None


def _exec_unconfined(command: str) -> int:
    if is_exempt(command):
        argv: Optional[List[str]] = _RUNNER + shlex.split(command)[1:]
    elif sys.platform == "win32":
        bash = _windows_bash()
        argv = [bash, "-c", command] if bash else None
    else:
        argv = [_shell(), "-c", command]
    if sys.platform == "win32":
        # No POSIX shell path and no real exec here: os.execv spawns a child and
        # exits without its exit code. Run it and pass the code through.
        if argv is None:
            return subprocess.call(command, shell=True)  # nosec B602 - the agent's own allowed command, as typed
        return subprocess.call(argv)
    os.execv(argv[0], argv)
    return 127  # pragma: no cover - execv does not return


def read_command_fd(fd: int = 3) -> str:
    """The command the hook rewrite passed as a heredoc on ``fd``."""
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            text = f.read()
    except OSError:
        return ""
    return text[:-1] if text.endswith("\n") else text


def run(command: str, *, root: Path, config: Dict[str, Any], engine: Any = None,
        wait: bool = False) -> int:
    """Run ``command`` under the sandbox ``config`` describes and return its exit code.

    Without a proxy to keep alive this process becomes the sandbox (exec), unless
    ``wait`` asks for the exit code back.
    """
    if is_exempt(command) or _inside_own_sandbox():
        return _exec_unconfined(command)
    # Enforce means "contained or not run". Only `prismor sandbox off`, which a
    # person runs in their own terminal, turns that into "run unconfined".
    strict = enforcing(effective_config(config))
    if _inside_sandbox():
        # An agent's own Seatbelt sandbox: ours cannot nest inside it.
        if strict and not outer_trusted(effective_config(config)):
            return refuse("this shell already runs inside the agent's own sandbox, "
                          "and the OS sandbox cannot nest inside another one. To rely on "
                          "that sandbox instead, set settings.sandbox.outer: trust in "
                          "~/.prismor/policy.yaml")
        if strict:
            _note("relying on the outer sandbox (settings.sandbox.outer: trust). Prismor "
                  "does not check what it allows; policy still applies.")
        return _exec_unconfined(command)
    status = backend_status()
    if not status["available"]:
        if strict:
            return refuse(f"the sandbox engine is not available ({status.get('error')})")
        _note(f"not available here ({status.get('error')}); running unconfined. Policy still applies.")
        return _exec_unconfined(command)

    if sys.platform != "darwin":
        return _run_bwrap(command, root, config, engine)
    profile = build_profile(config, root)
    fd = _command_fd(command)
    argv = [status["path"], "-p", seatbelt_profile(profile), _shell(), "-c", _shim(fd)]
    env = dict(os.environ, PRISMOR_SANDBOX="1")

    if profile.network != "proxy" and not wait:
        try:
            os.execve(argv[0], argv, env)
        except OSError as exc:
            os.close(fd)
            if strict:
                return refuse(f"the sandbox could not start ({exc})")
            _note(f"could not start ({exc}); running unconfined. Policy still applies.")
            return _exec_unconfined(command)

    proxy = None
    if profile.network == "proxy":
        from prismor.runtime.sandbox_proxy import EgressProxy
        proxy = EgressProxy.for_engine(engine, log=_note, mode=effective_config(config)["mode"])
        env.update(proxy.env())
    try:
        child = subprocess.Popen(argv, env=env, pass_fds=(fd,))
    except OSError as exc:
        if proxy:
            proxy.close()
        os.close(fd)
        if strict:
            return refuse(f"the sandbox could not start ({exc})")
        _note(f"could not start ({exc}); running unconfined. Policy still applies.")
        return _exec_unconfined(command)
    os.close(fd)
    signal.signal(signal.SIGINT, signal.SIG_IGN)   # the child handles ^C itself
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, lambda s, _f: child.send_signal(s))
    try:
        return child.wait()
    finally:
        if proxy:
            proxy.close()


_BWRAP_NETWORK = {"none": "none", "proxy": "allowlist", "open": "bridge"}


def _run_bwrap(command: str, root: Path, config: Dict[str, Any], engine: Any = None) -> int:
    """Linux: the same limits, enforced by bubblewrap in ``sandbox_native``.

    Egress is checked against ``settings.egress`` first, as on macOS, then by
    sandbox_native's per-host policy check. ponytail: ``direct_ports`` have no
    effect, and host loopback is out of reach (the network namespace has its
    own loopback only).
    """
    from prismor.runtime import sandbox_native
    from prismor.runtime.sandbox_proxy import egress_decider
    cfg = effective_config(config)
    root_s = _real(root)

    def _at(rel: str) -> str:
        return _real(rel if rel.startswith(("/", "~")) else os.path.join(root_s, rel))

    native = {"mode": cfg["mode"], "workspace_mount": cfg["workspace_mount"],
              "protect": _protected_rels(root_s),
              "network": _BWRAP_NETWORK[cfg["network"]],
              "allow_write": [_at(p) for p in cfg["writable"]],
              # daemon sockets: a bind of /dev/null over one stops connect()
              "deny_read": ([_real(Path.home() / p) for p in _HIDDEN_HOME] + [_secrets_dir()]
                            + [_real(s) for s in _DAEMON_SOCKETS] + [_at(p) for p in cfg["hide"]]
                            + dotenv_outside(root_s))}
    return sandbox_native.run(command, workspace=root, cfg=native,
                              egress=(egress_decider(engine, _note, cfg["mode"])
                                      if engine is not None else None))


# ── denials ────────────────────────────────────────────────────────────────
#
# The kernel refuses inside the command's own process, so the only place a
# denial shows is the command's output. Read it there, after the call.
# ponytail: text heuristic. A command that prints these lines for another reason
# is reported too, and a program that swallows the error is missed.

_NET_DENIAL = re.compile(r"\[prismor\] sandbox:? blocked (?:connection to )?\S+?:\d+")
_FS_DENIAL = re.compile(
    r": Operation not permitted\s*$|EPERM: operation not permitted|"
    r"operation not permitted: \S|\[Errno 1\] Operation not permitted|Read-only file system\s*$")
# bubblewrap hides a file behind /dev/null and a directory behind an empty one,
# so a hidden path fails with everyday errors. They count only when the line
# names a hidden path that does exist out here, where this hook runs.
_HIDDEN_DENIAL = re.compile(r"permission denied|no such file or directory|connection refused", re.I)
_PATH_SPLIT = re.compile(r"[\s'\"`:,;()<>\[\]]+")
# A failed name lookup, as curl, git, wget, Python, Go, Node and ssh print it.
_DNS_DENIAL = re.compile(
    r"could not resolve (?:host|proxy)|unable to resolve host address|temporary failure in name resolution|"
    r"name or service not known|nodename nor servname provided|getaddrinfo (?:EAI_AGAIN|ENOTFOUND) \S|"
    r"network is unreachable", re.I)


def _hidden_paths(config: Dict[str, Any], root: Path) -> Tuple[str, ...]:
    profile = build_profile(config, root)
    hidden = profile.hidden + profile.sockets
    if sys.platform != "darwin":
        from prismor.runtime.sandbox_native import SECRET_PATHS
        hidden += tuple(_real(p) for p in SECRET_PATHS)
    return _uniq(hidden)


def _names_hidden(line: str, hidden: Tuple[str, ...], cwd: str) -> bool:
    for word in _PATH_SPLIT.split(line):
        if not word:
            continue
        path = _real(os.path.join(cwd, os.path.expanduser(word)))
        if any(path == h or path.startswith(h + os.sep) for h in hidden) and os.path.lexists(path):
            return True
    return False


def _no_dns(network: str) -> bool:
    """Whether a name lookup cannot work in this network mode: always in ``none``,
    and on Linux in ``proxy`` too (its own network namespace)."""
    return network == "none" or (network == "proxy" and sys.platform != "darwin")


def denials(output: str, *, hidden: Tuple[str, ...] = (), cwd: str = "",
            no_dns: bool = False) -> List[Tuple[str, str]]:
    """``(kind, line)`` for each distinct line of ``output`` that shows a refusal."""
    found: Dict[str, str] = {}
    lookups = 50   # each one stats paths: a huge `find` error log must not slow the hook
    for line in output.splitlines():
        if len(found) == 5:
            break
        if _NET_DENIAL.search(line) or (no_dns and _DNS_DENIAL.search(line)):
            kind = "network"
        elif _FS_DENIAL.search(line):
            kind = "file"
        elif hidden and lookups and _HIDDEN_DENIAL.search(line):
            lookups -= 1
            kind = "file" if _names_hidden(line[:1000], hidden, cwd) else ""
        else:
            kind = ""
        if kind:
            found.setdefault(line.strip()[:200], kind)
    return [(kind, line) for line, kind in found.items()]


def denial_finding(event: Dict[str, Any], config: Dict[str, Any],
                   workspace: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """A finding for a finished shell call the sandbox refused something to, else None."""
    cfg = effective_config(config)
    if (event.get("type") != "shell" or str(event.get("agent_event") or "").startswith("Pre")
            or not enforcing(cfg) or not supported() or outer_trusted(cfg)
            or is_exempt(str(event.get("command") or ""))):
        return None
    texts = [str(event.get(k) or "") for k in ("response", "stdout", "stderr")]
    cwd = str((event.get("metadata") or {}).get("cwd") or workspace or "")
    root = project_root({"cwd": cwd}, Path(cwd or "/"))
    hits = denials("\n".join(dict.fromkeys(texts)), hidden=_hidden_paths(cfg, root), cwd=cwd,
                   no_dns=_no_dns(cfg["network"]))
    if not hits:
        return None
    return {
        "ruleId": "sandbox-denied", "category": "sandbox", "severity": "MEDIUM",
        # The call is over: this records what the OS refused, it blocks nothing.
        "action": "warn", "mode": "observe",
        "title": "Sandbox refused " + " and ".join(sorted({kind for kind, _ in hits})) + " access",
        "evidence": "\n".join(line for _, line in hits),
    }


def explain_denial(finding: Dict[str, Any]) -> str:
    """What the agent is told, so it neither guesses nor retries blindly."""
    title = str(finding.get("title") or "")
    why = []
    if "file" in title:
        why.append("Commands may write only the project, temp dirs and package caches (plus "
                   "settings.sandbox.writable); git hooks, agent config and credential stores are locked, "
                   "and a hidden credential file can look missing or unreadable.")
    if "network" in title:
        why.append("Network, if this ring has any, goes through a proxy that allows only what "
                   "settings.egress allows. Direct connections fail, and so can name lookups.")
    return ("Prismor sandbox: the refused access in the output above is most likely the OS sandbox, "
            "not a bug in the command or the machine. " + " ".join(why) + " Do not retry unchanged or work around it. "
            "If the access is needed, tell the user what was refused; only they can change the policy "
            "(see `prismor sandbox status`).")


# ── hook rewrite ───────────────────────────────────────────────────────────

def project_root(payload: Dict[str, Any], fallback: Path) -> Path:
    """The git root above the agent's cwd (or the cwd), else ``fallback``."""
    cwd = payload.get("cwd") if isinstance(payload, dict) else None
    if not isinstance(cwd, str) or not cwd:
        return Path(fallback)
    here = Path(cwd)
    for d in (here, *here.parents):
        if (d / ".git").exists():
            return d
    return here


def runner(root: Path) -> str:
    """The shell words that start ``prismor sandbox run`` for ``root``."""
    return (f"{' '.join(map(shlex.quote, _RUNNER))} sandbox "
            f"--workspace {shlex.quote(str(root))} run")


def wrap_command(command: str, root: Path) -> str:
    """``command`` as a heredoc on fd 3 of the sandbox runner. Readable, nothing encoded."""
    delim = f"__PRISMOR_SANDBOX_{secrets.token_hex(4)}__"
    while delim in command:
        delim = f"__PRISMOR_SANDBOX_{secrets.token_hex(4)}__"
    return f"{runner(root)} 3<<'{delim}'\n{command}\n{delim}"


def unwrap_command(command: str) -> str:
    """The agent's command, if ``command`` is this install's sandbox rewrite of it.

    Only this interpreter's runner is recognised: a look-alike that starts a
    different program comes back unchanged and is judged as written.
    """
    head = f"{' '.join(map(shlex.quote, _RUNNER))} sandbox --workspace "
    if not command or not command.startswith(head):
        return command
    m = re.match(r"(?:'[^']*'|[^\s'])+ run 3<<'(" + _DELIM_RE + r")'\n(.*)\n\1\s*\Z",
                 command[len(head):], re.S)
    return m.group(2) if m else command


def claude_updated_input(payload: Dict[str, Any], *, root: Path) -> Optional[Dict[str, Any]]:
    """Claude hook JSON that runs this Bash call under the sandbox."""
    if payload.get("tool_name") != "Bash" or not isinstance(payload.get("tool_input"), dict):
        return None
    command = str(payload["tool_input"].get("command") or "")
    if not command.strip() or _PURE_CD.fullmatch(command):
        return None   # a bare `cd` touches nothing, and must change the tool shell's cwd
    new_input = dict(payload["tool_input"], command=wrap_command(command, root))
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "updatedInput": new_input}}


# ── cloak hand-off ─────────────────────────────────────────────────────────
#
# Claude Code runs PreToolUse hooks in parallel, and when two of them rewrite
# the same call the one that finishes last wins. The cloak hook (decloak.sh)
# rewrites every Bash call once a secret is registered, so a second rewrite
# here would randomly drop either the sandbox or the output scrubbing. When
# decloak.sh is installed it does the sandbox wrap too, from this index, and
# puts the runner INSIDE its scrub wrapper: placeholders resolve and output is
# scrubbed outside the sandbox, where the vault is readable.

def _index_path() -> Path:
    return Path(os.environ.get("PRISMOR_HOME") or Path.home() / ".prismor") / "sandbox" / "active.tsv"


def _settings_files(project: str) -> List[Path]:
    return [Path.home() / ".claude" / "settings.json",
            Path(project) / ".claude" / "settings.json",
            Path(project) / ".claude" / "settings.local.json"]


def decloak_wraps(project: str) -> bool:
    """Whether a decloak.sh that knows the sandbox index is installed for ``project``."""
    import shutil
    if not shutil.which("jq"):
        return False   # decloak.sh exits before its wrap without jq: hook-dispatch wraps instead
    for path in _settings_files(project):
        try:
            hooks = json.loads(path.read_text(encoding="utf-8")).get("hooks") or {}
        except (OSError, ValueError, AttributeError):
            continue
        for entry in hooks.get("PreToolUse") or []:
            for hook in (entry or {}).get("hooks") or []:
                cmd = str((hook or {}).get("command") or "")
                if "decloak.sh" not in cmd:
                    continue
                script = cmd.strip().strip('"').strip("'")
                try:
                    if "sandbox/active.tsv" in Path(script).read_text(encoding="utf-8"):
                        return True
                except OSError:
                    continue
    return False


def set_index_entry(project: str, runner_cmd: Optional[str]) -> None:
    """Record (or with None, drop) the runner decloak.sh should use for ``project``."""
    if not project or any(c in project + (runner_cmd or "") for c in "\t\n"):
        return
    path = _index_path()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        lines = []
    keep = [ln for ln in lines if ln.split("\t", 1)[0] != project]
    if runner_cmd:
        keep.append(f"{project}\t{runner_cmd}")
    if keep == lines:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(f".{os.getpid()}.tmp")
    tmp.write_text("".join(f"{ln}\n" for ln in keep), encoding="utf-8")
    os.replace(tmp, path)


def index_entry(project: str) -> Optional[str]:
    """The runner decloak.sh will use for ``project``, as the index says now."""
    try:
        lines = _index_path().read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    for ln in lines:
        key, _, cmd = ln.partition("\t")
        if key == project:
            return cmd
    return None


def hand_off_to_decloak(root: Path, active: bool) -> bool:
    """Keep the index in step with policy; True when decloak.sh will do the wrap."""
    project = os.environ.get("CLAUDE_PROJECT_DIR") or ""
    owns = bool(active and project and decloak_wraps(project))
    set_index_entry(project, runner(root) if owns else None)
    return owns


def decloak_saw_runner(root: Path) -> bool:
    """Whether decloak.sh, running alongside this hook, read the right runner.

    Both hooks run at once, so decloak.sh read the index before
    :func:`hand_off_to_decloak` could fix it. If the entry was missing or
    different, decloak.sh may not have wrapped this call. Call before the hand-off.
    """
    project = os.environ.get("CLAUDE_PROJECT_DIR") or ""
    return bool(project) and index_entry(project) == runner(root)


# ── CLI helpers ────────────────────────────────────────────────────────────

def set_enabled(workspace: Path, enabled: bool) -> Path:
    """Flip ``settings.sandbox.enabled`` (and to enforce, on ``on``) in place.

    Only those fields are touched, so the ring, network and paths a mode or a
    person chose survive an off/on round trip.
    """
    from prismor.runtime.egress_cli import _load_policy_file, _policy_path, _save_policy_file

    data = _load_policy_file(workspace)
    settings = data.get("settings")
    if not isinstance(settings, dict):
        settings = data["settings"] = {}
    block = settings.get("sandbox")
    if not isinstance(block, dict):
        block = settings["sandbox"] = {}
    block["enabled"] = bool(enabled)
    if enabled:
        block["mode"] = "enforce"
    _save_policy_file(workspace, data)
    return _policy_path(workspace)


def claude_pin(workspace: Path) -> Optional[Tuple[str, Path]]:
    """``(other workspace, settings file)`` when Claude Code sessions opened in
    ``workspace`` use another folder's policy: PRISMOR_WORKSPACE in its settings.
    """
    for path in reversed(_settings_files(str(workspace))):   # the order Claude applies them
        try:
            pin = (json.loads(path.read_text(encoding="utf-8")).get("env") or {}).get("PRISMOR_WORKSPACE")
        except (OSError, ValueError, AttributeError):
            continue
        if pin:
            return None if _real(pin) == _real(workspace) else (str(pin), path)
    return None


def status_report(config: Dict[str, Any], *, egress_enabled: bool = False) -> Dict[str, Any]:
    cfg = effective_config(config)
    engine = backend_status()
    nested = _inside_sandbox()
    # The hook confines commands only in enforce mode: never claim more.
    if nested:
        state = "not applied"
    elif not enforcing(cfg):
        state = "observe" if cfg["enabled"] else "off"
    else:
        state = "enforced" if engine["available"] else "unavailable"
    net = cfg["network"]
    return {
        "enabled": cfg["enabled"],
        "mode": cfg["mode"],
        "ring": cfg["ring"],
        "ring_label": ring_label(cfg["ring"]),
        "network": net,
        "workspace_mount": cfg["workspace_mount"],
        "writable": cfg["writable"],
        "hide": cfg["hide"],
        "direct_ports": cfg["direct_ports"] if net == "proxy" else [],
        "engine": engine,
        "nested": nested,
        "outer": "trust" if cfg.get("outer") == "trust" else "refuse",
        "controls": {
            "files": state,
            "credentials": state,
            "network": "open" if net == "open" and state == "enforced" else state,
        },
        "egress_allowlist": bool(egress_enabled),
        "legacy_keys": cfg["legacy_keys"],
    }


def describe(cfg: Dict[str, Any]) -> str:
    """One line for `mode show` and `sandbox try`."""
    cfg = effective_config(cfg)
    writes = "tmp only" if cfg["workspace_mount"] == "ro" else "project, tmp, package caches"
    net = {"none": "no network", "proxy": "network through the egress allowlist",
           "open": "open network"}[cfg["network"]]
    return f"writes: {writes} · credential stores hidden · {net}"
