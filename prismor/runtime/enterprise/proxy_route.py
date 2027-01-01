"""Org-managed routing: ``settings.llm_proxy.enabled`` in the signed org policy
sends this device's Claude Code and Codex through a local ``prismor proxy``.

One idempotent step, :func:`reconcile`, runs from the hooks at session start and
on each prompt, and every 30 s inside the proxy itself:

* **on**: a background proxy runs on a loopback port. Once it answers as ours,
  each agent's own config points at it. If it has died, the next hook starts it.
* **off** (setting cleared, device revoked or un-enrolled): our values come out
  of the configs. The proxy keeps serving, because a session that is already
  open still holds the address, and exits after ``DRAIN_IDLE`` without a request.
* **unknown** (cached policy missing, expired or unverifiable): no config changes,
  and a proxy the configs already point at is kept running.

While routed, a proxy that cannot start stops the agent: its address refuses
connections, so nothing goes out unmasked. That is the chosen failure mode.

Our values are recognised by their ``/_prismor/`` path, so restoring needs no
saved copy: only what we wrote is removed, whatever else changed in the file. An
agent that already has a base URL (a company gateway) or uses a cloud provider
is left alone and reported as not routed.

What the console shows is evidence, not config: the proxy records the session
ids it served, and a tool call from a session it never saw went around it. The
Claude desktop app, for one, brings its own base URL and ignores ours.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from prismor.runtime.enterprise import identity as _identity

AGENTS = ("claude", "codex")
DEFAULT_PORT = 7081
PREFIX = "/_prismor/"
TICK = 30.0
DRAIN_IDLE = 8 * 3600.0
SPAWN_WINDOW = 15.0       # one start at a time; a second hook waits for the first
UPGRADE_IDLE = 600.0      # as long as one model reply may take
SEEN_KEEP = 24 * 3600.0
SHELL_URL_KEEP = 7 * 24 * 3600.0
START_GRACE = 60.0        # before "it never started" is worth telling the console
MISSED_KEEP = 3600.0      # shorter: a session older than the switch ends, and should stop counting
HOOK_KEEP = 1800.0        # shorter still: hooks can be removed while a session is open
_MAX_SESSIONS = 200

_OURS = re.compile(r"http://127\.0\.0\.1:\d+/_prismor/")
_MARK = "  # set by Prismor (proxy)"
_OLD_MARK = "# set by Prismor (org proxy)"      # up to 1.95.1
#: Agents only ``prismor proxy connect`` routes, with the host each one's own login
#: uses: the wire format alone would send them to OpenAI or to Google's public API.
UPSTREAMS = {"grok": "https://cli-chat-proxy.grok.com",
             "antigravity": "https://daily-cloudcode-pa.googleapis.com"}
# Set by the Claude desktop app, whose base URL is its own and not the user's.
_HOST = ("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "CLAUDE_CODE_DESKTOP_APP_VERSION")
_CLOUD = ("CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY")


# ── state ───────────────────────────────────────────────────────────────────

def _file(name: str = "") -> Path:
    return _identity.prismor_home() / f"proxy-route{name}.json"


def _read(name: str = "") -> Dict[str, Any]:
    try:
        data = json.loads(_file(name).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _replace(path: Path, text: str) -> None:
    """Atomic, keeping the file's mode, and through a symlink (dotfile repos)."""
    path = Path(os.path.realpath(path))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}-{threading.get_ident()}.tmp")
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        if path.exists():
            os.chmod(tmp, path.stat().st_mode & 0o777)
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink()
        raise


def _update(name: str = "", **values: Any) -> Dict[str, Any]:
    from prismor.runtime.store import file_lock
    with file_lock(_file(name)):
        data = {**_read(name), **values}
        _replace(_file(name), json.dumps(data))
    return data


def desired() -> Optional[bool]:
    """Whether the org wants routing here; None when this device cannot tell.

    Only the verified org policy is read, never merged settings: a cloned repo's
    ``.prismor/policy.yaml`` must not be able to reroute a machine."""
    if _identity._env_identity() is not None:
        return None    # an SDK workload's key, not this machine
    if not (_identity.load_identity() or _identity.keyless_identity()) or _identity.policy_revoked():
        return False
    from prismor.runtime.enterprise import remote_policy
    policy = remote_policy.verify_and_load()
    if policy is None:
        return None
    block = (policy.get("settings") or {}).get("llm_proxy")
    return isinstance(block, dict) and block.get("enabled") is True


def connected() -> Tuple[str, ...]:
    """Agents the user connected with ``prismor proxy connect``. Theirs, not the
    org's: turning the org switch off leaves them connected."""
    return tuple(a for a in _read().get("connected") or [] if a in _EDIT)


def change_connected(add: Tuple[str, ...] = (), drop: Tuple[str, ...] = (),
                     still_on: Tuple[str, ...] = ()) -> Tuple[str, ...]:
    """``still_on``: dropped agents the org keeps on the proxy, which go on blocking if they did."""
    from prismor.runtime.store import file_lock
    with file_lock(_file()):
        state = _read()
        now = [a for a in dict.fromkeys([*(state.get("connected") or []), *add]) if a not in drop]
        _replace(_file(), json.dumps({**state, "connected": now,
                                      "enforce": [a for a in state.get("enforce") or []
                                                  if a not in drop or a in still_on]}))
    return tuple(now)


#: Agents whose every request path the proxy knows, so enforce does not refuse their start-up calls.
ENFORCE = ("claude", "codex")


def enforced() -> Tuple[str, ...]:
    return tuple(a for a in _read().get("enforce") or [] if a in ENFORCE)


def set_enforce(agents: Tuple[str, ...], on: bool) -> None:
    """Whether the proxy blocks for these agents. Read on each request: no restart."""
    from prismor.runtime.store import file_lock
    with file_lock(_file()):
        state = _read()
        now = [a for a in dict.fromkeys([*(state.get("enforce") or []), *(agents if on else ())])
               if a in ENFORCE and (on or a not in agents)]
        _replace(_file(), json.dumps({**state, "enforce": now}))


def _targets(want: Optional[bool]) -> Tuple[str, ...]:
    return tuple(dict.fromkeys([*(AGENTS if want else ()), *connected()]))


# ── agent configs ───────────────────────────────────────────────────────────

def _hooked(agent: str) -> bool:
    """Without a machine-wide hook nothing would restart the proxy for it."""
    from prismor.runtime.hooks import SYSTEM_HOOK_PATHS, hook_installed
    return hook_installed(agent, "global", Path.home()) or (
        agent in SYSTEM_HOOK_PATHS and hook_installed(agent, "system", Path.home()))


def _configs(agent: str) -> List[Path]:
    """Every config of this agent: the ones found from here, and the ones written
    before. ``CODEX_HOME`` in one terminal names a folder no other process finds."""
    from prismor.runtime.agent_accounts import account_homes, default_home
    name = "settings.json" if agent == "claude" else "config.toml"
    known = [Path(p) for p in (_read().get("paths") or {}).get(agent, [])]
    found = [p for p in [shell_profile()] if p] if agent == "antigravity" else [
        h / name for h in (default_home(agent), *account_homes(agent))]
    return [p for p in dict.fromkeys([*found, *known]) if p.parent.is_dir()]


def shell_profile() -> Optional[Path]:
    """Where the user's shell reads exports: agy takes its address from nowhere else.
    None for a shell we do not write for."""
    shell, home = os.environ.get("SHELL") or "", Path.home()
    if not shell and os.name != "nt":       # a program started at login has none
        import pwd
        try:
            shell = pwd.getpwuid(os.getuid()).pw_shell
        except KeyError:
            pass
    shell = os.path.basename(shell)
    if shell == "zsh":
        return Path(os.environ.get("ZDOTDIR") or home) / ".zshrc"
    # ponytail: zsh and bash only; fish needs `set -gx` in its own file.
    if shell != "bash":
        return None
    if sys.platform != "darwin":
        return home / ".bashrc"
    # Terminal opens login shells, and bash reads only the first of these that
    # exists: a new .bash_profile would switch off the user's .profile.
    names = (".bash_profile", ".bash_login", ".profile")
    return next((home / n for n in names if (home / n).exists()), home / names[0])


def _without_ours(text: str, key: str) -> str:
    """``text`` minus the lines we wrote for ``key``, and minus the newline we
    had to give a last line that had none."""
    kept: List[str] = []
    for ln in text.splitlines(keepends=True):
        if not (ln.rstrip().endswith((_MARK.strip(), _OLD_MARK))
                or re.match(r"\s*(?:export\s+)?" + key + r"\s*=\s*[\"']" + _OURS.pattern, ln)):
            kept.append(ln)
        elif kept and not ln.endswith("\n"):
            kept[-1] = kept[-1].rstrip("\r\n")
    return "".join(kept)


def _edit_grok(text: str, url: Optional[str]) -> Tuple[str, str]:
    """``[endpoints] cli_chat_proxy_base_url`` in ~/.grok/config.toml, which grok uses
    with its normal login."""
    from prismor.runtime.hooks import _toml_loads
    key = "cli_chat_proxy_base_url"
    clean = _without_ours(text, r"(?:endpoints\.)?" + key)
    if url is None:
        return clean, ""
    config = _toml_loads(clean)
    if key in (config.get("endpoints") or {}):
        return clean, "custom_url"
    line, eol = f'{key} = "{url}/v1"{_MARK}', "\r\n" if "\r\n" in text else "\n"
    header = re.search(r"(?m)^[ \t]*\[[ \t]*endpoints[ \t]*\][^\n]*(\n?)", clean)
    if header:
        at = header.end()
        out = clean[:at] + (line + eol if header[1] else eol + line) + clean[at:]
    else:
        out = f"endpoints.{line}{eol}{clean}"
    _toml_loads(out)            # never leave grok a config it cannot parse
    return out, ""


def _edit_antigravity(text: str, url: Optional[str]) -> Tuple[str, str]:
    """agy reads ``CLOUD_CODE_URL`` from its environment and no file, so: one export."""
    clean = _without_ours(text, "CLOUD_CODE_URL")
    if url is None:
        return clean, ""
    if re.search(r"(?m)^[^#\n]*\bCLOUD_CODE_URL=", clean):
        return clean, "custom_url"
    gap = "" if not clean or clean.endswith("\n") else "\n"
    # No newline of ours after a last line that had none: _without_ours reads that back.
    return f'{clean}{gap}export CLOUD_CODE_URL="{url}"{_MARK}{"" if gap else chr(10)}', ""


def _edit_claude(text: str, url: Optional[str]) -> Tuple[str, str]:
    """(new text, why it is not routed or ""). ``url`` None takes ours out."""
    config = json.loads(text) if text.strip() else {}
    if not isinstance(config, dict) or not isinstance(config.get("env", {}), dict):
        return text, "unreadable"
    env = config.get("env", {})
    current = str(env.get("ANTHROPIC_BASE_URL") or "")
    ours = bool(_OURS.match(current))
    why = ""
    if url is not None:
        if any(str(env.get(k) or "").strip().lower() in ("1", "true", "yes", "on") for k in _CLOUD):
            url, why = None, "cloud_provider"
        elif current and not ours:
            return text, "custom_url"
    if url == current or (url is None and not ours):
        return text, why
    if url is None:
        del env["ANTHROPIC_BASE_URL"]
        if not env:
            del config["env"]
    else:
        config.setdefault("env", env)["ANTHROPIC_BASE_URL"] = url
    indent = re.search(r"\n([ \t]+)\"", text)
    out = json.dumps(config, indent=indent[1] if indent else 2, ensure_ascii=False)
    out += "\n" if text.endswith("\n") or not text.strip() else ""
    return out.replace("\n", "\r\n") if "\r\n" in text else out, why


def _can_read_zstd() -> bool:
    try:
        import compression.zstd  # noqa: F401  (Python 3.14+)
        return True
    except ImportError:
        import importlib.util
        return importlib.util.find_spec("zstandard") is not None


def _edit_codex(text: str, url: Optional[str]) -> Tuple[str, str]:
    """Same for config.toml, edited by line so comments and layout survive."""
    from prismor.runtime.hooks import _toml_loads
    eol = "\r\n" if "\r\n" in text else "\n"
    clean = _without_ours(text, "openai_base_url")
    config = _toml_loads(clean)
    why = ""
    if url is not None:
        if "openai_base_url" in config:
            why = "custom_url"
        elif config.get("model_provider", "openai") != "openai":
            why = "cloud_provider"
    if url is None or why:
        return clean, why
    # Above everything: a key after the first [table] would belong to it.
    top = f'openai_base_url = "{url}/v1"{_MARK}{eol}'
    out = top + clean
    pinned = (config.get("features") or {}).get("enable_request_compression")
    if not _can_read_zstd() and pinned is not False:
        # A ChatGPT login compresses its requests; this Python could not read them.
        if pinned is not None:
            return clean, "compressed"
        line = f"enable_request_compression = false{_MARK}"
        header = re.search(r"(?m)^[ \t]*\[[ \t]*features[ \t]*\][^\n]*(\n?)", clean)
        if header:
            at = header.end()
            out = top + clean[:at] + (line + eol if header[1] else eol + line) + clean[at:]
        else:
            # Dotted, not a [features] header of our own: whatever Codex or the user
            # put under that header would lose it when ours comes out.
            out = f"{top}features.{line}{eol}{clean}"
        try:
            off = _toml_loads(out)["features"].get("enable_request_compression") is False
        except ValueError:      # features = {...}: nothing can be added on a line of its own
            off = False
        if not off:
            return clean, "compressed"
    _toml_loads(out)            # never leave Codex a config it cannot parse
    return out, ""


_EDIT = {"claude": _edit_claude, "codex": _edit_codex,
         "grok": _edit_grok, "antigravity": _edit_antigravity}


def set_routes(port: Optional[int], agents: Optional[Tuple[str, ...]] = None) -> Dict[str, List[str]]:
    """Point each agent's config folders at ``port``, or take ours out (None).
    Returns per agent the reasons a folder is not routed ("" for one that is)."""
    out: Dict[str, List[str]] = {}
    mine = connected()
    for agent in (tuple(_EDIT) if port is None else AGENTS) if agents is None else agents:
        # `prismor proxy connect` starts the proxy at login, so it needs no hook.
        hooked = port is not None and (agent in mine or _hooked(agent))
        # settings.json outranks the shell, so ours would replace a gateway
        # exported there and send its login to the provider.
        gateway = agent == "claude" and bool(_read().get("shell_url"))
        reasons: List[str] = []
        ours: List[str] = []
        for path in _configs(agent):
            url = f"http://127.0.0.1:{port}{PREFIX}{agent}" if hooked and not gateway else None
            try:
                # newline="" on both sides: a CRLF file stays one.
                with open(path, encoding="utf-8", newline="") if path.exists() else _Empty() as fh:
                    text = fh.read()
                new, why = _EDIT[agent](text, url)
                if url and not why:
                    ours.append(str(path))
                    _remember(agent, str(path))     # first, so it can always be undone
                if new != text:
                    if url and text and not _OURS.search(text):
                        _replace(backup_of(agent, path), text)
                    _replace(path, new)
            except Exception as exc:
                sys.stderr.write(f"[prismor] proxy routing: {path} left as it is ({type(exc).__name__})\n")
                why = "unreadable"
                ours.append(str(path))              # still ours to undo, once it parses
            reasons.append("no_hook" if port is not None and not hooked else
                           "custom_url" if gateway and port is not None else why)
        if (_read().get("paths") or {}).get(agent, []) != ours:
            _remember(agent, *ours, replace=True)
        if agent == "antigravity" and port is not None and shell_profile() is None:
            reasons = ["shell"]
        if reasons:
            out[agent] = reasons
    return out


def backup_of(agent: str, path: Path) -> Path:
    """Where the file is kept as it was before we first changed it. One copy,
    replaced at the next connect; mode 0600, since a config can hold a key."""
    tag = hashlib.sha256(str(path).encode()).hexdigest()[:8]
    return _identity.prismor_home() / "proxy-backups" / f"{agent}-{tag}-{path.name}"


def _remember(agent: str, *paths: str, replace: bool = False) -> None:
    known = _read().get("paths") or {}
    old = [] if replace else known.get(agent, [])
    if replace or any(p not in old for p in paths):
        _update(paths={**known, agent: list(dict.fromkeys([*old, *paths]))})


class _Empty:
    def __enter__(self) -> "_Empty":
        return self

    def __exit__(self, *_: Any) -> None:
        pass

    def read(self) -> str:
        return ""


# ── the process ─────────────────────────────────────────────────────────────

def _open(port: Any) -> bool:
    try:
        socket.create_connection(("127.0.0.1", int(port)), timeout=0.2).close()
        return True
    except (OSError, TypeError, ValueError):
        return False


def healthy(state: Optional[Dict[str, Any]] = None, timeout: float = 1.0) -> bool:
    """Whether the listener on our port is our proxy. It proves so with the token
    in our state file: agents send their logins there, so another program that
    took the port must not pass."""
    from http.client import HTTPConnection
    state = _read() if state is None else state
    port, token = state.get("port"), str(state.get("token") or "")
    if not port or not token:
        return False
    nonce = secrets.token_hex(16)
    conn = HTTPConnection("127.0.0.1", int(port), timeout=timeout)
    try:
        conn.request("GET", f"{PREFIX}health?c={nonce}")
        got = json.loads(conn.getresponse().read(4096)).get("proof")
        return hmac.compare_digest(str(got), _proof(token, nonce))
    except Exception:
        return False
    finally:
        conn.close()


def _proof(token: str, nonce: str) -> str:
    return hmac.new(token.encode(), nonce.encode(), hashlib.sha256).hexdigest()


def _inside_warp() -> bool:
    """Under `prismor proxy -- claude`, HTTPS_PROXY names a tunnel that ends with
    that one agent; a proxy started from there would lose its way out with it."""
    extra = os.environ.get("NODE_EXTRA_CA_CERTS") or ""
    return bool(extra) and Path(extra).parent == _identity.prismor_home() / "warp"


def _code() -> str:
    return (f"import sys\nsys.path[:] = {[p for p in sys.path if p]!r}\n"
            "from prismor.runtime.enterprise.proxy_route import serve\nserve()\n")


def _spawn() -> bool:
    """Start the proxy in the background, one start per ``SPAWN_WINDOW``."""
    if _inside_warp():
        return False
    from prismor.runtime.store import file_lock
    with file_lock(_file()):
        state = _read()
        if time.time() - float(state.get("spawned_at") or 0) < SPAWN_WINDOW:
            return True
        state["spawned_at"] = time.time()
        state.setdefault("token", secrets.token_urlsafe(24))
        _replace(_file(), json.dumps(state))
    # Not the agent's own session or base URL: this process outlives it.
    env = {k: v for k, v in os.environ.items() if k not in (
        "ANTHROPIC_BASE_URL", "PRISMOR_AGENT_KEY", "PRISMOR_SESSION_ID", "PRISMOR_WORKSPACE_SCOPE")}
    extra: Dict[str, Any] = ({"creationflags": 0x00000008 | 0x00000200}    # DETACHED_PROCESS, NEW_PROCESS_GROUP
                             if os.name == "nt" else {"start_new_session": True})
    log = os.open(_file().with_suffix(".log"), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
    try:
        subprocess.Popen([sys.executable, "-I", "-c", _code()], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                         close_fds=True, cwd=str(_identity.prismor_home()), env=env, **extra)
    finally:
        os.close(log)
    return True


def _wait(seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if healthy(timeout=0.5):
            return True
        time.sleep(0.1)
    return False


def reconcile(session_id: str = "") -> None:
    """Bring this device to what the org policy says. Called by hooks."""
    want = desired()
    state = _read()
    if state:
        _org_off(state, want)
    if not _targets(want):
        if not state:
            return                      # never routed: the common case
        if want is False:
            _turn_off(state)
        # Someone still holds our address: the configs, when the policy cannot be
        # read, or a session that was open when routing went off. Keep it served.
        held = (state.get("on") if want is None else
                _OURS.match(os.environ.get("ANTHROPIC_BASE_URL") or "")
                or any(session_id in (s or {}) for s in _read(".seen").values()))
        if held and not healthy(state) and _spawn():
            _wait(_budget())
        return
    if not state.get("wanted"):
        state = _update(wanted=time.time())
    up = healthy(state)
    if not up and _spawn() and state.get("on"):
        # Already routed (a reboot, a crash): the model call after this hook needs it.
        up = _wait(_budget())
        if not up:
            sys.stderr.write("[prismor] this agent's model traffic goes through the Prismor "
                             f"proxy, and it is not running yet. Log: {_file().with_suffix('.log')}\n")
    if up:
        _apply(want)
    _note_change()


def _org_off(state: Dict[str, Any], want: Optional[bool] = False) -> None:
    """Take out what nobody wants any more: what the org routed, once it says no,
    and a line a disconnect lost a race over."""
    paths, keep = state.get("paths") or {}, _targets(want)
    rest = tuple(a for a in _EDIT if a not in keep and paths.get(a)
                 and (want is False or a not in AGENTS))
    if rest:
        set_routes(None, rest)
    if want is not None and bool(state.get("org")) != want:
        _update(org=want)       # so `disconnect` knows whose route it is when the policy is unreadable


def _turn_off(state: Dict[str, Any]) -> None:
    if state.get("on") or state.get("wanted") or any((state.get("paths") or {}).values()):
        set_routes(None)
        _update(on=False, wanted=0, shell_url=0)
        _note_change()


def _note_shell_url() -> None:
    """Remember a gateway the user exports in the shell. Only a hook can see it, and
    only before we route: afterwards the variable holds our own address."""
    url = os.environ.get("ANTHROPIC_BASE_URL") or ""
    if _OURS.match(url) or any(os.environ.get(k) for k in _HOST):
        return      # ours, or the desktop app's own
    known, now = float(_read().get("shell_url") or 0), time.time()
    if url and now - known > 3600:
        _update(shell_url=now)
    elif not url and known and now - known > SHELL_URL_KEEP:
        _update(shell_url=0)


def _budget() -> float:
    from prismor.runtime.hook_failclosed import time_left
    left = time_left()
    return 5.0 if left is None else max(0.0, min(5.0, left - 3.0))


def _apply(want: Optional[bool] = True) -> None:
    reasons = set_routes(int(_read()["port"]), _targets(want))
    if want is None:    # the org's part is unknown: keep what is known of it
        reasons = {**(_read().get("reasons") or {}), **reasons}
    if not _read().get("on") or _read().get("reasons") != reasons:
        _update(on=True, reasons=reasons)


def on_hook(agent: str, event: str, session_id: str) -> None:
    """The hook entry point. Tool events cost one small read when routing is on."""
    if event in ("SessionStart", "UserPromptSubmit"):
        if agent == "claude" and desired():
            _note_shell_url()
        reconcile(session_id)
        _note_hook(agent, session_id)
        return
    if agent not in AGENTS or event != "PreToolUse" or not _file().exists():
        return
    state = _read()
    if not state.get("on"):
        return
    _note_hook(agent, session_id)
    if not _open(state.get("port")):
        reconcile(session_id)     # the turn's next model call needs it
    if session_id and session_id not in (_read(".seen").get(agent) or {}):
        missed = _read(".missed").get(agent) or {}
        if time.time() - float(missed.get(session_id) or 0) > 600:
            _update(".missed", **{agent: _recent({**missed, session_id: time.time()})})


def _note_hook(agent: str, session_id: str) -> None:
    """Tell the proxy that hooks record this session, so that it does not as well."""
    if agent not in AGENTS or not session_id or not _file().exists():
        return
    marks = _read(".hooked")
    known = marks.get(agent) or {}
    if time.time() - float(known.get(session_id) or 0) > 600:
        from prismor.runtime.hooks import installed_matcher
        now = _recent({**known, session_id: time.time()}, HOOK_KEEP)
        # With the tools those hooks are really called for: an upgrade widens our
        # list and leaves the installed one as it was.
        tools = {**(marks.get(f"{agent}-tools") or {}), session_id: installed_matcher(agent, Path.cwd())}
        _update(".hooked", **{agent: now, f"{agent}-tools": {s: t for s, t in tools.items() if s in now}})


def _recent(sessions: Dict[str, float], keep: float = SEEN_KEEP) -> Dict[str, float]:
    cut = time.time() - keep
    rows = sorted(((s, t) for s, t in sessions.items() if t > cut), key=lambda r: r[1])
    return dict(rows[-_MAX_SESSIONS:])


# ── what the console sees ───────────────────────────────────────────────────

def status(every: bool = False) -> Optional[Dict[str, Any]]:
    """``{"up": bool, "agents": {name: state}}`` while routing is on, else None.

    Per agent: ``routed`` its sessions go through the proxy (last 24 h),
    ``partial`` some also went around it (last hour), ``bypassed`` they all did,
    ``waiting`` configured but no session yet, ``not_started`` the proxy never came up so nothing was
    changed, else why it is not configured.

    ``every`` adds the agents only the user can connect. The console does not know
    those, so it is not sent them."""
    state = _read()
    if not state.get("on"):
        if not state.get("wanted") or time.time() - float(state["wanted"]) < START_GRACE:
            return None
        return {"up": False, "agents": {a: "not_started" for a in AGENTS if _configs(a)}}
    seen, missed = _read(".seen"), _read(".missed")
    agents: Dict[str, str] = {}
    for agent, reasons in (state.get("reasons") or {}).items():
        if agent not in AGENTS and not every:
            continue
        served = _recent(seen.get(agent) or {})
        around = [s for s in _recent(missed.get(agent) or {}, MISSED_KEEP) if s not in served]
        blocked = [r for r in reasons if r]
        agents[agent] = (("partial" if served else "bypassed") if around
                         else blocked[0] if len(blocked) == len(reasons)
                         else "partial" if blocked
                         else "routed" if served else "waiting")
    return {"up": healthy(state), "agents": agents} if agents or every else None


def _note_change() -> None:
    """Have the next heartbeat carry a status report when it would differ."""
    now = status()
    if now != _read().get("reported"):
        _update(reported=now)
        _request_status()


def _request_status() -> None:
    from prismor.runtime.enterprise import heartbeat
    heartbeat.request_status()


# ── inside the proxy ────────────────────────────────────────────────────────

class _Service:
    def __init__(self, token: str) -> None:
        self.token = token
        self.last = time.monotonic()
        self.lock = threading.Lock()
        self.seen: Dict[str, Dict[str, float]] = {
            a: dict(_read(".seen").get(a) or {}) for a in _EDIT}

    def route(self, handler: Any) -> bool:
        """``ProxyHandler.route``: strip our prefix and note whose call it is."""
        from prismor.runtime.proxy import client_session_of, generation_route
        handler.route_upstream = ""     # one connection carries many requests
        handler.hooks_record = ""
        handler.__dict__.pop("screen", None)
        if not handler.path.startswith(PREFIX):
            self.last = time.monotonic()
            return False
        name, _, rest = handler.path[len(PREFIX):].partition("/")
        if name.startswith("health"):
            nonce = name.partition("?c=")[2][:64]
            handler._json({"proof": _proof(self.token, nonce)})
            return True
        self.last = time.monotonic()
        handler.path = "/" + rest
        if name in UPSTREAMS:
            handler.route_upstream = name
        if name in enforced() and getattr(self, "enforcing", None) is not None:
            handler.screen = self.enforcing
        if name in _EDIT and generation_route(handler.path):
            sid = client_session_of(handler.headers) or ("-" if name in UPSTREAMS else "")
            now = time.time()
            # ponytail: only agents that send the id their hooks log under. Grok and
            # Antigravity do not, so with hooks they are still recorded twice.
            marks = _read(".hooked")
            if sid in _recent(marks.get(name) or {}, HOOK_KEEP):
                # "(?!)", which matches no tool, when that hook did not say which.
                handler.hooks_record = (marks.get(f"{name}-tools") or {}).get(sid) or "(?!)"
            with self.lock:
                # Saved before the reply, so the hook for the first tool call sees it.
                if sid and now - self.seen[name].get(sid, 0) > 600:
                    self.seen[name] = _recent({**self.seen[name], sid: now})
                    try:
                        _replace(_file(".seen"), json.dumps(self.seen))
                    except OSError as exc:
                        sys.stderr.write(f"[prismor-proxy] session not recorded: {exc}\n")
        return False


def _code_stamp() -> Optional[int]:
    """The installed proxy's mtime; None when it is gone (uninstalled)."""
    from prismor.runtime import proxy
    try:
        return os.stat(proxy.__file__).st_mtime_ns
    except OSError:
        return None


def _tick(service: _Service, stamp: Optional[int], gone: int) -> Tuple[bool, int]:
    """One check from inside the proxy: (stop now, checks the code was missing)."""
    idle = time.monotonic() - service.last
    now = _code_stamp()
    if now is None:
        # Twice in a row, because an upgrade removes the files for a moment.
        if gone:
            set_routes(None)
            getattr(service, "remove_service", lambda: None)()
        return bool(gone), gone + 1
    if now != stamp and idle > UPGRADE_IDLE:
        return True, 0          # upgraded: serve() starts the new code on this port
    from prismor.runtime.enterprise import remote_policy
    remote_policy.check_and_refresh()
    want = desired()
    _org_off(_read(), want)
    if _targets(want):
        _apply(want)
    elif want is False:
        _turn_off(_read())
        if idle > DRAIN_IDLE:
            return True, 0
    _note_change()
    return False, 0


def serve() -> None:
    """The background proxy. Observe mode: secrets are masked either way, tool
    calls are still blocked by the hooks, and an unlisted path or a body it cannot
    read does not stop an agent nobody here set up. No virtual keys, so each agent
    keeps its own login."""
    from prismor.runtime.proxy import ProxyHandler, build_proxy_server, shutdown_proxy
    state = _read()
    if healthy(state):
        return
    token = str(state.get("token") or secrets.token_urlsafe(24))
    port = int(state.get("port") or DEFAULT_PORT)
    service = _Service(token)
    from prismor.runtime import proxy_connect   # now: it cannot be imported once the package is gone
    service.remove_service = proxy_connect.remove_service
    ProxyHandler.route = lambda handler: service.route(handler)
    end = time.monotonic() + 5      # an upgraded proxy waits for the old one to let go
    while _open(port) and time.monotonic() < end:
        time.sleep(0.2)
    if _open(port):
        if healthy():
            return
        port = 0                    # another program has it: any free one
    server = build_proxy_server("127.0.0.1", port, config_path=_file(".upstreams"))[0]
    for name, base in UPSTREAMS.items():
        ProxyHandler.config.upstreams.setdefault(name, {"base_url": base})
    # The same screen in enforce, for agents connected with --mode enforce: one
    # log, one lock and one writer, since a copy shares everything but the mode.
    service.enforcing = copy.copy(ProxyHandler.screen)
    service.enforcing.mode = "enforce"
    _update(port=server.server_address[1], token=token, pid=os.getpid())
    stamp, stop = _code_stamp(), threading.Event()

    def watch() -> None:
        gone, first = 0, True
        while first or not stop.wait(TICK):
            first = False
            try:
                done, gone = _tick(service, stamp, gone)
            except Exception as exc:    # a bad tick must not end the proxy agents depend on
                sys.stderr.write(f"[prismor-proxy] routing check failed: {exc}\n")
                continue
            if done:
                break
        server.shutdown()
    threading.Thread(target=watch, daemon=True).start()
    import signal

    def _term(*_: Any) -> None:
        stop.set()
        threading.Thread(target=server.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, _term)
    try:
        server.serve_forever()
    finally:
        server.server_close()
        shutdown_proxy()
    if _code_stamp() not in (None, stamp) and _targets(desired()):
        _update(spawned_at=0)
        _spawn()
