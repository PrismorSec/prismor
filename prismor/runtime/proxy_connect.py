"""``prismor proxy connect <agent>``: keep a coding agent on the local proxy.

The routing itself is enterprise/proxy_route.py, the same code an org policy
drives. This adds what a person needs: which agents are here, a service that
starts the proxy at login (an agent whose proxy is down cannot reach its model,
and some call out before any hook runs), and plain words about the result.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

from prismor.runtime.enterprise import proxy_route as route

NAMES = {"claude": "Claude Code", "codex": "Codex", "grok": "Grok Build", "antigravity": "Antigravity"}
BINARIES = {"antigravity": "agy"}
ALIASES = {"claude-code": "claude", "grok-build": "grok", "agy": "antigravity"}
#: Their model traffic is in a protocol of their own, which no proxy of ours reads.
OWN_PROTOCOL = {"cursor": "cursor", "cursor-agent": "cursor", "kiro": "kiro", "kiro-cli": "kiro"}
WHY = {
    "custom_url": "it already has its own model address, which was left alone",
    "cloud_provider": "it uses a cloud provider (Bedrock, Vertex, Foundry or another Codex provider)",
    "compressed": "this Python cannot read Codex's compressed requests; use Python 3.14 or `pip install zstandard`",
    "unreadable": "its config file could not be read",
    "no_config": "its settings folder does not exist yet; run it once, then connect again",
    "shell": "its address goes in a shell profile, and only zsh and bash are set up for you",
    "no_hook": "your organization's route needs Prismor's hooks for it on the whole machine "
               "(prismor install-hooks --agent <agent> --scope global)",
    "not_started": "the proxy has not started, so its settings were not changed",
}
#: The states in which the agent's settings do name the proxy.
WORDS = {"routed": "connected, traffic seen in the last 24 hours",
         "waiting": "connected, no traffic yet",
         "partial": "connected, but some sessions went around the proxy",
         "bypassed": "connected, but its sessions went around the proxy"}
# Not plain "prismor-proxy": people already run `prismor proxy` from a service of that name.
LABEL = "dev.prismor.proxy-connect"


def installed(agent: str) -> bool:
    # A dashboard started at login has a bare PATH, without the folders agents install to.
    home = Path.home()
    more = [home / ".local/bin", home / f".{agent}/bin", "/opt/homebrew/bin", "/usr/local/bin"]
    path = os.pathsep.join([os.environ.get("PATH") or os.defpath, *map(str, more)])
    return bool(shutil.which(BINARIES.get(agent, agent), path=path))


# ── start at login ──────────────────────────────────────────────────────────

def _service_file() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist"
    return Path.home() / ".config/systemd/user/prismor-proxy-connect.service"


def _environment() -> dict:
    """What the proxy needs from this shell: a login service inherits none of it.
    It rewrites the agents' files too, so it must find the same ones: without SHELL,
    say, it would put Antigravity's line in ~/.bashrc beside the one in ~/.zshrc.
    What this shell does not set is kept from the service file: a dashboard started at
    login has none of it, and disconnecting every agent removes the file."""
    names = ("HOME", "SHELL", "ZDOTDIR", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "T3CODE_HOME")
    if not route._inside_warp():    # there these name a tunnel and a CA that end with one agent
        names += ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "SSL_CERT_FILE", "SSL_CERT_DIR")
    here = {k: v for k, v in os.environ.items() if k.upper() in names and v}
    have = {k.upper() for k in here}
    kept = {k: v for k, v in _service_environment().items() if k.upper() not in have}
    return {**kept, **here, "PRISMOR_HOME": str(route._identity.prismor_home())}


def _service_environment() -> Dict[str, str]:
    """The environment in the service file there is now, or {}."""
    try:
        text = _service_file().read_text(encoding="utf-8")
        if sys.platform == "darwin":
            import plistlib
            return dict(plistlib.loads(text.encode())["EnvironmentVariables"])
        import shlex
        pairs = [shlex.split(ln[len("Environment="):])[0].replace("%%", "%").partition("=")
                 for ln in text.splitlines() if ln.startswith("Environment=")]
        return {k: v for k, _, v in pairs}
    except Exception:       # missing, or not a file we can read: nothing to keep
        return {}


def _run(*cmd: str) -> bool:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def install_service() -> bool:
    """Start the proxy now and at every login. False where that is not possible."""
    if os.name == "nt" or (sys.platform != "darwin" and not Path("/run/systemd/system").is_dir()):
        return False
    script = route._identity.prismor_home() / "proxy-service.py"
    route._replace(script, route._code())
    cmd, path = [sys.executable, "-I", str(script)], _service_file()
    if sys.platform == "darwin":
        import plistlib
        # Only a crash restarts it: a clean exit means another copy already serves.
        route._replace(path, plistlib.dumps({
            "Label": LABEL, "ProgramArguments": cmd, "RunAtLoad": True,
            "KeepAlive": {"SuccessfulExit": False}, "EnvironmentVariables": _environment(),
            "StandardErrorPath": str(route._file().with_suffix(".log")),
        }).decode())
        domain = f"gui/{os.getuid()}"
        return _run("launchctl", "bootstrap", domain, str(path)) or _run("launchctl", "print", f"{domain}/{LABEL}")

    def quote(value: str) -> str:
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'
    env = "".join(f"Environment={quote(f'{k}={v}').replace('$$', '$')}\n" for k, v in _environment().items())
    route._replace(path, "[Unit]\nDescription=Prismor model proxy\n\n[Service]\n"
                         f"ExecStart={' '.join(map(quote, cmd))}\n{env}Restart=on-failure\nKillMode=process\n\n"
                         "[Install]\nWantedBy=default.target\n")
    return _run("systemctl", "--user", "daemon-reload") and _run(
        "systemctl", "--user", "enable", "--now", path.name)


def remove_service() -> None:
    """No more starts at login. The running proxy stays for sessions that are still
    open on it, and exits by itself once unused."""
    if not _service_file().exists():
        return
    if sys.platform != "darwin":
        _run("systemctl", "--user", "disable", _service_file().name)
    _service_file().unlink()


# ── commands ────────────────────────────────────────────────────────────────

def overrides(agent: str) -> List[str]:
    """What here, in this shell and folder, sends the agent's sessions around the proxy."""
    env, found = os.environ, []
    if agent == "claude":
        if any(env.get(k) for k in route._HOST):
            found.append("this shell belongs to the Claude desktop app, which uses its own address")
        if any(env.get(k) for k in route._CLOUD):
            found.append("a cloud provider (Bedrock, Vertex or Foundry) is switched on in this shell")
        for name in ("settings.json", "settings.local.json"):
            try:
                url = (json.loads((Path.cwd() / ".claude" / name).read_text(encoding="utf-8")).get("env") or {}).get("ANTHROPIC_BASE_URL")
            except (OSError, ValueError, AttributeError):
                continue
            if url and not route._OURS.match(str(url)):
                found.append(f".claude/{name} in this folder sets its own address, which wins for sessions here")
    elif agent == "grok":
        if env.get("XAI_API_KEY"):
            found.append("XAI_API_KEY is set in this shell, so Grok uses the API directly")
        if env.get("GROK_CLI_CHAT_PROXY_BASE_URL") and not route._OURS.match(env["GROK_CLI_CHAT_PROXY_BASE_URL"]):
            found.append("GROK_CLI_CHAT_PROXY_BASE_URL is set in this shell and wins over the config file")
    elif agent == "antigravity" and not route._OURS.match(env.get("CLOUD_CODE_URL") or ""):
        found.append("this terminal does not have the address yet: open a new one before you start agy")
    return found


def probe(agent: str) -> List[str]:
    """Does the address in the agent's own settings reach our running proxy?"""
    state, out = route._read(), []
    for path in (state.get("paths") or {}).get(agent, []):
        try:
            ours = route._OURS.search(Path(path).read_text(encoding="utf-8"))
        except OSError:
            ours = None
        port = int(re.search(r":(\d+)/", ours[0])[1]) if ours else 0
        out.append(f"{path} no longer names the proxy" if not ours else
                   f"{path} names the running proxy" if route.healthy({**state, "port": port}) else
                   f"{path} names port {port}, where the proxy does not answer")
    return out


def preview(agents: List[str]) -> int:
    """``connect --dry-run``: the lines that would go in, and nothing written or started."""
    port = int(route._read().get("port") or route.DEFAULT_PORT)
    for agent in agents:
        if agent == "claude" and agent not in route.connected() and _shell_gateway():
            print(_GATEWAY.format(NAMES[agent]))
            continue
        paths = route._configs(agent)
        if not paths:
            print(f"{NAMES[agent]}: not connected, "
                  f"{WHY['shell' if agent == 'antigravity' and route.shell_profile() is None else 'no_config']}.")
        for path in paths:
            try:
                text = path.read_text(encoding="utf-8") if path.exists() else ""
                new, why = route._EDIT[agent](text, f"http://127.0.0.1:{port}{route.PREFIX}{agent}")
            except Exception:
                new, why = "", "unreadable"
            if why:
                print(f"{NAMES[agent]}: {path} would be left alone, {WHY.get(why, why)}.")
                continue
            added = [ln for ln in new.splitlines() if ln not in text.splitlines() and ln.strip(" \t{},")]
            print(f"{NAMES[agent]}: {path} would get" + "".join(f"\n    {ln.strip()}" for ln in added))
        for note in overrides(agent):
            print(f"  Note: {note}.")
    print("Nothing was changed. The port can differ if 7081 is taken when the proxy starts.")
    return 0


def _shell_gateway() -> bool:
    """This shell sends Claude Code to an address of the user's own. settings.json outranks
    the shell, so ours would move it, and the login it uses there, to the provider."""
    url = os.environ.get("ANTHROPIC_BASE_URL") or ""
    return bool(url) and not route._OURS.match(url) and not any(os.environ.get(k) for k in route._HOST)


_GATEWAY = ("{}: not connected, ANTHROPIC_BASE_URL already sends it to an address of its own, which was left "
            "alone. To connect it anyway, unset that first.")


def _org_keeps(agent: str) -> bool:
    """The organization routes this agent, or did when its policy could last be read."""
    want = route.desired()
    return agent in route.AGENTS and bool(want or (want is None and route._read().get("org")))


def rows() -> Dict[str, Any]:
    """Each agent here and whether it is connected, for the dashboard."""
    now, mine = (route.status(every=True) or {}).get("agents") or {}, route.connected()
    out = []
    for agent, name in NAMES.items():
        locked = _org_keeps(agent)
        if installed(agent) or agent in mine:
            on = agent in mine or locked
            state = str(now.get(agent) or "") if on else ""
            why = "" if not on or state in WORDS else WHY.get(state, "its settings do not name the proxy yet")
            out.append({"id": agent, "name": name, "on": on, "state": state, "why": why, "locked": locked})
    return {"up": route.healthy(), "agents": out}


def connect(agents: List[str], service: bool = True, mode: str = "", say: Callable[[str], Any] = print) -> int:
    from prismor.runtime.hooks import hook_installed
    # Before the proxy starts: its first check takes out the lines of an agent nobody asked for.
    before = route.connected()
    gateway = "claude" in agents and "claude" not in before and _shell_gateway()
    if gateway:
        say(_GATEWAY.format(NAMES["claude"]))
        agents = [a for a in agents if a != "claude"]
        if not agents:
            return 1
    route.change_connected(add=tuple(agents))
    at_login = install_service() if service else False
    if not route._wait(3 if at_login else 0.2):
        route._update(spawned_at=0)
        route._spawn()
        if not route._wait(20):
            say(f"The proxy did not start, so nothing was changed. Log: {route._file().with_suffix('.log')}")
            if not route.change_connected(drop=tuple(a for a in agents if a not in before)) and at_login:
                remove_service()
            return 1
    route._apply(route.desired())
    reasons, failed = route._read().get("reasons") or {}, []
    for agent in agents:
        why = [r for r in reasons.get(agent, ["no_config"]) if r]
        if why and len(why) == len(reasons.get(agent, ["no_config"])):
            failed.append(agent)
            say(f"{NAMES[agent]}: not connected, {WHY.get(why[0], why[0])}.")
            continue
        paths = route._read()["paths"][agent]
        say(f"{NAMES[agent]}: connected. Changed: {', '.join(paths)}")
        kept = [str(b) for b in (route.backup_of(agent, Path(p)) for p in paths) if b.exists()]
        if kept:
            say(f"  As it was before: {', '.join(kept)}")
        for note in overrides(agent):
            say(f"  Note: {note}.")
        if mode and agent in route.ENFORCE:
            route.set_enforce((agent,), mode == "enforce")
        elif mode == "enforce":
            say(f"  The proxy only masks and logs for {NAMES[agent]}: blocking there is for "
                  f"{' and '.join(NAMES[a] for a in route.ENFORCE)}.")
        if agent in route.enforced():
            say("  The proxy blocks what your policy blocks: prompts, tool calls the model asks for, "
                  "and tool results. A session stops if the proxy is not running.")
        elif agent not in ("claude", "codex") or not route._hooked(agent):
            if not hook_installed(agent, "global", Path.home()):
                say(f"  Secrets are masked, but nothing blocks its tool calls yet. To add that: "
                      f"prismor install-hooks --agent {agent} --scope global")
    if failed:
        route.change_connected(drop=tuple(a for a in failed if a not in before))
    if not route.connected():
        remove_service()
        return 1
    if len(failed) < len(agents):
        say("Restart open sessions, then check with: prismor proxy status")
        if "claude" in agents and "claude" not in failed:
            say("While connected, Claude Code turns off /remote-control and claude.ai connectors. "
                  "Sessions in the Claude desktop app go around the proxy.")
        if service and not at_login:
            say("The proxy could not be set to start at login here. After a restart, connect again.")
    return 1 if failed or gateway else 0


def disconnect(agents: List[str], say: Callable[[str], Any] = print) -> int:
    want = route.desired()
    kept = tuple(a for a in agents if _org_keeps(a))
    route.change_connected(drop=tuple(agents), still_on=kept)
    code = 0
    for agent in agents:
        if agent in kept:
            say(f"{NAMES[agent]}: your organization keeps it on the proxy." if want else
                  f"{NAMES[agent]}: left on the proxy. Your organization had it there, and its policy "
                  "cannot be read right now.")
            code = 1
            continue
        route.set_routes(None, (agent,))
        say(f"{NAMES[agent]}: disconnected. Open sessions change over when you restart them.")
        if agent == "antigravity":
            say("  Open a new terminal too: this one still has the old address.")
    left = route.connected()
    reasons = {a: r for a, r in (route._read().get("reasons") or {}).items()
               if a in left or (want is not False and a in route.AGENTS)}
    route._update(reasons=reasons, on=bool(reasons))
    if not left:
        remove_service()
    return code


def show(check: bool = False) -> int:
    now = route.status(every=True)
    up = "running" if route.healthy() else "not running"
    if up == "running" and not (now or {}).get("agents"):
        up += ", for sessions still open on it. It stops by itself after 8 unused hours"
    print(f"Proxy: {up}")
    for agent, name in NAMES.items():
        state = (now or {"agents": {}})["agents"].get(agent)
        if state:
            print(f"  {name}: {WORDS.get(state) or 'not connected, ' + WHY.get(state, state)}"
                  + (". The proxy blocks" if agent in route.enforced() and state in WORDS else ""))
            for line in [*probe(agent), *overrides(agent)] if check else []:
                print(f"    {line}")
        elif installed(agent):
            print(f"  {name}: not connected")
    if check:
        print("Nothing on this machine forces an agent through the proxy: it can still be started with "
              "other settings. To have macOS refuse its other connections: prismor proxy --lock-network -- <agent>")
    return 0


def main(argv: List[str]) -> int:
    if argv[0] == "status":
        return show("--probe" in argv[1:])
    if len(argv) == 1:
        show()
        here = [a for a in NAMES if installed(a)] if argv[0] == "connect" else list(route.connected())
        if here:
            print(f"\nName the agent: prismor proxy {argv[0]} {here[0]}"
                  + (f"  (or {', '.join([*here[1:], 'all'])})" if len(here) > 1 else ""))
        return 1
    p = argparse.ArgumentParser(
        prog=f"prismor proxy {argv[0]}", allow_abbrev=False,    # policy knows `--mode observe`, not `--mo`
        description="Agents: " + ", ".join(NAMES) + ", or all. Any other agent: prismor proxy -- <agent>")
    p.add_argument("agents", nargs="+", metavar="agent")
    if argv[0] == "connect":
        p.add_argument("--no-service", action="store_true", help="do not start the proxy at login")
        p.add_argument("--dry-run", action="store_true", help="show what would change, and change nothing")
        p.add_argument("--mode", choices=("observe", "enforce"),
                       help="enforce: the proxy also blocks (Claude Code and Codex). Default: as it was, observe at first")
    args = p.parse_args(argv[1:])
    agents: List[str] = []
    for raw in args.agents:
        name = ALIASES.get(raw.lower(), raw.lower())
        if name == "all":
            agents += [a for a in NAMES if installed(a)] if argv[0] == "connect" else route.connected()
        elif name in NAMES:
            if argv[0] == "connect" and not installed(name):
                print(f"{NAMES[name]} is not installed (no `{BINARIES.get(name, name)}` on PATH).")
                return 1
            agents.append(name)
        elif name in OWN_PROTOCOL:
            print(f"The proxy cannot read `{raw}` traffic. Use hooks instead: "
                  f"prismor install-hooks --agent {OWN_PROTOCOL[name]} --scope global")
            return 1
        else:
            print(f"`{raw}` has no setting that sends it to the proxy with its normal login. "
                  f"Run it behind the proxy instead: prismor proxy -- {raw}")
            return 1
    agents = list(dict.fromkeys(agents))
    if not agents:
        print("No supported agent is installed." if argv[0] == "connect" else "Nothing is connected.")
        return 1
    if argv[0] == "connect" and args.dry_run:
        return preview(agents)
    return connect(agents, not args.no_service, args.mode or "") if argv[0] == "connect" else disconnect(agents)
