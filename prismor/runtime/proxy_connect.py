"""``prismor proxy connect <agent>``: keep a coding agent on the local proxy.

The routing itself is enterprise/proxy_route.py, the same code an org policy
drives. This adds what a person needs: which agents are here, a service that
starts the proxy at login (an agent whose proxy is down cannot reach its model,
and some call out before any hook runs), and plain words about the result.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List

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
}
# Not plain "prismor-proxy": people already run `prismor proxy` from a service of that name.
LABEL = "dev.prismor.proxy-connect"


def installed(agent: str) -> bool:
    return bool(shutil.which(BINARIES.get(agent, agent)))


# ── start at login ──────────────────────────────────────────────────────────

def _service_file() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library/LaunchAgents" / f"{LABEL}.plist"
    return Path.home() / ".config/systemd/user/prismor-proxy-connect.service"


def _environment() -> dict:
    """What the proxy needs from this shell: a login service inherits none of it.
    It rewrites the agents' files too, so it must find the same ones: without SHELL,
    say, it would put Antigravity's line in ~/.bashrc beside the one in ~/.zshrc."""
    names = ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "HOME", "SHELL", "ZDOTDIR",
             "CLAUDE_CONFIG_DIR", "CODEX_HOME", "T3CODE_HOME")
    keep = {k: v for k, v in os.environ.items() if k.upper() in names and v}
    return {**keep, "PRISMOR_HOME": str(route._identity.prismor_home())}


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
                         f"ExecStart={' '.join(map(quote, cmd))}\n{env}Restart=on-failure\n\n"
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

def connect(agents: List[str], service: bool = True) -> int:
    from prismor.runtime.hooks import hook_installed
    at_login = install_service() if service else False
    if not route._wait(3 if at_login else 0.2):
        route._update(spawned_at=0)
        route._spawn()
        if not route._wait(20):
            print(f"The proxy did not start, so nothing was changed. Log: {route._file().with_suffix('.log')}")
            if at_login and not route.connected():
                remove_service()
            return 1
    before = route.connected()
    route._update(connected=list(dict.fromkeys([*before, *agents])))
    route._apply(route.desired())
    reasons, failed = route._read().get("reasons") or {}, []
    for agent in agents:
        why = [r for r in reasons.get(agent, ["unreadable"]) if r]
        if why and len(why) == len(reasons.get(agent, [""])):
            failed.append(agent)
            print(f"{NAMES[agent]}: not connected, {WHY.get(why[0], why[0])}.")
            continue
        print(f"{NAMES[agent]}: connected. Changed: {', '.join(route._read()['paths'][agent])}")
        if agent == "antigravity":
            print("  Open a new terminal before you start agy.")
        if agent not in ("claude", "codex") or not route._hooked(agent):
            if not hook_installed(agent, "global", Path.home()):
                print(f"  Secrets are masked, but nothing blocks its tool calls yet. To add that: "
                      f"prismor install-hooks --agent {agent} --scope global")
    if failed:
        route._update(connected=[a for a in route.connected() if a not in failed or a in before])
    if not route.connected():
        remove_service()
        return 1
    if len(failed) < len(agents):
        print("Restart open sessions, then check with: prismor proxy status")
        if "claude" in agents and "claude" not in failed:
            print("While connected, Claude Code turns off /remote-control and claude.ai connectors. "
                  "Sessions in the Claude desktop app go around the proxy.")
        if service and not at_login:
            print("The proxy could not be set to start at login here. After a restart, run this command again.")
    return 1 if failed else 0


def disconnect(agents: List[str]) -> int:
    want = route.desired()
    route._update(connected=[a for a in route.connected() if a not in agents])
    code = 0
    for agent in agents:
        if want and agent in route.AGENTS:
            print(f"{NAMES[agent]}: your organization keeps it on the proxy.")
            code = 1
            continue
        route.set_routes(None, (agent,))
        print(f"{NAMES[agent]}: disconnected. Open sessions change over when you restart them.")
        if agent == "antigravity":
            print("  Open a new terminal too: this one still has the old address.")
    left = route.connected()
    reasons = {a: r for a, r in (route._read().get("reasons") or {}).items()
               if a in left or (want is not False and a in route.AGENTS)}
    route._update(reasons=reasons, on=bool(reasons))
    if not left:
        remove_service()
    return code


def show() -> int:
    now = route.status(every=True)
    up = "running" if route.healthy() else "not running"
    if up == "running" and not (now or {}).get("agents"):
        up += ", for sessions still open on it. It stops by itself after 8 unused hours"
    print(f"Proxy: {up}")
    words = {"routed": "connected, traffic seen in the last 24 hours",
             "waiting": "connected, no traffic yet",
             "partial": "connected, but some sessions went around the proxy",
             "bypassed": "connected, but its sessions went around the proxy"}
    for agent, name in NAMES.items():
        state = (now or {"agents": {}})["agents"].get(agent)
        if state:
            print(f"  {name}: {words.get(state) or 'not connected, ' + WHY.get(state, state)}")
        elif installed(agent):
            print(f"  {name}: not connected")
    return 0


def main(argv: List[str]) -> int:
    if argv[0] == "status":
        return show()
    if len(argv) == 1:
        show()
        here = [a for a in NAMES if installed(a)] if argv[0] == "connect" else list(route.connected())
        if here:
            print(f"\nName the agent: prismor proxy {argv[0]} {here[0]}"
                  + (f"  (or {', '.join([*here[1:], 'all'])})" if len(here) > 1 else ""))
        return 1
    p =argparse.ArgumentParser(
        prog=f"prismor proxy {argv[0]}",
        description="Agents: " + ", ".join(NAMES) + ", or all. Any other agent: prismor proxy -- <agent>")
    p.add_argument("agents", nargs="+", metavar="agent")
    if argv[0] == "connect":
        p.add_argument("--no-service", action="store_true", help="do not start the proxy at login")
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
    return connect(agents, not args.no_service) if argv[0] == "connect" else disconnect(agents)
