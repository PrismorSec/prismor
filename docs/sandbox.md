# Prismor Sandbox

Prismor's policy engine decides whether a shell command may run. The sandbox decides what that command, and every process it starts, can touch while it runs. It uses the sandbox the OS already ships: Seatbelt on macOS, bubblewrap on Linux (Landlock where bubblewrap cannot start). Commands keep using your real toolchain (`npm`, `.venv`, `cargo`, `git`), and each one starts about 10 ms slower. Windows is not supported yet (see [Platforms](#platforms)).

```bash
prismor sandbox on
```

That's the only step. You don't add a new file, learn a new policy language or launch your agent differently. Every limit comes from the `.prismor/policy.yaml` you already have: `settings.sandbox` sets the files and network mode, and `settings.egress` sets which hosts are reachable.

## Why

Prismor judges what the agent asks to run. An allowed `npm install` is harmless as text, but its dependencies' postinstall scripts run with your full user account. They can read `~/.aws/credentials`, write a git hook that runs the next time you commit, or post your `.env` to a host nobody has heard of. The hook never sees any of that, because those scripts aren't tool calls. With the sandbox on, the OS holds them to the same limits as the command the agent typed.

## How a command flows

```
 Agent: Bash "npm install left-padder"
        │
        ▼
 ┌───────────────────────────────────────────────────────────────┐
 │ 1 · Prismor hook (policy engine)                              │
 │     rules, IAM, egress, supply chain ... → allow              │
 │     rewrite:  prismor sandbox run 3<<'__PRISMOR_SANDBOX_…__'  │
 │               npm install left-padder                         │
 │               __PRISMOR_SANDBOX_…__                           │
 └───────────────────────────────────────────────────────────────┘
        │  the command rides fd 3, never a process's argv
        ▼
 ┌───────────────────────────────────────────────────────────────┐
 │ 2 · macOS sandbox (Seatbelt), built from policy.yaml          │
 │     write   project, tmp, package caches                      │
 │     locked  .git/hooks .prismor .claude .vscode .mcp.json ... │
 │     hidden  ~/.aws ~/.kube ~/.docker ~/.netrc vault ...       │
 │     network loopback only (+ port 22 for git over SSH)        │
 │                                                               │
 │     npm install ──► postinstall.js                            │
 │                       ├─ read ~/.aws/credentials   ✗ EPERM    │
 │                       ├─ write .git/hooks/pre-commit ✗ EPERM  │
 │                       └─ POST x.attacker.io ─────┐            │
 └──────────────────────────────────────────────────│────────────┘
                                                    ▼
                  ┌───────────────────────────────────────────────┐
                  │ 3 · Egress proxy (loopback, inside the runner) │
                  │     registry.npmjs.org  ✓ on the allowlist     │
                  │     x.attacker.io       ✗ 403, logged          │
                  └───────────────────────────────────────────────┘
```

What the agent and you see in the command's output:

```
added 1 package in 2s
Error: EPERM: operation not permitted, open '/Users/you/.aws/credentials'
[prismor] sandbox: blocked x.attacker.io:443 (not on the egress allowlist)
```

The install still finishes, because the package itself downloaded from an allowed registry. Both attempts fail. The `[prismor] sandbox:` line is part of the tool output, so it's recorded with the session in the dashboard.

## When the sandbox refuses something

The kernel refuses inside the command's own process, so the agent only sees a line such as `Operation not permitted`. After each shell call, Prismor reads the output for sandbox refusals. When it finds one:

- **The agent is told** that the sandbox most likely caused it, what the limits are, and not to retry or work around it. This needs an agent that accepts context after a tool call.
- **It is recorded** as a `sandbox-denied` finding, so it shows in the session and the dashboard. It is a warning: the call is already over.

This is a text match. A command that prints such a line for another reason is reported too. Two kinds of everyday error are matched only where the sandbox explains them:

- `Permission denied` and `No such file or directory` (how a hidden path fails on Linux), when the line names a hidden path that exists.
- A failed name lookup, such as `Could not resolve host`, in rings 0 and 1, and in ring 2 on Linux.

## Try it before you turn it on

`try` runs one command sandboxed, whatever the workspace setting is. If the command fails, it says why:

```
$ prismor sandbox try -- npm test
[prismor] sandbox Seatbelt (macOS): writes: project, tmp, package caches · credential stores hidden · network through the egress allowlist
...
[prismor] exited 1 inside the sandbox. An "Operation not permitted" above means it touched a path the sandbox does not allow: add it to settings.sandbox.writable, or see docs/sandbox.md for rings.
```

Run your usual build, test and dev commands through `try`. Once they pass, run `prismor sandbox on`. Seatbelt has no "log what you would block" mode, so `try` is how you preview the sandbox.

## Check what it's doing

```
$ prismor sandbox status

  PRISMOR  sandbox status
  ──────────────────────────────────────────────────

  Sandbox:      on (enforce)
  Engine:       Seatbelt (macOS)
  Files:        enforced — writes: project, tmp, package caches
  Credentials:  enforced — cloud, registry and Prismor key stores hidden
  Network:      enforced — HTTP(S) through the proxy (egress allowlist on); direct ports 22
```

With the sandbox off, or in observe mode, the `Files`, `Credentials` and `Network` lines say so and show what enforce mode would apply. `Policy` lists the files in effect.

`prismor sandbox check` starts the engine with the flags a real run uses and prints PASS or FAIL. `prismor sandbox off` turns the sandbox off and leaves the rest of the block alone, so turning it back on later restores the same settings.

### Which folder `on` and `off` change

`prismor sandbox on` and `off` change one workspace: the folder's project root, or the one you pass with `--workspace`. They print its name. In your home folder they change your user policy (`~/.prismor/policy.yaml`), which applies in every folder that has no sandbox setting of its own:

```bash
prismor sandbox --workspace ~ off
```

Another layer can decide instead. On a [system install](system-install.md), project policy files are ignored unless `/etc/prismor/policy.yaml` sets `settings.allow_project_policy: true`. An organization policy with its own `settings.sandbox` also wins. In both cases the command changes nothing, names the policy in effect and exits 1.

If `off` seems to have no effect in Claude Code, check for `env.PRISMOR_WORKSPACE` in `~/.claude/settings.json`. Older versions wrote it when you ran a project install from your home folder, and it makes every Claude session use the home folder's policy. `prismor sandbox status` names it. The hook command is pinned too, so deleting the entry is not enough. Reinstall the hook, in the mode you use:

```bash
prismor install-hooks --agent claude --scope user --mode enforce
```

## Rings

A ring sets the workspace mount and the network mode together. If you set `network` or `workspace_mount` explicitly, that value wins over the ring.

| Ring | Project | Network | Use it for |
|---|---|---|---|
| `0` | read-only | none | review and inspection agents |
| `1` | writable | none | builds and tests that need no network |
| `2` (default) | writable | HTTP(S) through the egress allowlist, plus `direct_ports` | everyday coding agents |
| `3` | writable | open | work that needs raw sockets (databases, JVM tools that ignore proxy variables) |

In ring 2, the proxy follows your `settings.egress` exactly, the same way the hook does:

- **Allowlist off:** HTTP(S) reaches a built-in list of common developer hosts. Set `settings.sandbox.network: open` to reach any host.
- **Allowlist on in observe mode:** off-list hosts are let through and logged.
- **Allowlist on in enforce mode:** off-list hosts are blocked.

To hold commands to an allowlist:

```bash
prismor egress enable
prismor egress default deny
prismor egress allow registry.npmjs.org pypi.org files.pythonhosted.org github.com
prismor egress mode enforce
```

`prismor egress enable` starts the allowlist in observe mode, so off-list hosts are only logged until you run `prismor egress mode enforce`. Run `prismor egress report` first to see which hosts your commands reach.

## Configuration

```yaml
# .prismor/policy.yaml
settings:
  sandbox:
    enabled: true
    mode: enforce          # observe = configured, not confining
    ring: "2"
    writable: [../shared-cache]   # extra writable paths (relative = from the project root)
    hide: [.env, ~/.ssh]          # extra unreadable paths
    direct_ports: [22]            # ring 2 only: TCP ports reachable directly
```

The built-in lists:

| List | Paths |
|---|---|
| Writable | the project root (the git root above the agent's cwd), temp dirs, package caches (`~/.cache`, `~/Library/Caches`, `~/.npm`, `~/.yarn`, pnpm, bun, `~/.cargo/registry`, `~/go/pkg/mod`, Gradle, Maven) |
| Locked (read-only, even inside the project) | `.prismor`, `.git/hooks`, `.git/config`, `.git/commondir`, `.claude`, `.codex`, `.cursor`, `.gemini`, `.vscode`, `.github/hooks`, `.mcp.json`; in home: `~/.prismor`, `~/.ssh`, `~/.gnupg`, shell startup files, `~/.gitconfig`, LaunchAgents, autostart |
| Hidden (not readable) | `~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.kube`, `~/.docker`, `~/.netrc`, `~/.pypirc`, the cloak vault, Prismor's signing and pause keys and device identity, `.env` files outside the project (on Linux, those up to three folders deep in your home folder) |
| Unreachable sockets | Docker, Colima and OrbStack daemon sockets |

The project's own `.env` and, on macOS, `~/.ssh` stay readable by default, because dev servers load `.env` and `git push` reads your SSH key. Add them to `hide` for agents that don't need them. A bare `prismor status`, `prismor check` or `prismor query` runs outside the sandbox, because those commands read and write `~/.prismor`. `prismor supplychain` runs inside it, because it starts package managers.

## Set it for a team from the console

![The console's Shell sandbox editor: sandbox on, enforce mode, ring 2, .env hidden, port 22 direct](sandbox/console-shell-sandbox.png)

1. In the console, open **Policies**, open the policy that covers the devices, and open **Shell sandbox**.
2. Set the mode, ring and paths. The change is staged until you publish.
3. Enrolled devices pull the signed policy, usually within about 30 seconds while an agent is running. No action is needed on the device.

What a device does with it:

| Where the agent runs | Result with `mode: enforce` |
|---|---|
| Claude Code, Gemini CLI, Grok, or OpenCode with the plugin from a current `prismor install-hooks`, on macOS or Linux | Shell commands run inside the sandbox |
| Codex, Qwen Code or Muse Code with `PRISMOR_REWRITE_AUTO_APPROVE=1` | Shell commands run inside the sandbox |
| Codex, Qwen Code and Muse Code without that variable, Copilot CLI, OpenCode with an older plugin, Crush, Goose, Continue, Antigravity, OpenHands, Cursor, Windsurf, Kiro, Hermes, OpenClaw | **Every shell command is blocked** |
| Linux with neither a working `bwrap` nor Landlock (Linux 6.7+) | Shell commands are blocked |
| Windows | Commands run unconfined |

Prismor 1.80.7 and earlier does not block Cursor, Windsurf or Kiro CLI 2.x: their commands run unconfined, with no message. Upgrade those devices to 1.80.8 or later.

Before you publish:

- The organization policy applies only to organization-managed workspaces. Personal repositories keep their local setting.
- The organization's `settings.sandbox` block replaces the local block as a whole, including a person's own `hide`, `writable` and `outer` values. `prismor sandbox off` on the device does not override it.
- Check who uses which agent. Start with a policy that covers a few Claude Code users on macOS.
- `mode: observe` confines nothing and records no refusals, so it does not preview what enforce would refuse. Use `prismor sandbox try` for that.
- The console does not show which devices are confined. On a device, `prismor sandbox status` does.

## With Cloak

Claude Code runs PreToolUse hooks in parallel and keeps whichever rewrite finishes last, so the sandbox and the cloak hook can't both rewrite the same command. When the cloak hook is installed, it does both jobs, in this order:

```
 decloak.sh rewrite (one hook, one rewrite)
 ┌────────────────────────────────────────────────────────────┐
 │ scrub wrapper          ← masks secrets in output (outside) │
 │  └ placeholder resolve ← reads the vault (outside)         │
 │     └ prismor sandbox run 3<<'…'  ← OS sandbox starts here │
 │        └ your command  ← vault hidden, writes limited      │
 └────────────────────────────────────────────────────────────┘
```

Placeholders resolve, and output is scrubbed, outside the sandbox, where the vault is readable. The command itself runs inside the sandbox, where the vault is hidden. The resolved value reaches the command through a heredoc, never through argv. Hook-dispatch tells the cloak hook which projects have the sandbox on, through `~/.prismor/sandbox/active.tsv`. You don't need to configure anything.

## Platforms

On macOS, everything above is enforced by Seatbelt.

Windows has no sandbox. Commands run unconfined there, and Prismor does not block them for that reason.

On Linux, bubblewrap (`apt install bubblewrap`) enforces the same file and credential limits, with these differences:

- **Network.** Ring 2 runs the command in its own network namespace with loopback only. A bridge carries the proxy into it, and each new host is screened as a Prismor `network` event, so it shows in the session trail. `direct_ports` has no effect.
- **More credential stores are hidden by default.** For example, `~/.ssh`, `~/.gnupg`, `~/.npmrc` and `~/.config/gh` cannot be read.
- **Ring 3 is open.** No proxy runs and no proxy variables are set, as on macOS, so the allowlist does not apply to what a command connects to while it runs.
- **Protected paths must exist.** bubblewrap can only make an existing path read-only. If a command creates a protected path, Prismor removes it afterwards, reports it, and makes the command exit non-zero.
- **Ubuntu 23.10 and later** block unprivileged user namespaces by default (`kernel.apparmor_restrict_unprivileged_userns=1`). bubblewrap cannot start until an admin adds an AppArmor profile for it, so Prismor falls back to Landlock (below). `prismor sandbox check` shows which engine is in use.
- **Containers** usually mask `/proc`, and bubblewrap then fails with `Can't mount proc`. Start the container with `--security-opt systempaths=unconfined` (Docker) or `procMount: Unmasked` (Kubernetes). It must also allow user namespaces (Docker's default seccomp profile does not).

### Landlock fallback

When bubblewrap cannot start, Prismor uses Landlock instead. It needs no user namespace, no setuid and no root, only a Linux 6.7+ kernel with the Landlock LSM enabled (older Landlock cannot hold network traffic to the proxy, so it is not offered). It applies the same limits: credential stores are unreadable, writes go to the workspace, temp and caches, and TCP connections reach only the egress proxy. The differences:

- **Protected paths are restored, not denied.** Landlock cannot carve a read-only path out of a writable folder. Prismor copies the protected paths aside before the command and puts them back if it changed them, reports the revert, and makes the command exit non-zero. A child that detaches from the process group with `setsid()` can still write after the restore.
- **Only Prismor's config files in `.prismor` are watched**, not the whole folder, because Prismor writes its own state there during a run. bubblewrap makes the whole folder read-only.
- **UDP is not filtered**, so DNS lookups are not screened. A pathname unix socket such as `docker.sock` stays reachable.

## When the sandbox can't confine a command

In enforce mode a shell command runs inside the sandbox or it does not run. When Prismor can't confine a command, it blocks the command and runs nothing. These are the cases:

- The engine is missing or can't start (no `bwrap` and no Landlock, an AppArmor block with no Landlock to fall back on, `sandbox-exec` fails).
- The agent already runs inside another sandbox, and you have not chosen to rely on it (see [Running inside an outer sandbox](#running-inside-an-outer-sandbox)).
- The agent's hooks can't rewrite a command (see [Agents](#agents)).
- With Cloak installed, the sandbox settings for the project just changed. One call is blocked, and the agent is told to run it again.

The agent sees this message:

```text
Prismor sandbox: BLOCKED. The sandbox is on in enforce mode, but it cannot confine this command here: the sandbox engine is not available (bwrap not found). Nothing ran.
Only a person can change this, in their own terminal. The agent cannot:
  - see what is wrong and fix it:      prismor sandbox check
  - or run commands without the sandbox: prismor sandbox off
```

A bare `cd` and read-only `prismor` commands (`prismor status`, `prismor check`) still run, so the agent can tell you what is wrong.

Only a person can turn the sandbox off. `prismor sandbox off` refuses to run without a terminal (an agent's shell has none), unless a `prismor unlock` window is open. The `prismor-self-edit` rule also blocks an agent that runs `prismor sandbox off` in any form, or writes the Cloak sandbox index. Inside the sandbox, `.prismor/` is read-only, so the policy file can't be changed from a command either.

`settings.sandbox.mode: observe` keeps the old behavior: the runner says so on stderr and runs the command unconfined. Policy screening still applies. `prismor mode apply` on a host with no engine sets the mode's sandbox to `observe`, so a mode never blocks every command by accident.

## Running inside an outer sandbox

Some setups start the whole agent inside a sandbox. On macOS, Prismor detects this and, in enforce mode, blocks shell commands, because it usually cannot start its own sandbox inside another one.

If you want the outer sandbox to be the OS limit, set this in your user policy, `~/.prismor/policy.yaml`:

```yaml
settings:
  sandbox:
    outer: trust      # default: refuse
```

With `trust`:

- A command that is already inside a sandbox runs without Prismor's file, credential or network limits. Prismor does not check what the outer sandbox allows, so a weak one leaves the command weakly confined.
- Policy rules, egress screening in the hook and cloaking still apply. The sandbox egress proxy does not run.
- Outside an outer sandbox nothing changes: enforce still confines or blocks.

The key is read from your user policy, a system policy or a signed organization policy. A project's `.prismor/policy.yaml` cannot set it. If the organization policy has its own `settings.sandbox` block, that block decides, so put the key there.

Run `prismor sandbox status` from inside the outer sandbox to check. It prints `not used: this runs inside an outer sandbox`. From your own terminal it cannot see the agent's sandbox.

Limits:

- Detection works on macOS only. On Linux the key has no effect.
- The outer sandbox must let Prismor's hooks read and write `~/.prismor`.
- If your home directory is itself the workspace, the key is ignored.

## Agents

The hook rewrite works on agents whose PreToolUse hook can rewrite input: Claude Code, Gemini CLI, Grok, and OpenCode with the plugin from a current `prismor install-hooks`. Codex, Qwen Code and Muse Code need `PRISMOR_REWRITE_AUTO_APPROVE=1`, because their rewrite also approves the call. On other agents, including Cursor, Windsurf, Kiro, Copilot CLI, OpenClaw, Hermes and OpenHands, an enforced sandbox blocks their shell commands, because it cannot wrap them. Cursor is blocked at `beforeShellExecution`, Windsurf at `pre_run_command`. Use `mode: observe` there, or run commands yourself through `prismor sandbox run -- <command>`.

## Known limits

- **`cd` doesn't carry over.** A bare `cd dir` is left unwrapped so the agent's shell still changes directory. Inside a wrapped command, `cd` only lasts for that command.
- **The agent shell's own functions and aliases aren't available.** Each command runs in a fresh `$SHELL -c`.
- **macOS refuses setuid programs** (`sudo`, `ps`, `top`) inside Seatbelt.
- **Trusted daemons act outside the sandbox.** The Docker socket is blocked, but `open`, `osascript` and `launchctl` on macOS can still ask other processes to act for the command. The policy engine screens those commands by text.
- **DNS lookups still work in ring 2** on macOS and with the Landlock fallback, so data can leak through DNS queries at a few bytes per lookup.
- **Clients that ignore proxy variables can't reach the network in ring 2.** Add their port to `direct_ports`, or use ring 3.
- **An existing corporate `HTTPS_PROXY` isn't chained yet.** Use ring 3 behind one.
- **Background processes** that outlive the command lose the egress proxy when the command exits.
- **Denials are read from the command's output** (see [When the sandbox refuses something](#when-the-sandbox-refuses-something)), so a program that swallows the error is missed.
