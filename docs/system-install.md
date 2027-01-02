# System install (Linux, macOS and Windows fleets)

`prismor setup --scope global` hooks the agents of the user who runs it. An
MDM or config-management tool runs as root (or SYSTEM), so that covers the
admin and nobody else. A **system install** is one admin install that screens
every user on the machine, and that those users can't switch off.

```bash
# Linux, as root (MDM / Ansible / cloud-init)
python3 -m venv /opt/prismor
/opt/prismor/bin/pip install prismor
/opt/prismor/bin/prismor setup --system --mode enforce --recommended
/opt/prismor/bin/prismor enroll <TOKEN>          # optional: link the machine to your org
```

```powershell
# Windows, elevated or as SYSTEM (Intune, SCCM, GPO startup script)
py -3 -m venv "C:\Program Files\Prismor"
& "C:\Program Files\Prismor\Scripts\pip.exe" install prismor
& "C:\Program Files\Prismor\Scripts\prismor.exe" setup --system --mode enforce --recommended
& "C:\Program Files\Prismor\Scripts\prismor.exe" enroll <TOKEN>
```

Packaged installers that carry their own Python, with step-by-step MDM setup: [Deploy with Jamf Pro](deploy-jamf.md) (macOS `.pkg`), [Deploy with Intune](deploy-intune.md) (Windows `.intunewin`, also SCCM/GPO) and [Deploy with Workspace ONE](deploy-workspace-one.md) (both).

For a fleet, mint a **fleet token** in the console (Devices → Fleet token):
one token, a use limit and an expiry, redeemed by every machine the script
runs on.

No user needs to run anything. The next time anyone on the machine starts
Claude Code, Codex, Grok Build (Cursor), Gemini CLI or Copilot CLI, its tool calls go through Prismor.

## What it writes

| Linux | macOS | Windows | What |
|---|---|---|---|
| `/etc/claude-code/managed-settings.d/50-prismor.json` | `/Library/Application Support/ClaudeCode/managed-settings.d/50-prismor.json` | `C:\Program Files\ClaudeCode\managed-settings.d\50-prismor.json` | Claude Code hooks. A drop-in, so an existing `managed-settings.json` is left alone. |
| `/etc/codex/requirements.toml` | `/etc/codex/requirements.toml` | `C:\ProgramData\OpenAI\Codex\requirements.toml` | Codex managed hooks, with `[features].hooks = true` pinned. Added as a marked block, so an org's own requirements stay as they are. |
| `/etc/cursor/hooks.json` | `/Library/Application Support/Cursor/hooks.json` | `C:\ProgramData\Cursor\hooks.json` | Grok Build (Cursor) enterprise hooks (merged with any already there) |
| `/etc/gemini-cli/settings.json` | `/Library/Application Support/GeminiCli/settings.json` | `C:\ProgramData\gemini-cli\settings.json` | Gemini CLI system settings (merged) |
| `/etc/github-copilot/policy.d/50-prismor.json` | `/etc/github-copilot/policy.d/50-prismor.json` | `C:\ProgramData\GitHub\Copilot\policy.d\50-prismor.json` | Copilot CLI policy hooks. A file of our own, so other policy files in the folder are left alone. |
| `/etc/prismor/` | `/Library/Application Support/Prismor/` | `C:\ProgramData\Prismor\` | Marker (`system.json`), rule selection (`policy.yaml`), the hook launcher, the device identity and the org policy cache |
| systemd `prismor-sync.timer` | launchd `/Library/LaunchDaemons/dev.prismor.system-sync.plist` | scheduled task `Prismor System Sync` (SYSTEM) | Runs `prismor system-sync` every minute |
| | | scheduled task `Prismor WSL Sync` (signed-in user) | Installs Prismor inside running WSL2 distros every 10 minutes ([WSL](#wsl-windows)) |

Everything is admin-owned and readable by every user, except the device key.
On Windows, `C:\ProgramData\Prismor` gets an explicit ACL (SYSTEM and
Administrators full control, Users read): by default any user may *create*
files in a ProgramData subfolder, which here would mean writing your own
`pause.json`. The folder paths come from the Windows known-folder API, so
repointing `%ProgramData%` changes nothing.

- **Claude Code** ranks managed settings above everything else and merges
  their hooks with the user's. A user's `"disableAllHooks": true` does not
  unload them.
  This is also the answer to a repo that ships its own `.claude/settings.json`
  with `disableAllHooks` or an `env` that repoints `ANTHROPIC_BASE_URL`: those
  override a user-scope install and a user's base URL alike (seen live on
  2.1.345, headless). Per Claude Code's settings precedence a managed hook and
  a managed `env.ANTHROPIC_BASE_URL` win over the repo's; we have not yet run
  that against the real managed path. `prismor doctor` and Claude's
  SessionStart notice name such a repo file, and `prismor proxy -- claude`
  refuses to start in enforce when one reroutes the model traffic.
- **Copilot CLI** loads policy hooks before all others, in every folder,
  trusted or not. `disableAllHooks`, which a repo can set in
  `.github/copilot/settings.json`, `.github/copilot/settings.local.json` or
  the two `.claude/` files, turns off a per-user hook but not this one. A deny
  from Prismor wins over a managed `permissions.allow` rule. On Linux and
  macOS root must own the file, nobody else may write it, and it can't be a
  symlink. Otherwise Copilot skips it without a message and calls run
  unscreened, so check with `prismor doctor`, which fails on all three.
  GitHub's limit to know about: a policy hook that times out (30 seconds) lets
  the call through. Only Copilot CLI reads this folder, not the Copilot cloud
  agent. Tested live on Linux (CLI 1.0.129); the macOS and Windows paths are
  from [GitHub's hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference#policy-hooks).
- **Admin settings that load managed hooks only** (`allowManagedHooksOnly` for
  Claude Code and Copilot CLI, `allow_managed_hooks_only` for Codex) stop a
  per-user Prismor hook from loading. The machine-wide hooks on this page are
  the managed ones. `prismor doctor` reports this when the
  setting is in a file on the machine; settings pushed from a vendor's server
  are not on disk, so it cannot see those.
- **Codex** treats hooks from its system `requirements.toml` as managed:
  trusted by policy (no per-user `/hooks` trust step), and still on when a
  user sets `[features] hooks = false`. An org file that pins `hooks = false`
  wins the same way, and `prismor doctor` says so. If the org's file already declares
  `[features]` or `[hooks]`, TOML can't hold a second copy, so setup leaves the
  file alone, skips Codex and prints the block to merge by hand.
- **Grok Build (Cursor)** documents enterprise hooks as highest priority, run alongside
  the user's, with any deny winning.
- **Gemini CLI** ranks system settings above user and project settings; its
  docs don't say whether hook lists merge across levels.

Other agents (Windsurf, OpenCode, …) have no machine-wide hook location
that Prismor writes yet; they still need a per-user `prismor setup --scope global`.

## WSL (Windows)

Every agent reads policy from the OS it runs on, so Claude Code, Codex,
Cursor or Gemini CLI inside a WSL distro reads the distro's
`/etc/claude-code`, `/etc/codex` and so on. The Windows files above don't
reach them. A Windows system install covers WSL the way endpoint agents
such as Aikido Device Protection do: by installing its Linux side inside
each distro.

- **Who runs it:** the scheduled task `Prismor WSL Sync`, which runs as the
  signed-in user (BUILTIN\Users, not elevated) at logon and every 10 minutes.
  WSL distros are registered per user, so a task running as SYSTEM sees none.
  `wsl -u root` needs no Windows admin rights.
- **Which distros:** running WSL2 distros only. A stopped distro is never
  started. WSL1 is skipped, and so are `docker-desktop`, `rancher-desktop` and
  `podman-machine-*`.
- **What it installs:** the Linux system install from the top of this page,
  as root inside the distro. The Windows package carries a pinned Linux
  runtime, which is copied into the distro and unpacked as `/opt/prismor`, so
  the distro needs no Python or network. Without it (a wheel install, a
  package built with `--no-wsl`, or an arm64 distro), a venv at `/opt/prismor`
  gets `prismor==<the Windows version>` from PyPI, which needs `python3` with
  `venv` and PyPI access; otherwise the distro is reported as `no_python` or
  `error`. Then `prismor setup --system` runs with the Windows install's mode.
  The Windows `policy.yaml`, the signed org policy and the public device
  identity are copied verbatim; the device key is not. Agents whose
  machine-wide hook file in the distro doesn't route to Prismor are reported
  as `unhooked`. Details: [WSL2 coverage](deploy-wsl.md).
- **When:** a healthy distro (same version, mode and policy, Claude Code
  drop-in present) is left alone. At most one distro is installed per pass.
  A failed install is retried after 10, 20, then 30 minutes.
- **Check it:** `prismor wsl-sync --force` from the user's own Windows shell
  prints one line per distro. The last report is in the user's
  `%USERPROFILE%\.prismor\wsl.json`. Inside the distro, run `/status` in
  Claude Code; it should list `/etc/claude-code` among its setting sources.
- **Turn it off:** `prismor setup --system --no-wsl` (or `install.ps1 -NoWsl`).
  A later re-run of setup keeps that choice. Turning it off, or uninstalling
  on Windows, leaves what is already installed inside distros. Remove it
  there with `sudo /opt/prismor/bin/prismor uninstall-hooks --scope system
  --agent all`, then `sudo rm -rf /opt/prismor /etc/prismor`.

Root inside a WSL distro is usually the developer, and Microsoft does not
support controlling it from Windows. So the WSL layer can be detected when it
is tampered with, but it is not locked: the next pass reinstalls it.

**Claude Code's `wslInheritsWindowsSettings`.** When an org sets this key,
Claude Code in WSL reads the Windows policy instead of `/etc/claude-code`.
Prismor's Windows hook command is a Windows path. It cannot start under WSL's
`sh -c`, and the in-distro hooks would be ignored. So Prismor does not set
the key itself, and `wsl-sync` warns when this machine's HKLM policy or
`C:\Program Files\ClaudeCode` files set it. Keep WSL interop on, because
Claude Code reads inherited policy through `reg.exe` and `/mnt/c`.

Inside WSL, device status reports `platform: "wsl"` with the distro name,
not `linux`.

## What users can no longer change

Once the marker exists, everything that could weaken screening is the admin's:

- **Rule selection:** a user's `~/.prismor/policy.yaml` is ignored, and so is
  a repo's `.prismor/policy.yaml` (anyone can write one), unless the admin's
  policy sets `settings.allow_project_policy: true`.
- **Pause, unlock, floor-off:** `prismor pause` / `pause --indefinite` / `resume` and
  the unlock password are admin-only; an admin pause applies to every user.
- **Per-agent mode:** a local `agents.yaml` can tighten an agent but can't
  switch it to `observe`.
- **Workspace scope:** no workspace can be declared personal, so org policy
  applies everywhere on the machine.
- **One-shot approvals:** a user can't approve their own agent's blocked call
  from their terminal; the block message tells them to ask an admin.
- **The device key:** readable only by root / SYSTEM and Administrators.

`PRISMOR_HOME` still moves a user's working state (session store, caches),
but none of the above.

## The device key and `system-sync`

Users' hooks can't read the key, so they never talk to the control plane.
They read a key-less `identity-public.json`, which is enough to know the
machine is enrolled and to apply the org policy, and they spool telemetry in
their own `~/.prismor`. `prismor system-sync`, run every minute by the timer
or scheduled task, pulls the signed org policy into the system folder (every
user's hook verifies the signature before applying it) and uploads every
user's spooled telemetry with the device key. On Linux and macOS it works in
each `~/.prismor` as that home's owner, never as root, so a link a user puts
there cannot reach a root-owned file.

## Requirements and checks

- Linux or macOS as root (`sudo prismor setup --system`), or Windows elevated / as SYSTEM. Setup refuses otherwise.
- The interpreter and package must be reachable by every user, or their
  agents can't start the hook. Setup refuses a venv under `/root`, `/home` or
  `C:\Users`, and on Linux one built under `umask 077` (fix:
  `chmod -R a+rX /opt/prismor`).
- On Linux, directories setup creates are 0755 and files 0644 whatever the
  umask; it re-checks every file before reporting success.

For a detection or compliance script:

```bash
prismor enroll-status   # exit 0 = enrolled (or control plane unreachable), 1 = not enrolled / revoked
```

## Remove

### System-wide install (run as root / elevated admin)

```bash
# macOS (or run /opt/prismor/bin/prismor-uninstall if installed via the .pkg)
sudo prismor uninstall-hooks --scope system --agent all   # removes system hooks + launchd sync plist
sudo rm -rf "/Library/Application Support/Prismor" /opt/prismor
sudo pkgutil --forget dev.prismor.system

# Linux
sudo prismor uninstall-hooks --scope system --agent all   # removes system hooks + systemd prismor-sync.timer
sudo rm -rf /etc/prismor /opt/prismor
```

```powershell
# Windows (elevated PowerShell / SYSTEM, or run uninstall.ps1)
& "$env:ProgramFiles\Prismor\current\python.exe" -m prismor.runtime.immunity_cli uninstall-hooks --scope system --agent all
Remove-Item -Recurse -Force "$env:ProgramFiles\Prismor", "$env:ProgramData\Prismor"
```

These run without a terminal as an admin.

### Also remove any pre-existing per-user or per-project Prismor files

If Prismor was previously installed at user/global or repo scope on the machine
(remove every hook before deleting `~/.prismor`, or Claude Code will
[refuse every prompt](faq.md#how-do-i-uninstall-prismor)):

```bash
prismor uninstall-hooks --scope global --agent all
prismor cloak uninstall --scope global --agent all
prismor uninstall-hooks --scope project --agent all       # run inside any repo with project hooks
prismor cloak uninstall --scope project --agent all
prismor logout
rm -rf ~/.prismor .prismor .prismor-warden
pipx uninstall prismor                                    # or: pip uninstall prismor / uv tool uninstall prismor
```

## Limits

- A user who relocates `PRISMOR_HOME` spools telemetry where `system-sync`
  doesn't look; their screening is unaffected.
- Users can't file console approval or exemption requests themselves (that
  needs the key); an admin does it for them.
