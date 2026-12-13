# WSL2 coverage (Windows)

A WSL distro is a Linux machine. Claude Code, Codex, Cursor and Gemini CLI
running in WSL read the distro's `/etc` (`/etc/claude-code/managed-settings.d/`,
`/etc/codex/requirements.toml`, ...), not the `C:\Program Files\ClaudeCode` and
`C:\ProgramData` files the Windows system install writes. Without this, an
agent started from a WSL terminal, or from VS Code in a WSL window, runs
unscreened.

The [Windows package](deploy-intune.md) covers WSL2 itself, the way endpoint
agents such as Aikido do: it installs a Linux Prismor into every running WSL2
distro and keeps it current.

## How it works

| Step | What happens |
|---|---|
| Schedule | `setup --system` registers the task `Prismor WSL Sync`. It runs `prismor wsl-sync` as **each signed-in user** (principal: the Users group, least privilege), at logon and every 10 minutes. `wsl.exe` refuses to run as SYSTEM (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`), and distros are registered per user, so the SYSTEM sync task can't do this. Users can't edit or delete the task. |
| Find | `wsl.exe --list --verbose` and `--list --running --quiet`. Only running WSL2 distros are touched: opening a stopped one boots it. WSL1 and the vendor distros (`docker-desktop*`, `rancher-desktop*`, `podman-machine-*`, `wsl-vpnkit`) are skipped. |
| Install | As root in the distro (`wsl.exe -d <distro> -u root --exec /bin/sh -c ...`), the Linux runtime the package carries is streamed over stdin into `/opt/prismor/runtime/<version>`, then `prismor setup --system --mode <the Windows mode>` writes the machine-wide hook files. Offline: the distro needs no network, curl, Python or `/mnt/c`, only `tar` and `gzip`. One distro per run; a failed install retries with backoff, at most every 30 minutes. |
| Policy | Every run copies the Windows rule selection (`policy.yaml`), the signed org policy and the public device identity into the distro's `/etc/prismor`. The org policy is signed, so an edited copy fails verification. The device key never leaves Windows. |
| Report | Each user's result goes to `%USERPROFILE%\.prismor\wsl-coverage.json`. The fleet inventory (`prismor discover wsl`, `-Discover`) reads it from the SYSTEM side and reports every running distro that isn't covered (`wsl_uncovered`, `wsl_failed`, `wsl_conflict`, ...). Heartbeats sent from inside a distro report `platform: wsl` and the distro name. |

Check it as the user, from PowerShell:

```powershell
prismor wsl-sync          # one row per distro: covered, stopped, skipped, failed, ...
```

and inside the distro, with Claude Code's `/status`: `Setting sources` should
list `/etc/claude-code/managed-settings.d/50-prismor.json`.

## Leave `wslInheritsWindowsSettings` off

Claude Code has an opt-in key, `wslInheritsWindowsSettings`, that makes Claude
Code in WSL read the Windows policy chain (HKLM, then
`C:\Program Files\ClaudeCode`). When it is on, Claude Code in WSL skips the
distro's `/etc/claude-code` entirely whenever a Windows admin document exists,
and Prismor's own Windows drop-in is one. The hook WSL then runs is the Windows
command (`"C:\Program Files\Prismor\current\python.exe" ...`) under `sh -c`, which
can't start: with `onFailure: "block"` every tool call is refused, without it the
calls go through unscreened.

`prismor wsl-sync` reports this as `conflict` and fails until the key is removed
from `HKLM\SOFTWARE\Policies\ClaudeCode` and from every file under
`C:\Program Files\ClaudeCode`. Codex, Gemini CLI, Cursor and Copilot have no
such switch: in WSL they only ever read the distro.

## Requirements and limits

- WSL interop on (the default). The task drives the distro through `wsl.exe`.
- x86_64 distros. Windows on Arm distros (aarch64) are reported as `unsupported`.
- A distro is covered within 10 minutes of being started. One that only runs
  between two checks may run uncovered. A signed WSL plugin
  (`OnDistributionStarted`, the way Defender for Endpoint hooks WSL) would close
  that window and is not part of this release.
- Root in a WSL distro is the developer. They can remove `/opt/prismor` or the
  hook files; the next run puts them back and the gap shows in the inventory
  in the meantime. Lock the distro catalogue and WSL settings with the WSL Intune
  settings (`AllowWSL1`, `AllowCustomKernelConfiguration`, ...) for more.
- Hooks inside a distro screen and enforce. Their telemetry stays in the distro's
  `~/.prismor` spool: it has no device key to upload with.
- Uninstalling the Windows package removes the task but not the copy inside each
  distro (`wsl.exe` can't run as SYSTEM). Remove it there with
  `sudo prismor uninstall-hooks --scope system --agent all && sudo rm -rf /opt/prismor /etc/prismor`.
- `install.ps1 -NoWsl`, or building the package with `build_package.py --no-wsl`,
  turns all of this off.
