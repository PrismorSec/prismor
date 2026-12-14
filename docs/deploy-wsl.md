# WSL2 coverage (Windows)

A WSL distro is a Linux machine. Claude Code, Codex, Cursor and Gemini CLI
running in WSL read the distro's `/etc` (`/etc/claude-code/managed-settings.d/`,
`/etc/codex/requirements.toml`, ...), not the `C:\Program Files\ClaudeCode` and
`C:\ProgramData` files the Windows system install writes. Without WSL
coverage, an agent started from a WSL terminal, or from VS Code in a WSL
window, runs unscreened.

The [Windows package](deploy-intune.md) covers WSL2 the way endpoint agents
such as Aikido do: it installs Prismor's Linux side inside every running WSL2
distro and keeps it current. [System install: WSL](system-install.md#wsl-windows)
has the short version; this page is the detail.

## How it works

| Step | What happens |
|---|---|
| Schedule | `setup --system` registers the task `Prismor WSL Sync`. It runs `prismor wsl-sync` as **each signed-in user** (BUILTIN\Users, not elevated), at logon and every 10 minutes. `wsl.exe` refuses to run as SYSTEM (`WSL_E_LOCAL_SYSTEM_NOT_SUPPORTED`), and distros are registered per user, so the SYSTEM sync task can't do this. |
| Find | `wsl.exe -l --running -q` and `-l -v`. Only running WSL2 distros are touched; a stopped one is never started. WSL1, `docker-desktop`, `rancher-desktop` and `podman-machine-*` are skipped. |
| Install | As root in the distro (`wsl.exe -d <distro> -u root`). The package carries a pinned Linux runtime (`C:\Program Files\Prismor\wsl\prismor-linux-x86_64.tar.gz`, Python included). When the distro's Prismor is missing or out of date, that file is copied in over stdin, checked against its SHA-256 and unpacked as `/opt/prismor`, replacing the old one in a single move. The distro needs no network, Python or `/mnt/c`, only `tar` and `gzip`. Then `prismor setup --system --mode <the Windows mode>` writes the machine-wide hook files. |
| Fallback | Without the runtime (a package built with `--no-wsl`, a wheel install, or an arm64 distro), the distro gets a venv at `/opt/prismor` and `prismor==<the Windows version>` from PyPI, so it needs `python3` with `venv` and PyPI access. |
| Policy | Every pass compares and, if different, copies the Windows rule selection (`policy.yaml`, in enforce mode), the signed org policy (`remote-policy.yaml`, `.sig`, `.meta.json`) and the public device identity (`identity-public.json`) into the distro's `/etc/prismor`. The org policy is signed, so an edited copy fails verification. The device key (`identity.json`) never leaves Windows. If Windows sees the device as revoked, the org policy is removed from the distro too. |
| Pace | A healthy distro (same version, mode, policy and org policy, Claude Code drop-in present) is left alone. At most one distro is installed per pass, and the runtime is copied only for that one. A failed install is retried after 10, 20, then 30 minutes. |
| Report | Each pass writes `%USERPROFILE%\.prismor\wsl.json`: one entry per distro with its status, and `unhooked` listing any agent (`claude`, `codex`, `cursor`, `gemini`) whose machine-wide hook file in the distro doesn't route to Prismor. The fleet inventory (`prismor discover wsl`, `install.ps1 -Discover`) runs as SYSTEM and reads every user's report: `wsl_unhooked`, `wsl_no_python`, `wsl_error`, `wsl_timeout`, or `wsl_not_reported` when no user's task has run yet. |

Check it as the user, from PowerShell:

```powershell
prismor wsl-sync --force    # one row per distro: healthy, installed, needs_install, no_python, error, skipped
```

Inside the distro, Claude Code's `/status` should list
`/etc/claude-code/managed-settings.d/50-prismor.json` among its setting
sources. Heartbeats sent from inside a distro report `platform: wsl` and the
distro name.

## Leave `wslInheritsWindowsSettings` off

With this key set, Claude Code in WSL reads the Windows policy (HKLM, then
`C:\Program Files\ClaudeCode`) instead of the distro's `/etc/claude-code`.
Prismor's own Windows drop-in counts as a Windows admin document, so the
in-distro hooks are ignored. WSL then runs the Windows hook command under
`sh -c`, where it cannot start. Prismor never sets the key, and `wsl-sync`
warns when this machine's policy sets it. Codex, Gemini CLI, Cursor and
Copilot have no such switch: in WSL they only ever read the distro.

## Requirements and limits

- WSL interop on (the default). The task drives the distro through `wsl.exe`.
- The bundled runtime is x86_64. On an arm64 distro the PyPI fallback applies.
- A distro is covered within 10 minutes of being started. One that only runs
  between two passes may run uncovered. A signed WSL plugin
  (`OnDistributionStarted`, the way Defender for Endpoint hooks WSL) would close
  that window and is not part of this release.
- Root in a WSL distro is usually the developer. They can remove `/opt/prismor`
  or the hook files. The next pass puts them back, and the inventory shows the
  gap until then.
- Hooks inside a distro screen and enforce. Their telemetry stays in the
  distro's `~/.prismor` spool, because the distro has no device key to upload with.
- Uninstalling the Windows package removes the task but not the copy inside each
  distro (`wsl.exe` can't run as SYSTEM). Remove it there with
  `sudo /opt/prismor/bin/prismor uninstall-hooks --scope system --agent all`, then
  `sudo rm -rf /opt/prismor /etc/prismor`.
- `install.ps1 -NoWsl` (or `setup --system --no-wsl`) turns WSL coverage off and
  leaves the runtime out. `build_package.py --no-wsl` builds a package without
  the runtime, which falls back to PyPI.
