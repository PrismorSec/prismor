# Pause, resume and login

Two machine-level commands that don't fit anywhere else: pausing enforcement
without uninstalling anything, and connecting the machine to the Prismor API
for the hosted judge.

## Pause and resume

```bash
prismor pause                    # stop blocking for 24h, keep screening and logging
prismor pause --for 2h --reason "release hotfix"
prismor pause --hard             # also lift the floor rules and allow self-edit (needs the unlock password)
prismor pause --indefinite       # stop blocking until you run prismor resume
prismor resume                   # start blocking again
```

`pause` suspends **enforcement only**. The hooks stay installed and every tool
call is still screened, recorded and sent to your sinks as if the workspace were
in observe mode, so nothing goes dark and the audit trail has no gap. A blocked
call while paused shows up as a finding that would have blocked.

The non-overridable floor keeps blocking while paused: destructive commands,
secret exfiltration, remote execution, privilege escalation and Prismor's own
self-protection rules (an agent rewriting its hooks or policy). A pause is for
getting work past a rule that is in your way, not for running `rm -rf /`. The
rules marked "Pinned" or "Always on" on the dashboard's Rules page are the ones that stay. An
agent you switched off also stays off, in a plain pause and in a hard one. This
is about calls the agent hooks check; the [MCP gateway](mcp-gateway.md) passes
every call through while Prismor is paused.

`prismor pause --hard` lifts the floor too, for when you really need it (for
example, generating a dataset of attack commands). It also lets agents edit
Prismor itself: its policy, hooks and settings. Prismor warns you when you run
it, because it covers every folder for the whole pause, and what an agent
changes stays changed after you resume. Like an unlock window, it also lets an
agent share a session publicly. For one edit, `prismor unlock` is narrower: one
folder, 3 minutes. The unlock password, signing keys, pause marker and audit
trail stay protected in both.

Self-edit stays blocked during a hard pause if your org turned it off, or once
the org's limit on unlock windows has passed. It also needs a pause signed with
your unlock password; one set before signed pauses existed has to be set again
with `prismor unlock --set-password`.

`prismor pause --hard` needs:

- a real terminal: an agent cannot run it, even inside a `prismor unlock` window;
- the unlock password, typed each time (set one with
  `prismor unlock --set-password`, or `--system-password` to verify against your
  OS login password; reset a forgotten one with
  `prismor unlock --reset-password`).

On a system-managed machine, run it as an admin (`sudo prismor pause --hard` on
macOS/Linux, or an elevated Administrator shell on Windows).

It expires like `pause` (24 hours, or `--for`), the console shows the device as
paused with the floor off, and an org pause never lifts the floor on its own.
If your device is already org-paused and you run `prismor pause --hard` locally,
floor rules lift for that local `--for` window while the org pause stays active;
`prismor resume` clears your local floor lift immediately (bringing floor rules
back on) while leaving the org pause intact.

- `pause` auto-resumes after 24 hours, or after `--for` (`30m`, `2h`, `1d`). The
  expiry is checked on every hook call, so protection comes back even if nobody
  runs `prismor resume`.
- `pause --indefinite` has no expiry — it lasts until `prismor resume`,
  and **floor rules stay on**. The older spelling `pause-hard` still works.
  To lift floor rules, use `prismor pause --hard` (always timed).
- `--reason` is shown in the console next to the device.
- `prismor status` shows `Paused: yes` while a pause is active.
- State lives in `~/.prismor/pause.json` (or `$PRISMOR_HOME/pause.json`).

**Agents can't pause Prismor.** `prismor pause` (any form) and `resume` are
self-protected: an agent that runs them is blocked, unless you have opened an
unlock window with `prismor unlock` or are in a `prismor pause --hard`. Run them
yourself in a terminal.

**Enrolled devices.** An admin can pause or resume a device from the console.
The command arrives in the signed policy:

- An org pause wins outright; `prismor resume` can't lift it.
- An org resume clears a local pause that is older than it, so an admin can
  bring back a machine they have no shell on. A later local `prismor pause`
  still applies.
- While paused, the device keeps sending a heartbeat on each prompt, so the
  console shows it as *paused* rather than idle.

To stop screening entirely for one agent, uninstall its hooks instead
(`prismor uninstall-hooks --agent <name>`).

### With no password set

`prismor setup` lets you skip the unlock password. Without one:

- Approvals are refused: `prismor approvals approve`, `prismor memory approve`
  and the like can't tell you from an agent, so they stop and ask you to set a
  password first.
- `prismor pause` checks only that it runs in a terminal. Prismor blocks an
  agent that types the command, but a determined agent can hide it in a script
  and fake a terminal, and get past that check.

Set one with `prismor unlock --set-password`. `prismor status` and the installer
remind you until you do.

## Login: the hosted judge

```bash
prismor login                    # opens a browser to approve this machine
prismor login --no-browser       # print the approval link instead
prismor login --set-judge        # also make the Prismor API this workspace's judge
```

`prismor login` connects this machine to the Prismor API with a device sign-in:
the CLI shows a short code, you approve that code in a browser where you're
signed in to Prismor, and the CLI receives a device key. The long device code it
polls with is never displayed.

The connection gives you the hosted [semantic judge](semantic-guard.md)
(`semantic_guard.provider: prismor`), with 1,000 free verdicts a month. To use
it in a workspace, pass `--set-judge`, or pick **Prismor API** as the judge in
`prismor setup`. `prismor status` shows how many verdicts are left this month.

| Flag | Effect |
|---|---|
| `--no-browser` | Print the approval link instead of opening a browser |
| `--label NAME` | Name shown for this machine (default: the hostname) |
| `--api-base URL` | Control-plane base URL (default: `$PRISMOR_API_BASE`) |
| `--force` | Replace the identity already stored on this machine |
| `--set-judge` | Also set `semantic_guard.provider: prismor` for this workspace |

Running `prismor login` on a machine that is already connected prints its
organization and remaining verdicts instead of signing in again.

Login stores the device key as this machine's identity, in the same file
`prismor enroll` uses (`~/.prismor/identity.json`, mode 0600), under your
account's organization. The machine is then connected like an enrolled device:
`prismor enroll-status` shows it and `prismor logout` removes it. To put a
machine under a team's organization with a token an admin minted, use
`prismor enroll <token>` instead; see
[Connecting to the platform](connecting-to-the-platform.md).

See also: [CLI reference](cli-reference.md) · [Semantic Guard](semantic-guard.md).
