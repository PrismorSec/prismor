# Second check

A second check lets a judge that you run on your own machine quiet a block
from a pattern rule. It can never add a block. It is off by default.

Use it when pattern rules stop harmless work too often: a clean-up of a build
folder that looks like a destructive command, or a test server on localhost
that looks like a reverse shell. The rules still run first and still record
every match.

## Turn it on

In `~/.prismor/policy.yaml` (or the system policy file):

```yaml
settings:
  second_check:
    enabled: true
    floor: false   # true: the judge may also quiet safety-floor rules
```

- A project policy file cannot turn it on. Any agent in the repo can write
  that file.
- On an enrolled device only the signed org policy can turn it on.
- An agent cannot edit your policy file; you change it after `prismor unlock`.

Then run a judge that listens on `second-check.sock` in the Prismor home
(`~/.prismor` unless `PRISMOR_HOME` is set). Prismor does not ship a judge.

## What happens on a call

1. The rules run as usual.
2. If the call would be blocked, and every finding that blocks it is one a
   judge may quiet, the hook sends one question to the socket.
3. If the answer is `{"quiet": true}`, those findings become observe findings
   marked `exempted: second-check`, and the call goes on. They stay in the
   session record.
4. Any other answer, no answer in 3 seconds, no socket, or no time left in the
   hook: the block stays.

## What a judge can never quiet

- Prismor's self-protection rules (its policy, hooks, audit trail, unlock).
- Agent-control and scoped-agent decisions.
- An org or owner decision: an exemption `deny` or `ask`, enforced egress.
- Rate and spend limits.
- Findings that do not come from a text pattern: installs, taint, integrity.
- Rule categories outside this list: `destructive_command`,
  `secret_exfiltration`, `remote_execution`, `rce_canary`,
  `privilege_escalation`, `dos_resource_exhaustion`, `persistence`,
  `db_modification`, `db_access`, `path_traversal`, `risky_write`,
  `reconnaissance`, `secret_access`.
- Safety-floor rules, unless `floor: true`.
- Calls made by a subagent.

## Protocol

One JSON line in, one JSON line out, over a unix socket:

```text
-> {"v": 1, "agent": "claude", "session_id": "...",
    "raw": {"transcript_path": "...", "tool_use_id": "...", "tool_name": "Bash",
            "tool_input": {"command": "..."}, "cwd": "..."},
    "findings": [{"ruleId": "...", "category": "...", "severity": "...", "title": "..."}]}
<- {"quiet": true}
```

The socket must be a socket file owned by you with no access for group or
others (mode `0600` or `0700`). Prismor ignores anything else at that path.
Unix sockets only, so the second check does nothing on Windows.

## Limits

- The judge decides how good this is. Test it on your own blocked calls and
  on attack commands before you set `floor: true`.
- A process that runs as you and is not screened by Prismor can put its own
  socket at that path when your judge is down. That is the same trust level
  as your policy file.
