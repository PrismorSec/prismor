# Extended Capture

What Prismor records about each decision, so a session can be explained later
from its records alone: was that prompt Prismor's, who answered it, did the
check run before or after the command, what text matched, and why did the agent
carry on.

It changes what is recorded. It never changes what is allowed or blocked.

## Turning it off

On by default. The first of these that is set decides:

1. The org's signed policy (console: **Org settings → Telemetry privacy → Extended capture**).
2. `PRISMOR_TELEMETRY_EXTENDED_CAPTURE=0` on the machine.
3. `settings.telemetry.extended_capture: false` in `.prismor/policy.yaml`.

The org comes first so a file in a repository, which an agent can write, cannot
hide what a managed session did. Off, records are the ones Prismor sent before
this existed.

## What a record says

| Field (wire) | Console column | Values |
|---|---|---|
| `check_phase` | `checkPhase` | `pre` before the call ran, `post` after it. Empty on records that are not checks |
| `decision` | `decision` | `allowed`, `flagged` (a rule fired, the call ran), `ask`, `approved`, `denied`, `blocked`, `modified`, `deferred`, `withheld` (the call ran, its result was kept from the model), `refused` (Prismor allowed it, then the agent or the person at the agent's own prompt did not, so it never ran) |
| `decided_by` | `decidedBy` | `user`, `policy`, `admin`, `agent`. Empty on an unanswered ask, and when nobody can be named |
| `decision_basis` | `decisionBasis` | How that is known: see below |
| `decision_rule_id` | `decisionRuleId` | The rule that governed the call |
| `hook_scope` | `hookScope` | Which install decided: `global`, `project`, `system` |
| `prismor_version` | `runtimeVersion` | The version that was running |
| `parent_session_id` | `parentSessionId` | The session this one was started from, when known |
| `permission_mode` | `permissionMode` | The agent's mode for this call, as it names it: `default`, `plan`, `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions` |
| `effort` | `effort` | The agent's effort level |
| `prompt_id` | `promptId` | The prompt the call belongs to |
| `tool_duration_ms` | `toolDurationMs` | How long the tool ran, as the agent measured it: no permission prompt, no hooks. On the result's record |
| `matched_text` | `matchedText` | The phrases the semantic guard matched, with a little context. **Full capture only** |

`verdict` keeps its four values, because it is part of the
[chain hash](telemetry-receipts.md#layer-1-the-chain-hash). It is now stricter:
`blocked` means the call was prevented. An ask is `warned`; a hit found after
the call ran is `observed`. The other fields here are not covered by the chain
hash or the signature.

`decision_basis` values: `observe_mode`, `after_execution`, `paused`, `dry_run`,
`unlock_window`, `local_approval`, `approval_queue`, `approval_timeout`,
`no_prompt_surface` (policy says ask, this agent cannot, so it was refused),
`surface_unsupported`, `deferred_check`, `rewrite_failed`, and for the answer to
an ask: `executed` (the call ran, so someone approved it), `rejected` (the
agent's transcript says the person declined) and `not_run` (the call never ran
and nothing says who refused it, as in a headless run). For a call the agent
refused after Prismor allowed it, from Claude Code's transcript: `rejected` (the
person, at the agent's own prompt), `auto_mode`, `auto_mode_no_verdict` (auto
mode would not judge a call that a hook had changed), `agent_permission_rule`,
`other_hook` (another tool's hook) and `not_run` (cancelled). These are sent
under full capture only, because the unflagged call they are about is too.

Three record types exist only under extended capture. They are not findings and
do not count as tool calls:

| Type | What it is |
|---|---|
| `decision_outcome` | How an ask, or a call held for approval, ended, or that the agent refused a call Prismor allowed. Same `tool_use_id` as the call |
| `hook_decision` | What the second hook decided when a global and a project install both screened a call |
| `assistant_interim` | What the agent said between tool calls (Claude Code and Codex). **Full capture only** |

## Privacy

Decisions, phases, versions and ids are labels, so they are sent in redacted
mode. `matched_text`, `assistant_interim` and the words a person typed when
declining are captured text: they need full capture, go through the same secret
patterns and vault substitution as every other field, and are scrubbed **before**
they are cut to length. Matched text is at most 500 characters, a message 8,000.

## Explaining a session

The session page and `prismor session <url>` show all of this. In SQL, over the
console's `telemetry_events`:

```sql
-- 1. The timeline. Everything below is a filter on this.
SELECT ts, type, "toolName", "toolUseId", verdict, "checkPhase", decision, "decidedBy", "decisionBasis",
       "decisionRuleId", "hookScope", "runtimeVersion", "parentSessionId", "matchedText",
       left(coalesce(detail->>'command', detail->>'path', detail->>'prompt', detail->>'response'), 500) AS what
FROM telemetry_events
WHERE "orgId" = :org AND "sessionId" = :session AND type NOT IN ('agent_activity', 'llm_usage')
ORDER BY ts, "sessionSeq" NULLS LAST;

-- 2. Was that yes/no prompt Prismor's, and who answered what?
--    A call with no row here was not asked about by Prismor: the agent asked on its own.
SELECT a.ts AS asked, a."toolName", a.detail->>'command' AS command, a."decisionRuleId" AS rule, a."hookScope",
       coalesce(o.decision, 'unanswered') AS answer, o."decidedBy" AS by, o."decisionBasis" AS how,
       o.ts AS seen, o.detail->>'response' AS said
FROM telemetry_events a
LEFT JOIN telemetry_events o ON o."orgId" = a."orgId" AND o."sessionId" = a."sessionId"
     AND o."toolUseId" = a."toolUseId" AND o.type = 'decision_outcome'
WHERE a."orgId" = :org AND a."sessionId" = :session AND a.decision = 'ask' AND a.type <> 'hook_decision'
ORDER BY a.ts;

-- 3. Why did the agent carry on after a flag? When the check ran, what matched,
--    and the next thing the agent said.
SELECT f.ts, f."ruleId", f."checkPhase", f.decision, f."decisionBasis", f."matchedText",
       (SELECT n.detail->>'response' FROM telemetry_events n
        WHERE n."orgId" = f."orgId" AND n."sessionId" = f."sessionId" AND n.ts > f.ts
          AND n.type IN ('assistant_interim', 'assistant_response') ORDER BY n.ts LIMIT 1) AS said_next
FROM telemetry_events f
WHERE f."orgId" = :org AND f."sessionId" = :session AND f.decision = 'flagged' AND f.type <> 'hook_decision'
ORDER BY f.ts;

-- 4. Two installs on one call: did they agree?
SELECT p.ts, p."toolUseId", p."hookScope" AS first_hook, p.decision AS first, s."hookScope" AS second_hook, s.decision AS second
FROM telemetry_events p
JOIN telemetry_events s ON s."orgId" = p."orgId" AND s."sessionId" = p."sessionId"
     AND s."toolUseId" = p."toolUseId" AND s.type = 'hook_decision'
WHERE p."orgId" = :org AND p."sessionId" = :session AND p."checkPhase" = 'pre'
  AND p.type NOT IN ('hook_decision', 'decision_outcome')
ORDER BY p.ts;
```

## What it cannot say

- **The moment of the answer.** A dialog's answer is read from what followed, so
  `decision_outcome` is stamped when Prismor saw it: after the command finished
  (approved) or at the next hook (declined).
- **Whether a person or a setting approved.** If the agent's own configuration
  answers the dialog, the call runs and reads as approved by the user.
- **Mode, effort and run time for every agent.** Only Claude Code is known to
  send them; elsewhere the fields are empty. Refusals are read from Claude Code's
  transcript at the next hook, so one at the very end of a killed session is lost.
- **Text only a model judged.** When an LLM judge flags text that trips no phrase
  signal, there is no matched text, only the judge's reason.
- **The parent of a Claude Code session on macOS and Windows.** It is read from
  the environment Claude was started with, which only Linux exposes. A Claude
  subagent needs no parent id: it runs in its parent's session, and
  `subagentId` tells it apart.
- **Agents without a per-call id.** Asks on Cursor and Copilot are matched by the
  call's exact input. An ask there is only marked unanswered where the agent
  reports the end of a turn.
- **What other agents said between calls**, beyond what their own hooks report.
