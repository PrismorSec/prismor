# Live telemetry

> **Prismor console feature.** This page needs a Prismor console account; the
> open-source runtime on its own does not include it.
> [Sign in to the console](https://prismor.dev/sign-in), then connect this
> machine as described in [Connecting to the platform](connecting-to-the-platform.md).

## The goal

An org admin opens **Admin → Activity** and sees their developers' AI-agent
security activity **stream in live, automatically** — no per-developer manual
steps, no refreshing. When a developer's Claude/Grok Build (Cursor)/etc. session triggers a
Prismor finding (a blocked `rm -rf`, a secret-exfil attempt, a risky MCP call),
it appears in the dashboard within seconds. Flagged and allowed calls that were
not blocked are sent in batches, within about a minute. Registered secrets are
stripped before anything leaves the machine.

Each record on that wire is a signed receipt. The format is specified in
[Signed Telemetry Receipts](telemetry-receipts.md) — canonical bytes, the two
integrity layers, and a reference verifier for consumers that are not Prismor.

## How it's supposed to work (the pipeline)

```
Developer's AI agent (Claude Code)
   │  every tool call fires a hook
   ▼
prismor hook-dispatch            ← the installed `prismor` runtime
   │  PolicyEngine evaluates the event → findings
   ▼
prismor telemetry sink            ← prismor/runtime/sinks.py _dispatch_prismor
   │  builds a secret-scrubbed record (prismor/runtime/enterprise/telemetry.py), uses the enrolled
   │  device key (~/.prismor/identity.json) → POST
   ▼
POST /api/telemetry/ingest        ← prismor-web, device-auth
   │  writes TelemetryEvent scoped to {org, user, device}
   ▼
Dashboard (AgentMonitoringView)   ← polls /api/telemetry/stats every 15s
   │  "Waiting for telemetry…" → live data, no refresh
```

For this to be automatic, the **code the hook runs** must contain the cloud
sink, and the machine must be **enrolled** (`prismor enroll <token>`).

This page is about the first-party control-plane sink. To send the same
findings to a SIEM or an OpenTelemetry collector instead of, or alongside, the
console, see [Telemetry sinks](telemetry-sinks.md).

## What gets uploaded

- **Blocked calls** upload immediately.
- **Flagged calls** are batched and sent about once a minute, or as soon as 50 are waiting.
- **Calls with no finding** are sent one by one when full content capture is on. When it is off, only their count is sent. Either way, **Tool calls inspected** on the dashboard counts every screened call, not only the flagged ones.

If the console can't be reached, records wait on the machine and go out with the next upload.

## Operational notes

- **Content:** new orgs start with full content capture on: records carry
  commands, destinations and paths, with registered secrets stripped. An admin
  can turn it off under **Org settings → Telemetry privacy → Full content
  capture**; records then carry only metadata and an `evidenceHash`.
- **Heartbeat:** `Device.lastSeenAt` updates on every upload; a device that
  stops reporting is the detectable signal (see the tamper analysis).
- **Offline:** uploads never block the agent. Records that can't be sent are
  kept and retried.
