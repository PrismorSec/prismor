# Connecting a Self-Hosted Runtime to the Prismor Platform

Prismor is open-core. The runtime ("Prismor"), the framework adapters, and the
YAML rule format in this repo are open and auditable. The **control plane**
(`prismor-web` — the org dashboard, the policy-signing private key, and the
premium feed) is proprietary. This document describes the *open client side* of
that link: how an enrolled Prismor install talks to the control plane, what it
trusts, and exactly what does and does not leave the machine.

See also: [docs/sdk-integration.md](sdk-integration.md)
(the runtime, not the SDK, is what connects).

Everything here is **opt-in**. On a plain install, `prismor/runtime/enterprise/*` is the
**client** side and a guarded no-op: `is_enrolled()` returns False and every
control-plane path short-circuits. Local protection — the 120+ default rules in
`prismor/runtime/default_policy.yaml` — is always on, enrolled or not.

## Connection lifecycle at a glance

```mermaid
sequenceDiagram
    participant Dev as Developer machine<br/>(Prismor, this repo)
    participant CP as Prismor control plane<br/>(prismor-web, proprietary)

    rect rgb(248, 250, 252)
    Note over Dev,CP: Enroll
    Dev->>CP: POST /api/devices/enroll<br/>{token, label, platform}
    Note right of CP: validate one-time token<br/>mint revocable device_key
    CP-->>Dev: {device_id, org_id, user_id,<br/>device_key, org_name}
    Note left of Dev: save_identity() 0600<br/>~/.prismor/identity.json
    end

    rect rgb(248, 250, 252)
    Note over Dev,CP: Hook-dispatch (hot path)
    Dev->>CP: GET /api/policy/version?applied=N
    CP-->>Dev: {version, profileId, fullCapture, ...}
    alt version changed
        Dev->>CP: GET /api/policy/resolve
        Note right of CP: SIGN policy with PRIVATE key<br/>(never leaves the control plane)
        CP-->>Dev: {yaml, signature}
        Note left of Dev: verify_and_load():<br/>openssl verify vs keys/public.pub<br/>fail ⇒ ignore, keep last good
    end
    Note left of Dev: evaluate_tool_call() ⇒ finding<br/>build_record() (redact) → assert_redacted()
    Dev->>CP: POST /api/telemetry/ingest<br/>{org_id, device_id, events[]}
    CP-->>Dev: store
    Dev->>CP: POST /api/telemetry/ingest (count only)<br/>heartbeat.maybe_flush()
    end

    Note over Dev,CP: on 401/403: the console's own error code ⇒ revoked, org policy stops, 1h backoff<br/>any other 401/403 (a proxy, a firewall) ⇒ 5 min backoff, last good policy stays enforced
```

The endpoints above are what the **client calls**; the server implementation
lives in the proprietary control plane.

## 1. Enroll (token → device key)

```
prismor enroll <TOKEN>
prismor enroll --token <TOKEN> --label "ci-runner-3" --api-base https://prismor.dev
prismor enroll --token-file /path/to/token          # or: PRISMOR_ENROLL_TOKEN=<TOKEN> prismor enroll
```

- **Token:** a one-time enrollment token from the dashboard (Admin → Devices →
  Enroll), exchanged exactly once. Use `--token-file` or
  `PRISMOR_ENROLL_TOKEN` for a fleet token so it never shows up in `ps` or
  shell history; the MDM packages pass it this way.
- **What happens:** `identity.enroll()` POSTs `{token, label, platform,
  prismor_version}` to `/api/devices/enroll`; the server returns `device_id`,
  `org_id`, `user_id`, `device_key`, `org_name`.
- **Where the key is stored:** `save_identity()` writes
  `~/.prismor/identity.json` (override via `$PRISMOR_HOME`) at **0600**, dir
  0700. The `device_key` is a long-lived, revocable **bearer credential** for
  telemetry + signed-policy *pull*; it cannot push or sign anything, and it is
  separate from the scan API key and from cloaked secrets so revoking a laptop
  never breaks CI scans.
- After enroll, policy is fetched immediately so admin policy applies on the
  first tool call.

Base URL: `$PRISMOR_API_BASE` (default `https://prismor.dev`), persisted
per-device as `api_base` so self-hosted/staging deployments repoint without a
rebuild.

### Deviceless (SDK / deployed) agents: `$PRISMOR_AGENT_KEY`

A deployed agent — a container, a serverless worker — has no machine to
enroll. Instead an org admin mints an **agent key** in the dashboard
(Agents → “SDK & deployed agents”, or Devices → Agent keys) and
wires it into the deployment:

```
PRISMOR_AGENT_KEY=prism_agent_…     # required — the minted key
PRISMOR_AGENT_LABEL="checkout-bot"  # optional — display label
PRISMOR_API_BASE=…                  # optional — self-hosted control plane
```

The runtime treats the env key as a full identity: same bearer credential,
same telemetry upload, signed-policy pull and revocation semantics as a
device key. It is never written to disk, and it takes precedence over a
baked-in `identity.json` so one image can serve many workloads. Server-side
it is a *service identity* — listed, drilled into and revoked exactly like a
device. Headless `prismor enroll <token>` inside the workload remains
equivalent if you prefer token exchange over a long-lived key.

## 2. Signed remote policy: verify-before-apply, fail-closed

On the hot path, `remote_policy.check_and_refresh()` (debounced, clamped to
[5s, 600s]):

1. **Version probe:** `GET /api/policy/version` with `Authorization: Bearer
   <device_key>`; a change in version/profile/capture/managed-repos triggers a
   pull.
2. **Pull:** `GET /api/policy/resolve` → `{yaml, signature}`.
3. **Verify:** a detached Ed25519 signature checked with `openssl pkeyutl
   -verify` against the bundled trust root `keys/public.pub`. **The private key
   is never in this repo.**
4. **Fail-closed:** an unsigned/tampered/unverifiable policy is *ignored* and the
   last verified policy keeps applying — a compromised control plane cannot
   inject rules.
5. **Tighten-only floor:** the engine enforces `_NON_OVERRIDABLE_RULE_IDS`, so
   even a *valid* signed policy can never disable the destructive-command /
   secret-exfil protections or turn Prismor off.
6. **Offline-safe:** unreachable control plane ⇒ cached policy persists.
7. **Evaluator servers refuse without it:** `prismor eval-server` and the hosted
   evaluator answer `allow: false` (`org-policy-missing`) while they hold a key
   but no usable org policy: never fetched, or the key was revoked. Hooks, the
   MCP gateway, the LLM proxy and in-process adapters keep running on the
   built-in and project rules.

## 3. Redacted telemetry (what leaves the box)

Telemetry flows only for **org-managed** workspaces (`workspace_scope.py`).
Personal repos emit nothing — but the local security floor still applies to them;
"personal" removes org visibility and the org overlay, never protection.

One exception: a session that works in both an org repo and a personal folder
sends one marker, so the console can label it **Partial** instead of showing
the uploaded part as the whole. The marker carries the session id, the agent
and the time it was sent. It does not name the folder or say why or how much
was left out. A session that stays in personal folders sends no marker.

Scope is decided by the git remote matching an org-claimed pattern
(`settings.managed_repo_patterns`). That is a developer-privacy convenience,
not a security boundary: a developer can rewrite or drop `origin` so a repo no
longer matches, then mark it personal. Orgs that need every workspace on an
enrolled device governed set `settings.allow_personal_workspaces: false` in the
signed policy — `prismor workspace personal`, `PRISMOR_WORKSPACE_SCOPE=personal`
and the non-claimed-repo default are then all ignored.

The `prismor` sink (`prismor/runtime/sinks.py`) builds
records via `telemetry.build_record()` and runs `assert_redacted()` before upload
— a fail-closed guard.

- **Redacted mode (full capture off):** metadata + enums + hashes only — severity,
  category, rule_id, event type, agent, verdict, a *static* rule title
  (paths/hosts/URLs/secrets stripped), a 16-char `evidence_hash`, tool_name,
  managed-repo context, policy_scope, the policy layer that decided the mode (`policy_layer`: builtin, local, project, org, device or repo_exemption), on a session-scope finding who drew the scope (`scope_origin`: llm, static or operator), the applied org policy version + profile id, device_id, session_id, subject (principal
  ids), the workspace folder name, a hash of the call, the rule pattern that matched, the subagent's id and type, the extension behind the call, data-class labels, the vault name of a caught secret, and the deployment labels `environment` / `release` (below). **Never sent:** commands, stdout/stderr, file paths, URLs, file contents,
  prompts, responses, payloads, matched evidence. The one exception is an MCP
  server with `logPayloads: true`: its masked arguments and results are sent in
  this mode too.
- **Full capture (on by default for new orgs; an admin can turn it off):** additionally ships evidence/content,
  still scrubbed through the cloaking secret patterns so registered secrets never
  leave. A flip is surfaced to the developer via a stderr `NOTICE` and in
  `prismor enroll-status` (`capture: FULL`).
- **Extended capture (on by default, per-org):** how each call was decided and by
  whom, before or after it ran, and by which Prismor; under full capture also the
  matched text and the agent's words between calls. See
  [Extended capture](extended-capture.md).

### Environment and release labels

Every record (and every generic sink event) carries `environment` and
`release`, so the console can filter events and sessions by deployment and
show which release started misbehaving. Set them in the agent's environment:

```bash
PRISMOR_ENVIRONMENT=prod        # lowercase [a-z0-9_-], up to 40 chars
PRISMOR_RELEASE=9f2c1ab         # git sha or app version: printable, no whitespace, up to 64 chars
```

Values that fail validation are dropped (sent as null), never rewritten. Both
are operator config, not captured content, so they ship in redacted mode. The
OTel sink also sets them as the resource attributes
`deployment.environment.name` and `service.version`.

Upload: `POST /api/telemetry/ingest`. An offline **spool** gives at-least-once
delivery, written *after* redaction. Short hot-path timeout (~6s) ⇒ a slow
control plane spools, never blocks a tool call. The destination is **pinned to
the enrolled `api_base`** — a local policy cannot redirect the device-key-bearing
upload elsewhere.

## 4. Heartbeat

`heartbeat` counts each inspected tool call once, locally, and uploads one `agent_activity`
record per ≤60s carrying *only a count* + agent/session enums — volume, not
detail — gated to managed workspaces. Powers the "tool calls inspected" KPI. Once an hour it also sends a device status
record: Prismor version and install kind, platform, bash version and locale, and
which agents are hooked.

## 5. Revocation + backoff

A **401/403** carrying the console's own error code means the key was revoked:
the org policy stops applying and control-plane calls stop for 1h. Any other
401/403 (a proxy, a firewall) only pauses them for 5 minutes, and the last good
signed policy keeps enforcing. Built-in and project rules apply either way. `prismor logout` wipes identity, cached policy,
spool, heartbeat, and scope map.

## Trust model

- **Public-key verify only.** The device holds no signing key; it only verifies
  org policy against `keys/public.pub`. The signing key lives in the control
  plane.
- **No secret leaves.** Cloaked secrets and the scan API key are never sent; even
  full capture scrubs secret-shaped values. The device key is scoped, revocable,
  stored 0600.
- **Admin CAN see** (managed repos only): redacted findings, per-user subject
  ids, repo identifiers, tool-call volume; with opt-in, scrubbed raw content.
- **Admin CANNOT see:** personal-repo activity, raw secrets, or — without
  opt-in — any commands, paths, URLs, prompts, or file contents; and cannot
  silently disable the local security floor.

> Known follow-ups for this path: auth on the enroll UX, and subject handling.
