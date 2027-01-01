# Signed Audit Trail

Every tool call an agent makes through Prismor lands in a local,
hash-chained, Ed25519-signed audit trail. Allowed, warned, blocked, escalated:
all of them get a record.

```
~/.prismor/audit/trail.jsonl    one JSON record per action, append-only
~/.prismor/audit/chain.json     chain head {seq, last_hash}
~/.prismor/audit/started.jsonl  one line per call, written before it is judged
```

Each record links to the one before it (`prev_hash`) and is hashed over **all**
of its fields, then signed with the device's Ed25519 key at
`~/.prismor/receipt_signing_key.pem` (the same key that signs telemetry
receipts). Edit a record, reorder two, or delete one, and the recomputed chain
no longer matches. Rewriting the whole history means re-signing every record,
and that needs the private key. Re-sign with a fresh key instead and
verification still catches it, because it pins to the device key.

Signing needs the optional `cryptography` extra:

```bash
pip install "prismor[signing]"
```

Without it, records are still hash-chained but unsigned.

> This page covers the **local** trail, which hashes every field of every
> record. The records a device *reports* are a narrower format with a different
> integrity model — the chain there covers seven fields and not the timestamp.
> If you are writing a verifier for exported records, see
> [Signed Telemetry Receipts](telemetry-receipts.md).

## What a record captures

| Field | Meaning |
|---|---|
| `ts` | ISO-8601 UTC timestamp (covered by the hash, unlike the telemetry chain) |
| `device_id`, `agent`, `agent_name`, `subject` | who: device, framework, agent instance, human principal |
| `agent_version`, `prismor_version` | versions in play |
| `session_id`, `workspace`, `phase` | where: session, repo, pre/post tool-use |
| `event_type`, `tool_name`, `input_summary`, `evidence_hash` | what: the inputs and sources invoked, with secrets, card numbers, SSNs, IBANs, phone numbers and email addresses masked |
| `agent_stated_intent` | the agent's own description of the action (e.g. the Bash `description` param) |
| `verdict`, `rules`, `reason`, `mode`, `eval_ms` | why: the policy decision in human-readable terms |
| `authority_hash` | what the agent was permitted at that moment (see below) |
| `seq`, `prev_hash`, `hash`, `signature`, `signing_key_id` | the chain + signature |

Extension lifecycle events get their own records too (`record_type: "extension"`):
`extension_installed`, `extension_changed`, `extension_invoked`, `extension_enabled`, `extension_disabled`, `remote_ref_drift`,
`remote_ref_flagged` and `hook_executed`. An install is the one part of an agent's
supply chain no tool call passes through. See [Extension Ledger](extensions.md).

Human approvals get their own records (`record_type: "approval"`). The
headless approval path (`await_step_up`) writes the outcome, one of
`approved`, `denied`, `expired`, `timeout`, or `request_failed`, along with the
approval id. On interactive agents, an approved step-up shows up as the next
`post` record for the tool that ran.

Local policy edits get their own records (`record_type: "policy"`):
`allowlist_added`, `allowlist_removed`, `rule_mode_changed` and
`rule_enabled_changed` from `prismor allow`, and `decision_added` and
`decision_removed` from the local dashboard. Each carries `before` and `after`
(long values are cut), `source` (`cli` or `dashboard`), the OS user in
`changed_by`, the resolved `subject`, `workspace`, `rules` and `reason`. An edit
that changes nothing writes no record. A failed append is reported on stderr and
does not undo the edit, also under `PRISMOR_AUDIT_STRICT`. Other ways of changing
policy (editing the file, `prismor policy`, `setup`, `pause`, `unlock`,
`/api/tool-policy`) are not recorded yet.

> "Reasoning" here means the policy engine's rationale plus whatever the agent
> said it was doing at the hook boundary. Hooks never see the model's
> chain-of-thought, so the trail can't record it.

## Commands

```bash
prismor trail verify              # re-walk the chain: hashes, linkage, seq, signatures
prismor trail verify --json       # machine-readable report (exit 1 on any problem)
prismor trail verify --pubkey B64 # pin to an out-of-band copy of the device pubkey
prismor trail show --last 50      # human-readable recent records
prismor trail checkpoint          # signed chain head, for anchoring elsewhere
```

`verify` reports one of four outcomes. `ok` means the chain checks out.
`gaps` means records are missing; a crash and a deletion look identical from
here, and an anchored checkpoint is what tells them apart. It also covers calls
with no record at all (see [below](#calls-with-no-record)). `tampered` covers a
hash mismatch, broken linkage, reset chain state, an invalid signature, or a
record signed by a foreign key. `unsigned` means the chain is consistent but some
records carry no signature although this device can sign. Records written before
`prismor[signing]` was installed look like that, and so does a chain somebody
rebuilt, so it is not reported as `ok`.

### Calls with no record

A record gets its number when it is written, so one that was never written leaves
no gap in the chain. Prismor therefore notes each call in `started.jsonl` before it
judges it, and the record carries the same `call_id`. `verify` lists every call that
started more than two minutes ago and has no record (`unrecorded` in `--json`), and
says so when records have no start note (`starts_missing`), which means the file
was cut or replaced.

What it does not show:

- A call Prismor never saw, because the hook did not start or was switched off.
- A call from before this file existed.
- A note that could not be written either, for example on a full disk. Set
  `PRISMOR_AUDIT_STRICT=1` to refuse those calls.
- A note that somebody removed. The notes are not chained or signed. Removing the
  note of a call that has a record shows; removing the note of a call that has none does not.
- Turns on the hosted inference-hook channel, which writes one record per turn.

## Authority scope

The rules that fired say why a call was judged the way it was. They don't say
what the agent was allowed to do at the time. Each record's `authority_hash`
names a snapshot of that scope, stored once under
`~/.prismor/audit/authority/<hash>.json`:

| Field | |
|---|---|
| `iam_profile` | profile id + hash, allowed and denied tools |
| `parent_iam_profiles`, `inherited_from` | a subagent's parent agent and the limits it carries down |
| `agent_control` | kill switch, mode, per-agent denied / asked tools |
| `scoped_rules` | the session scope, if one applied |
| `subject_controls` | org pause and the user/team suspension or tool denies in effect |
| `policy_version`, `policy_hash` | the signed org policy |

The hash is part of the record hash, so the chain and signature cover it.
Change the profile later and old records still resolve to what applied then.

## Evidence pack

```bash
prismor trail export --session nw-1112-234824 --out pack/   # also --from / --to (ISO timestamps)
prismor trail export --verify pack/                          # offline; add --pubkey B64 to pin the signer
```

| File | |
|---|---|
| `decisions.jsonl` | one object per decision: identity, subject, agent and subagent, action, resource, policy version, `authority_hash`, approval and approver, decision, enforcement outcome, refusing rule ([schema](schemas/decisions.schema.json)) |
| `records.jsonl` | the signed trail records they came from |
| `authority/<hash>.json` | each referenced snapshot |
| `verify.json` | `trail verify` on the device and the chain head |
| `timeline.md` | the session in order |
| `manifest.json` | sha256 of every file, signed like `prismor attest` (RFC 8785 + Ed25519) |

`--verify` fails if any file changed or is missing, a snapshot doesn't match
its hash, a decision names a snapshot the pack doesn't have, or a record's own
hash or signature doesn't check.

## Anchoring (what makes truncation provable)

Local verification catches edits and mid-log deletions on its own. What it
can't catch is the trail and its chain state getting rewound together. So
export a signed checkpoint every so often, somewhere the agent can't reach:

```bash
prismor trail checkpoint --out /path/outside/the/machine/head.json
```

A private git remote, another host, a ticket. Any later `verify` whose head
`seq` sits below an anchored checkpoint proves the trail was truncated.
Enrolled devices also anchor finding receipts server-side through telemetry.

### Off-host verification via SIEM

When [telemetry sinks](telemetry-sinks.md) are configured under
`settings.outputs`, Prismor writes the local audit record first and attaches its
chain and signature provenance to each outbound generic sink event under an
additive `audit` block:

```json
{
  "audit": {
    "session_id": "sess-71b4",
    "seq": 1,
    "ts": "2026-08-16T10:04:11.512834+00:00",
    "record_hash": "873825ce4ff0...",
    "prev_hash": "b0418022af36...",
    "identity": {
      "device_id": "dev-4a1e",
      "agent": "claude",
      "agent_name": "claude",
      "subagent_id": null,
      "user_id": "u-77",
      "team_id": "t-3",
      "org_id": "o-1"
    },
    "authority_hash": "a0066d3f...",
    "signing_alg": "ed25519",
    "key_id": "0d835451d9e089ff",
    "signing_pubkey": "<base64 raw 32-byte Ed25519 public key>",
    "signature": "<base64 Ed25519 signature>"
  }
}
```

Sink transport mapping:

| Sink / format | Where provenance lives |
|---|---|
| `webhook`, `syslog`, `file` (`json`) | top-level `audit` object |
| `splunk`, `datadog`, `elastic`, `sentinel`, `s3`, `file` (`ocsf`) | `unmapped.audit` |
| `otel` | `prismor.audit` JSON string attribute |
| `file` (`cef`) | `fileHash` (`record_hash`), `oldFileHash` (`prev_hash`), `cn1`/`cn1Label=auditSeq`, `cs1`/`cs1Label=auditKeyId`, `cs2`/`cs2Label=auditSignature`, `cs3`/`cs3Label=authorityHash` |

On unsigned chains (when `prismor[signing]` is not installed), `signing_alg`,
`key_id`, `signing_pubkey`, and `signature` (and CEF `cs1`/`cs2`) are omitted;
SIEMs can still verify chain continuity (`seq` and `prev_hash` → `record_hash`)
across a stream of events. When the local audit trail is disabled
(`PRISMOR_AUDIT_TRAIL=0`), the `audit` block is omitted.

A webhook or SIEM consumer can validate the Ed25519 signature off-host with the
device's pinned public key (no access to the host filesystem, no Prismor
import):

```python
import base64, hashlib, json
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def verify_siem_audit(event, pinned_pubkey_b64):
    audit = event["audit"]
    raw_pub = base64.b64decode(pinned_pubkey_b64)
    if audit.get("key_id") != hashlib.sha256(raw_pub).hexdigest()[:16]:
        return False
    payload = {
        "hash": audit["record_hash"],
        "ts": audit["ts"],
        "identity": audit["identity"],
    }
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    try:
        Ed25519PublicKey.from_public_bytes(raw_pub).verify(
            base64.b64decode(audit["signature"]), canonical
        )
        return True
    except Exception:
        return False
```

## Configuration

| Env var | Effect |
|---|---|
| `PRISMOR_AUDIT_TRAIL=0` | disable the trail |
| `PRISMOR_AUDIT_STRICT=1` | fail closed: block the action if its record can't be written. Default is best-effort: the call goes on, and `trail verify` lists it as having no record |

## Threat model, honestly

The trail is **tamper-evident**, not tamper-proof. The signing key lives on
the same machine, and anything running as your uid can read it. Three layers
narrow that gap in practice:

1. The `audit-trail-tampering` policy rule (CRITICAL, non-overridable) blocks
   agent commands that touch `~/.prismor/audit/`, the signing key, or the
   telemetry chain state.
2. Signatures pin the history to the device key. An attacker who can't read
   the key can't forge records, and re-signing with another key changes
   `signing_key_id`.
3. Anchored checkpoints make rewinds provable.

The next step is a signer service that holds the key outside the agent's
reach, in a container or under a separate uid. That's planned, not built.

## Policy change history (console)

This page covers the device-side trail of agent tool calls. Changes admins make to policies are recorded in the console:

- **History** (the button next to Duplicate / Discard on a policy): every saved version, who saved it, when, from where (console, CLI, API, an approved request, a restore), the reason given, and a line diff against the previous version. Any version can be restored.
- **Why**: the publish dialog asks "Why this change?"; the answer becomes that version's History summary and is stored on the `policy.update` audit entry. Egress edits made in the egress editor record what changed (for example `egress mode: disabled → enforce`), and an approved `prismor egress request` records the host and the requester's reason.
- **Admin → Audit Log**: every admin action (`policy.*`, `egress.*`, `egress.request.*`, `exemption.*`, device revokes, org settings) with actor, time, and before/after values, in a hash chain the console verifies.

