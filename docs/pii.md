# PII detection (Presidio)

The regex `pii-exposure` rule and the [data boundary](data-boundary.md) catch
formatted identifiers: an SSN, a card number, a phone number, an email, an
IBAN. They do not recognise a person's name, a place, or an NHS number written
in a sentence. [Cloak](sweep-and-cloak.md) is a different control: it vaults
secrets you register and substitutes `@@SECRET:name@@` at execution time.

This page is the optional third control. It runs [Microsoft Presidio](https://microsoft.github.io/presidio/)
(presidio-analyzer and presidio-anonymizer) over prompts, tool-call arguments
and tool results, and records a `pii-ner` finding. It is **off by default**.
A default hook never imports Presidio, so that path stays on the regex budget.

## Install

Presidio and spaCy are not dependencies of `prismor`. Python 3.9 or newer:

```bash
pip install "prismor[pii]"
python -m spacy download en_core_web_sm
```

`en_core_web_sm` is the small English model (about 12 MB). The detector does
not load `en_core_web_lg`. If the extra or the model is missing and `backend`
is `presidio`, detection falls back to the regex classifier and prints one
line on stderr. Prismor never downloads the model itself. Names, locations and medical-license numbers are listed on the
finding as `piiUnsupported` in that case. The call is not failed.

## Enable

In `.prismor/policy.yaml`:

```yaml
version: "1.0"
rules: []
settings:
  pii:
    enabled: true
    action: observe    # observe | redact | block
    mode: observe      # observe | enforce
```

`action` is what a hit should do. `mode` is whether that action is live, the
same split as every other rule:

| action | mode | what happens |
|---|---|---|
| `observe` | either | a finding is recorded, the call is unchanged |
| `redact` | `observe` | a finding is recorded, the call is unchanged |
| `redact` | `enforce` | the value is masked before the model reads it; shell commands and file reads and writes run as written |
| `block` | `observe` | a finding is recorded, the call is unchanged |
| `block` | `enforce` | a pre-action call is refused; a gateway tool result is withheld |

Start with `observe`. `block` refuses any pre-action call whose text contains
a hit, including an `echo` of a name. `redact` masks tool output and requests to
the provider. It leaves the agent's shell commands and file reads and writes
alone, since they run on the machine that already holds the data: a command with
a mask in it fails, and a file is saved wrong. The hit is recorded. A call to
another service, such as an MCP tool, is still masked
(`transform: pii_ner_redact`).

Check a string without running it:

```bash
prismor check --type text "email Ada Lovelace at ada.lovelace@nhs.net"
```

`example.com`, `555` phone numbers and the published test card numbers are
treated as fixtures and do not produce a `pii-ner` finding. Neither do loopback
and unspecified addresses (`127.0.0.1`, `0.0.0.0`, `::1`). The regex
`pii-exposure` rule is unchanged and can still match a formatted SSN on its own.

## What it detects

Default entity list:

| Entity | Needs the spaCy model |
|---|---|
| `PERSON`, `LOCATION`, `MEDICAL_LICENSE` | yes |
| `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `IBAN_CODE`, `US_SSN`, `UK_NHS`, `IP_ADDRESS` | no (regex recognisers; the fallback covers these) |

Presidio scores a phone number 0.4 unless a word such as "phone" is near it,
which is under the default threshold. The regex phone check therefore runs
beside Presidio, and a bare `202-418-1000` is found with either backend.

`IP_ADDRESS` from the regex fallback scores 0.6, so a `score_threshold` of
0.7 drops it. Dotted version numbers can look like addresses; remove
`IP_ADDRESS` from `entities` if that noise matters. `DATE_TIME` and `URL` are
not in the default list because they fire on ordinary text. Add them under
`entities` if you want them.

Other Presidio types (`US_PASSPORT`, `US_ITIN`, `UK_NINO`, …) work once you
name them. The language defaults to `en`. Another language needs a spaCy
model for that language and `language` set to its code.

## Configuration

```yaml
settings:
  pii:
    enabled: false
    backend: presidio          # presidio | regex
    language: en
    model: en_core_web_sm
    score_threshold: 0.5
    action: observe            # observe | redact | block
    mode: observe              # observe | enforce
    mask_style: mask           # mask | replace | token | hash | redact
    max_chars: 4000
    entities: [PERSON, EMAIL_ADDRESS, PHONE_NUMBER, UK_NHS]
    fields: [prompt, response, content, stdout, stderr, command, mcp_args, outbound_payload, typed_text]
    allow_list: []             # values never reported, case-insensitive
    custom_patterns: []        # your own identifiers, see below
```

The spaCy models tag ordinary developer words as people or places. On coding
text, `en_core_web_sm` flagged "Django", "Claude", "Jira", "git commit" and
"lorem". A hit made up only of common command words and flags (`git commit`,
`npm`, `grep -rn`) is dropped; product names are not, because some are also
people's names. Every spaCy hit scores 0.85, so `score_threshold` cannot separate
them; `en_core_web_lg` was not meaningfully better (3 of 8 developer
sentences flagged instead of 4). List the names your team uses in
`allow_list`, or keep `PERSON` and `LOCATION` for business-text surfaces such
as Copilot Studio.

A project file that sets only `enabled: true` keeps the defaults above. The
stanza merges like `semantic_guard`.

`mask_style` is how a redacted value is replaced:

| style | replacement |
|---|---|
| `mask` | the span, every character a `•` |
| `replace` | `<PERSON>`, `<EMAIL_ADDRESS>`, … |
| `token` | `<EMAIL_ADDRESS_kbfhacjdmelg>`: the same value gets the same letters |
| `redact` | `[REDACTED]` |
| `hash` | 16 hex characters of SHA-256 |

`hash` is not a secret. A short identifier (SSN, NHS number, phone) can be
guessed from it. Use `token`, `mask` or `replace` for those.

Use `token` when the agent has to tell two people apart. The letters come from an
HMAC with a key Prismor makes on first use and keeps in the vault, so they cannot
be guessed without it. Case and spacing are ignored: `Ana@x.com` and `ana@x.com` get one
token. Each machine has its own key, so tokens from two machines do not match.
If the key cannot be read or written, the value is masked as `replace` does.
Prismor 1.94.2 and older do not know `token`: they mask with `•` and print a policy
warning.

`max_chars` is the size of each detector call (default 4000, maximum 50000).
A longer field is scanned in overlapping windows of that size, so the whole
field is checked and masked; cost grows with the length of the text.

### Your own patterns

`custom_patterns` finds identifiers only your organization knows about, such as
badge, patient or account numbers. They run beside either backend.

```yaml
    custom_patterns:
      - name: EMPLOYEE_ID        # what a hit is reported and masked as
        regex: 'EMP-\d{6}'
      - name: PATIENT_NO
        regex: '(?i)pt-\d{8}'
```

Patterns are Python regular expressions, at most 100 of them and 500 characters
each. One that does not compile, matches empty text, or repeats a group that
already repeats (`(a+)+`, which can hang) is skipped with a warning; the others
still run. Every device gets the list in plain text, so write the shape of a
value and never a real one.

## Turn it on for every laptop

In the console, open **Secrets & PII**, choose the entity types, add your own
patterns, set "On a hit" and "Enforce", and publish. The setting goes into the
signed org policy. An enrolled device checks for a new version every 30 seconds
while it is in use. Detection runs on the device: the values found are not sent
to Prismor in a finding, only the entity names. If your organization turned on
full capture, the text in it is masked first. So is text an LLM judge reads.
Hosted evaluation is different: it does the detection itself, so it receives the
event as it is.

- The org's setting replaces the local one. A project's `allow_list`, `entities`
  or `enabled: false` has no effect on it.
- It applies when a hook or the proxy was started in observe. An admin who puts
  one device in observe turns it off there.
- A workspace that org policy does not cover (a personal repo, when the org
  claims repos by pattern) stays uncovered.

What reaches the model provider depends on how the agent is connected:

| | Claude Code hooks | `prismor proxy` |
|---|---|---|
| Typed prompt | stopped, with the entity names | masked |
| File reads, command, search and MCP output | masked | masked |
| `@file` mentions, `CLAUDE.md`, system prompt, earlier turns | **not covered** | masked |
| Images, PDFs and other binary uploads | not covered | not covered |

Other coding agents do not let a hook rewrite tool output, so for them only the
proxy covers it. The PII setting does not start the proxy or point an agent
at it. An admin can do that for Claude Code and Codex with a second setting: see
[Turning it on for enrolled devices](llm-proxy.md#turning-it-on-for-enrolled-devices).

Under `block`, the proxy masks and sends the request on. The client resends the
whole conversation every turn, so refusing once would refuse every turn after it.
If the proxy cannot read a body to check it, it does not send it.

The agent only ever sees the mask. A `Write` or `Edit` that would save the mask
over the real value is refused, in Claude Code's hooks and on a local proxy. A
shell command that rewrites a whole file is not caught.

`redact` does not stop a command that sends personal data somewhere, such as a
`curl` upload. Use `block`, or an egress allowlist, for that.

`backend: regex` never imports Presidio. Use it where you want the structured
entities without a model. `PERSON`, `LOCATION` and `MEDICAL_LICENSE` stay
unsupported.

Script bodies walked line by line, and the SessionStart skills audit, are not
scanned. One model pass per line would dominate the call. The shell command
that invokes the script is still scanned.

## Where a finding is recorded

The finding uses the existing `pii_exposure` category and the rule id
`pii-ner`, so it shows up in `prismor sessions`, the dashboard and redacted
telemetry the same way `pii-exposure` does. Stored fields are the entity type,
a score, and a mask. The value itself is not written to the finding, the
title, or the stderr line.

An allowlist on rule `pii-ner` suppresses a hit when its pattern matches the
scanned text. The match happens in memory. The raw text is not stored.

`prismor doctor` lists the layer as `pii: off` until you enable it, then
`pii: observe (presidio, en_core_web_sm)` or `pii: observe (regex fallback, …)`.

## Result redaction

Surfaces that already pass their policy engine into the shared redactor mask
tool output when `action` is `redact` and `mode` is `enforce`: the MCP
gateway, the LLM proxy, `POST /v1/redact`, and framework adapters that pass
`engine=`. The gateway scans once while it masks, and does not run the model
again on the masked text. On Claude Code the hook masks tool output the same way, file reads
included. Hooks that cannot rewrite tool output can still refuse the call
(`block`). `prismor pause` suspends this pass with the rest of policy.
Cloak masking keeps running.

## Latency

One run of `python3 scripts/bench_pii.py` (190-character prompt, median after
a warmup):

| path | time |
|---|---|
| `evaluate`, PII disabled (the default) | 0.78 ms |
| `evaluate`, regex backend | 1.00 ms |
| `detect()`, regex only | 0.10 ms |
| Presidio `detect()`, first call in the process | 364 ms |
| Presidio `evaluate`, warm, 190 characters | 6.9 ms |
| Presidio `evaluate`, warm, 4000 characters | 76 ms |
| Presidio `detect()`, warm | 5.8 ms |

Re-run the script on the machine you deploy to. The shape is what matters:
the disabled path stays under a millisecond, and a warm Presidio call on a
short prompt is a few milliseconds once the model is in the process. The
first call in a process pays the spaCy load (a few hundred milliseconds
here). Two consequences follow from how hooks work:

- **Default installs are unchanged.** `enabled` is false. Presidio is not
  imported. A coding-agent hook stays on the regex budget (about 1 ms).
- **The model is cached per process.** The eval-server, the MCP gateway, the
  LLM proxy and an in-process framework adapter pay the load once. A
  coding-agent hook is a new process per call, so enabling Presidio there
  adds the cold-start cost to every tool call. Prefer it on the long-lived
  surfaces (Copilot Studio goes through the eval-server) unless you have
  measured the hook overhead and accepted it.

Cost grows with text length: a multi-kilobyte tool result is scanned in full,
`max_chars` at a time.

## Copilot Studio and other surfaces

Copilot Studio sends the planned tool call and earlier tool outputs to the
eval-server as `prompt` and `tool_result` events. Those fields are in the
default `fields` list, so the same stanza covers them. No separate provider
configuration.

See also: [Data boundary](data-boundary.md), [Sweep and Cloak](sweep-and-cloak.md),
[Decision contract](decision-contract.md), [Copilot Studio](copilot-studio.md).
