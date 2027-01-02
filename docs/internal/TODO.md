# Prismor Immunity — TODO

Items are ordered by priority. Each has a registry anchor where relevant.

---

## Medium priority

### Dashboard subject filter
Data is already captured and tagged per-user in findings/events (field: `subject`). The dashboard (`prismor/runtime/server.py` `/api/findings`, `/api/events`) and `prismor/runtime/dashboard.html` don't yet expose a subject filter or column. Add:
- `?subject=user:alice` query param on `/api/findings` / `/api/events`
- A "User" column in the findings table
- A user dropdown filter in `dashboard.html`

## Low priority / nice-to-have

### Per-user telemetry SIEM field
`prismor/runtime/enterprise/telemetry.py` `build_record()` already has `"subject"` field added. Verify that SIEM sinks (Splunk, Datadog, generic HTTP) forward it correctly, and document the field in the sink schema.

### `guard_agent` for LangChain/LangGraph
LangChain equivalent of OpenAI's `guard_agent(agent)` — accept a `RunnableSequence` or `AgentExecutor`, extract the bound tools, call `guard_tools`, return the same object. Currently callers must extract tools manually.

### Sweep-only agents: Aider, Trae, Kilocode
Registry entries exist (`status: sweep-only`). These have no programmable pre-tool hook; the only coverage is rules injection into their config files. Consider a `immunity sweep-inject <agent>` subcommand that writes Prismor guardrail rules into `.aider.conf.yml` / `.trae/rules/` / `.kilocode/rules/`.
