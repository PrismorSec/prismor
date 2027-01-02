# Architecture

Prismor screens agents in several places and decides in one.

**One policy engine.** Every enforcement point normalizes what it saw into a
single event shape and asks the same evaluator for a verdict, so a rule written
once covers a tool call whether it arrives through a Claude Code hook, an MCP
server, or a LangChain agent in production. The shape of that event and the
verdict vocabulary are the [decision contract](decision-contract.md).

**Enforcement points** are where Prismor interposes. They differ in what they
can see and what they can do about it — most hooks can only refuse a file
read, while the MCP mirror can hand the file back with the
credential masked. See [governance surfaces](governance-surfaces.md) for which
to use per agent.

**Cloak** keeps secrets out of model context. You register a real secret once
under a placeholder. Agents with mutation/scrub hooks, such as Claude Code and
Hermes, substitute the real value only at execution time and scrub it from
captured output. Block-only agents such as Codex use `prismor cloak run --
<command>`; direct placeholder execution is blocked.

**Sweep** scans local config directories used by Claude, Grok Build (Cursor), Windsurf,
Codex, and others for secrets that have already leaked into AI tool caches, then
redacts or removes them.

## End-to-end pipeline

Every tool call takes the same path: it enters through an **integration surface**
(stage 1), is **evaluated before it executes** (stage 2), produces an
allow/warn/block verdict, and lands in **tamper-evident evidence** (stage 3).
Stage 4 is optional — a self-hosted control plane whose signed policy becomes
authoritative for stage 2 once a device is enrolled.

```mermaid
flowchart TD

%% ── sources ────────────────────────────────────────────────
subgraph SRC["Agents Prismor protects"]
    direction LR
    AC["<b>Coding agents</b><br/>Claude Code · Codex · Cursor · Windsurf · Copilot<br/>OpenClaw · Hermes · Grok · Kiro · Crush<br/>OpenHands · Qwen · Continue · Goose · Antigravity · Muse · Gemini CLI · OpenCode"]
    AF["<b>Production frameworks</b><br/>OpenAI Agents · LangChain / LangGraph · CrewAI · browser-use<br/>Pydantic AI · AutoGen Core · Agno · Semantic Kernel · Google ADK<br/>BeeAI · Claude Agent SDK · Agent Framework · LlamaIndex<br/>smolagents · AG2 · Vercel AI SDK · Mastra"]
end

%% ── stage 1 ────────────────────────────────────────────────
subgraph ENTRY["Stage 1  ·  Integration surface"]
    direction LR
    H(["<b>Runtime hooks</b><br/>pre / post tool-call<br/>per-agent config"])
    G(["<b>MCP gateway</b><br/>fronts every MCP server<br/>injection-scans responses"])
    F(["<b>Framework adapters</b><br/>in-process + HTTP eval server<br/>per-user via use_subject"])
end

%% ── stage 2 ────────────────────────────────────────────────
subgraph EVAL["Stage 2  ·  Evaluated before the call executes"]
    direction TB
    D(["<b>Tool-call dispatcher</b>"])
    P["<b>Policy engine</b><br/>YAML rules · per-rule observe / enforce<br/>layered org → project → repo · non-overridable floor"]
    CHK["<b>Pre-execution checks</b><br/>Semantic guard · Egress control · MCP guardrails · Tool tags<br/>IAM and agent controls · Scoped session rules<br/>Script-content inspection · OS sandbox"]
    SEC["<b>Secret and supply-chain protection</b><br/>Cloak placeholders + output scrub · Env guard · Sweep<br/>Canary tripwires · Skill scanner<br/>Supply-chain scoring → npm · pip · cargo · go"]
end

FEED[/"Signed advisory feed  ·  Prismor intel + NVD"/]
V{"<b>Allow  ·  Warn  ·  Block</b><br/>every block prints narrowest-first unblock steps"}

%% ── stage 3 ────────────────────────────────────────────────
subgraph EV["Stage 3  ·  Evidence and feedback"]
    direction LR
    ST[("<b>Session store</b><br/>SQLite + JSONL<br/>session forensics")]
    VIEW["<b>Views</b><br/>Web + terminal dashboard<br/>Status · Tokens · Audit · Doctor"]
    PROOF["<b>Tamper-evident</b><br/>Signed trail — hash chain + Ed25519<br/>Attestation bundle · Host discovery"]
    LEARN["<b>Learning</b><br/>propose rules · flag false<br/>positives · detect evasion"]
end

PAST[/"Transcript ingest  ·  replays pre-install history through the live policy"/]

%% ── stage 4 ────────────────────────────────────────────────
subgraph ORG["Stage 4  ·  Optional self-hosted control plane"]
    direction LR
    RP["<b>Signed remote policy</b><br/>layered rules · time-boxed<br/>exemptions · pause / resume"]
    TEL["<b>Live telemetry</b><br/>redacted events<br/>offline spool"]
    OD["<b>Org dashboard</b><br/>policy · devices<br/>sessions · approvals"]
end

%% ── flow ───────────────────────────────────────────────────
AC --> ENTRY
AF --> ENTRY
ENTRY --> D
D --> P
P --> CHK
P --> SEC
FEED -.-> SEC
CHK --> V
SEC --> V
V --> ST
PAST -.-> ST
ST --> VIEW
ST --> PROOF
ST --> LEARN
LEARN -.->|"proposed rules"| P
RP ==>|"authoritative once enrolled"| P
ST -->|"redacted"| TEL
TEL --> OD
```

## One policy engine, every enforcement surface

Stage 1 has more than one door, and that is deliberate: no single interposition
point covers every agent. Hooks are the widest but not every host offers them;
MCP is the only place some agents can be intercepted at all; production
framework agents run where there is no host to hook.

So each surface normalizes what it saw into one canonical event and asks the
same evaluator for a verdict. A rule written once covers the same action however
it arrives.

| surface | what it governs | refuse | rewrite input | redact output |
|---|---|:--:|:--:|:--:|
| Coding-agent hooks | an agent's entire tool surface | yes | on agents that support it | on agents that support it |
| MCP gateway | every MCP server behind one connector | yes | yes | yes |
| Mirrored built-ins | the agent's own Bash/Read/Write, over MCP | yes | yes | yes |
| Framework SDK adapters | in-process agents (17 frameworks) | yes | no | yes |
| ACP proxy | what an ACP editor carries out for its agent | yes | yes | yes |
| LLM proxy | model traffic and A2A agent-to-agent calls | yes | yes | yes |
| `prismor eval-server` | non-Python callers, external proxies | yes | yes | yes |
| Inference-hook channel | hosted transcript-turn webhook | yes | no | no |

Hooks redact output on Claude Code, OpenCode and Hermes. On Claude Code the file
tools are left out, because the agent could write the mask back to disk: a read
that shows a credential brings a notice instead. The mirror covers file reads, and
agents whose hooks cannot change a result.

This is checked rather than asserted — `tests/test_surface_conformance.py`
replays one action through each surface's own normalizer and fails if they
disagree on the verdict or the rule.

See [the decision contract](decision-contract.md) for the event shape and
verdict vocabulary, and [governance surfaces](governance-surfaces.md) for
which surface to use per agent.

## Data flow

```mermaid
flowchart TD
    subgraph Surfaces["Enforcement points"]
        Hook["Coding-agent hooks<br/>Claude · Codex · Grok Build (Cursor) · 15 more"]
        GW["MCP gateway<br/>+ mirrored built-ins"]
        SDK["Framework SDK adapters<br/>LangChain · CrewAI · ..."]
        Svc["eval-server<br/>+ inference-hook channel"]
    end

    Hook --> Norm
    GW --> Norm
    SDK --> Norm
    Svc --> Norm

    Norm["Normalized event<br/>(contract.py)"] --> Eval

    subgraph Eval["runtime.evaluate_tool_call()"]
        Scoped["Session-scoped rules · IAM<br/>cloak guard · exemptions"]
        Engine["PolicyEngine.evaluate()<br/>YAML rules · egress · data boundary<br/>semantic guard · optional PII · taint"]
        Scoped --> Engine
    end

    Eval --> Decision["Decision<br/>allow · block · step_up · defer · modify"]

    Decision -->|allow| Proceed["Proceed + log event"]
    Decision -->|block| Refuse["Refuse + log finding"]
    Decision -->|modify| Rewrite["Rewrite input, then proceed"]
    Decision -->|step_up| Approve["Human approval"]

    Decision --> Sinks["Telemetry sinks<br/>+ signed audit trail"]

    Out["Tool output"] --> Redact["Shared redaction<br/>cloak + data boundary<br/>+ optional PII"]
    Redact --> Model["Model context"]
    GW -.->|surfaces that carry the response| Out
```

## Why not kernel-level security?

Kernel and endpoint tools intercept syscalls after the agent has already
constructed and dispatched the command. They have no context about why the agent
issued it or what the user actually asked for. Prismor operates upstream of
that, at the agent's tool-call layer, where blocking is safe and the intent is
still visible.

## Why more than one surface?

No single interposition point covers every agent. Hooks are the widest — the
agent keeps its own tools and everything it can do is screened — but not every
host has them, and only some let a hook change a tool's *output*. MCP is the only
interposition point some agents expose at all. Production framework agents run
where there is no host to hook. Rather than pick one and claim the rest do not
matter, Prismor meets each agent where it can actually be intercepted, and keeps
the decision identical across all of them.

That last part is enforced, not asserted: `tests/test_surface_conformance.py`
replays one action through each surface's own normalizer and fails if they
disagree.
