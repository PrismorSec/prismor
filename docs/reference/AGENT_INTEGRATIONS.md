# AI Coding Agent Integrations

How Prismor integrates with each major AI coding agent — what ships today, what's planned, and what mechanism each agent exposes for runtime security monitoring.

_Last updated: 2026-12-08 (harness hook survey; see [Harness survey](#harness-survey-2026-12-08))._

---

## Status at a glance

The coverage matrix below is generated from the integration registry
(`prismor/runtime/integrations/registry.yaml`) by `scripts/gen_integration_matrix.py`.
Per-agent capability details (sweep scan, skill scan, cloaking) live in the
sections further down.

<!-- BEGIN GENERATED: coverage-matrix (scripts/gen_integration_matrix.py) -->

_Generated from `prismor/runtime/integrations/registry.yaml` — do not edit by hand._

**Coding agents**

| Agent | Kind | Surface | Status | Blocking | Event types |
|---|---|---|---|---|---|
| Claude Code | coding-agent | hook-config | ✅ | `exit-2` | `prompt`, `memory`, `subagent_spawn`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Cursor | coding-agent | hook-config | ✅ | `json-permission` | `prompt`, `memory`, `subagent_spawn`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Windsurf (Codeium Cascade) | coding-agent | hook-config | ✅ | `json-permission` | `prompt`, `shell`, `file_read`, `file_write`, `tool_result` |
| OpenClaw | coding-agent | sdk | ✅ | `return-block` | `prompt`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Hermes Agent (Nous Research) | coding-agent | sdk | ✅ | `return-block` | `prompt`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Codex (OpenAI) | coding-agent | hook-config | ✅ | `exit-2` | `prompt`, `shell` |
| GitHub Copilot CLI | coding-agent | hook-config | ✅ | `json-permission` | `prompt`, `subagent_spawn`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Grok Build (xAI) | coding-agent | hook-config | ✅ | `exit-2` | `prompt`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Kiro CLI (AWS) | coding-agent | hook-config | ✅ | `exit-2` | `prompt`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| JetBrains AI Assistant | coding-agent | rules-only | — | — | — |
| Junie | coding-agent | rules-only | — | — | — |
| GitHub Copilot for JetBrains | coding-agent | rules-only | — | — | — |
| Roo Code | coding-agent | rules-only | — | — | — |
| Crush (Charmbracelet) | coding-agent | hook-config | ✅ | `exit-2` | `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| OpenHands | coding-agent | hook-config | ✅ | `exit-2` | `prompt`, `shell`, `file_read`, `file_write`, `tool_result` |
| Qwen Code (Alibaba) | coding-agent | hook-config | ✅ | `json-permission` | `prompt`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Muse Code (Meta) | coding-agent | hook-config | ✅ | `json-permission` | `prompt`, `subagent_spawn`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Continue CLI | coding-agent | hook-config | ⚠️ hooks do not run | — | `prompt`, `shell`, `file_read`, `file_write`, `network` |
| Goose (Agentic AI Foundation) | coding-agent | hook-config | ✅ | `exit-2` | `prompt`, `shell`, `file_write`, `tool_result` |
| Gemini CLI (Google) | coding-agent | hook-config | ✅ | `exit-2` | `prompt`, `memory`, `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| OpenCode | coding-agent | sdk | ✅ | `throw` | `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Factory Droid | coding-agent | hook-config | 🟡 | `json-permission` | — |
| Pi Coding Agent | coding-agent | hook-config | 🟡 | `exit-2` | — |
| Amazon Q Developer CLI (AWS) | coding-agent | hook-config | 🟡 | `exit-2` | — |
| Amp (Sourcegraph spinoff) | coding-agent | sdk | 🟡 | `throw` | — |
| Auggie CLI (Augment Code) | coding-agent | hook-config | 🟡 | `exit-2` | — |
| Kimi Code (Moonshot AI) | coding-agent | hook-config | 🟡 | `exit-2` | — |
| Devin CLI (Cognition AI) | coding-agent | hook-config | 🟡 | `exit-2` | — |
| Google Antigravity | coding-agent | hook-config | ✅ | `json-permission` | `shell`, `file_read`, `file_write`, `network`, `tool_result` |
| Aider | coding-agent | rules-only | — | — | — |
| Trae / Trae CN (ByteDance) | coding-agent | rules-only | — | — | — |
| Warp (Agent Mode) | coding-agent | rules-only | — | — | — |
| Kilocode | coding-agent | rules-only | — | — | — |

**Production frameworks**

| Framework | Kind | Surface | Status | Blocking | Event types |
|---|---|---|---|---|---|
| OpenAI Agents SDK | framework | sdk | ✅ | `throw` | — |
| CrewAI | framework | sdk | ✅ | `throw` | — |
| LangChain / LangGraph | framework | sdk | ✅ | `throw` | — |
| browser-use | framework | sdk | ✅ | `throw` | — |
| Pydantic AI | framework | sdk | ✅ | `throw` | — |
| AutoGen (Microsoft) — Core runtime | framework | sdk | ✅ | `throw` | — |
| Agno | framework | sdk | ✅ | `throw` | — |
| Semantic Kernel (Microsoft) | framework | sdk | ✅ | `throw` | — |
| Google Agent Development Kit (ADK) | framework | sdk | ✅ | `throw` | — |
| Microsoft Agent Framework | framework | sdk | ✅ | `throw` | — |
| LlamaIndex | framework | sdk | ✅ | `return-block` | — |
| Hugging Face smolagents | framework | sdk | ✅ | `return-block` | — |
| AG2 | framework | sdk | ✅ | `return-block` | — |
| Mastra (TypeScript) | framework | sdk | ✅ | `throw` | — |
| BeeAI Framework (IBM Research / Linux Foundation) | framework | sdk | ✅ | `throw` | — |
| Claude Code Agent SDK | framework | sdk | ✅ | `json-permission` | — |
| Vercel AI SDK | framework | http | ✅ | `throw` | — |
| HTTP Eval-Server (any language) | framework | http | ✅ | `client-side` | — |
| MCP Gateway (any MCP-speaking agent) | framework | mcp | ✅ | `proxy-deny` | — |
| Claude Inference Hooks (claude.ai · Claude Code · Cowork) | framework | http | ✅ | `proxy-deny` | — |
| ElevenLabs Agents (voice) | framework | http | ✅ | `proxy-deny` | — |

**Multiplexers**

| Tool | Kind | Surface | Status | Blocking | Event types |
|---|---|---|---|---|---|
| Herdr | multiplexer | pass-through | — | — | — |

Legend: ✅ shipped · ⚠️ adapter shipped, but the agent never runs it · 🟡 roadmap · — sweep-only / not applicable. Surfaces: `hook-config` (config-file hooks) · `sdk` (in-process adapter) · `mcp` (proxy) · `http` (eval-server sidecar) · `rules-only` (static guardrails) · `pass-through` (spawns other agents; no interception surface of its own). Event types: what the adapter produces from what the agent actually sends; a rule on any other type never fires for that agent (— = not declared).

<!-- END GENERATED: coverage-matrix -->

\* Codex requires `codex-cli` ≥ `0.141.0-alpha.1`. Earlier versions (including the `0.140.0` stable release) have an upstream bug where `codex exec` never dispatches any hook at all — see the Codex section below.

The matrix shows what Prismor ships. The survey below shows what each harness offers; where they disagree (Kilocode, Trae, Warp, Junie, Roo), the registry entry is stale. Changing a registry surface or status changes what `prismor setup`, `discover` and `remediate` recommend, so those edits are left for a code change.

---

## Harness survey (2026-12-08)

Twenty-eight harnesses were checked against what Prismor's dispatcher needs: a pre-tool event that runs our command before the tool, the tool name and full input in the payload, a deny the harness honours, and a known failure mode.

**How it was checked.** Source was read at a pinned commit where it is public; shipped npm bundles or binaries were grepped where it is not; docs were read for the rest. Where a harness runs headless against an OpenRouter model without its own account, a **log-only probe hook** (not Prismor) was installed in a throwaway `HOME` and project, and the agent was asked to run `echo hello`, `echo PROBE_DENY`, read a file and write one. Each deny shape was then tried in turn. "Live" below means the hook log and the filesystem were checked, not the model's account of what happened. **No harness was run end to end with Prismor installed.**

### Which deny each harness honours

✓ honoured · ✗ ignored, the tool ran · ? not established. "Nested" is `{"hookSpecificOutput":{"permissionDecision":"deny",...}}`, "flat" is top-level `{"permissionDecision":"deny"}`, "decision" is top-level `{"decision":"block"|"deny","reason"}`.

| Harness (version) | Evidence | Exit 2 | Nested | Flat | Decision | On crash / timeout | Default timeout |
|---|---|---|---|---|---|---|---|
| Factory Droid (`@factory/cli` 1.29.0) | live | ✓ | ✓ | **✗** | ✓ `block` | open / open (`onFailure:"block"` closes) | 60 s |
| Letta Code (0.34.97) | live (exit 2), source (JSON) | ✓ | ✗ | ✗ | ✗ | open / open | 60 s |
| Kimi Code CLI (`@moonshot-ai/kimi-code` 2.9.1) | live (exit 2), source (JSON) | ✓ | ✓ | ✗ | ✗ | open / open, hard-coded | 30 s |
| CodeBuddy Code (2.190.0) | live | ✓ | ✓ | ✗ | ✓ `block` | open / **closed** | 60 s |
| iFlow CLI (0.5.19) | live | ✓, reason not shown | ✗ | ✗ | ✓ `block` | open / open | 60 s |
| Mistral Vibe (3.2.1) | live (exit 2, `deny`), source (rest) | **only with `strict = true`** | ✗ | ✗ | ✓ `deny` | open / open (`strict` closes) | 60 s |
| Cline file hooks (CLI 3.0.76) | live | **✗, exit code ignored** | ✗ | ✗ | `{"cancel":true}` kills the whole run | open / open | 120 s |
| pi-yaml-hooks (2026.9.26) | live | ✓ | ? | ? | ? | open / open | 60 s |
| Amazon Q Developer CLI | source | ✓ | ✗ | ✗ | ✗ | open / open | 30 s |
| Qoder CLI (1.1.107) | bundle + docs | ✓ | ✓ needs `hookEventName` | ✗ | `deny` only, not `block` | open / ? | 600 s |
| Auggie CLI (1.2.3) | bundle + docs | ✓ | ✓ | ✓ | ✓ | open / open, always | 60 s (ms in the nested form) |
| Devin CLI (3000.16.16) | bundle + docs | ✓ | ✓ (bundle) | likely ✗ | ✓ `block` | open / open | ? |
| Junie CLI (3110.7) | docs | ✓ | ? | ? | ✓ `block`/`deny` | open / open (`blockOnError` closes) | 10 s |
| Trae (IDE) | docs | ✓ | ✓ | ? | prompt only | open / open | 30 s |
| Cursor CLI (2026.09.23) | bundle | ✓ (stdout text) | ✓ (compat flag on) | — | Cursor `{"permission":"deny"}` | open / open (`failClosed` closes) | 60 s |
| VS Code agent mode, Local harness | source | ✓ | ✓ | **✗** | ✗ on PreToolUse | open / open | 30 s |
| VS Code agent mode, Copilot harness | docs | ✓ | ? | ✓ | ? | **closed** / open | 30 s |
| Copilot cloud agent | docs | ✓ | ? | ✓ | ? | **closed** / open | 30 s |
| Warp (Oz/Factory runs only) | source | ✓ | — | — | Cursor `{"permission":"deny"}` | open / open (`strict` closes) | 30 s |

Plugin-API harnesses are not in the table because the plugin decides: Kilo CLI and Pi block when the plugin throws or returns a block (both live), Cline when its plugin returns `{skip:true, reason}` (live), Amp when it returns `{action:"reject-and-continue"}` (docs).

What this means for the dispatcher:

- **Exit 2 with the reason on stderr is the one deny almost every config-hook harness honours.** The exceptions are Cline file hooks (exit codes ignored) and Mistral Vibe without `strict = true`.
- **A flat-only `permissionDecision` (what Prismor sent Copilot until this change) is ignored by Droid, Letta, Kimi Code, CodeBuddy, iFlow, Qoder and VS Code's Local harness.** Only Copilot (CLI, cloud agent, VS Code's Copilot harness) and Auggie read it. A new adapter should never copy the Copilot branch.
- **Nearly every harness fails open on a timeout.** CodeBuddy is the exception: a timeout blocks, so a slow judge there blocks the call. Write an explicit timeout above Prismor's own budget into every hook entry, and set the harness's fail-closed switch where it has one (`onFailure`, `failClosed`, `blockOnError`, `strict`).

### Prismor already runs inside these hosts, without a native install

Some harnesses load hook files Prismor writes for another agent. The hook then fires with the host's tool names under the other agent's `--agent` label, and a native install on top screens every call twice.

| Host | Loads | Consequence |
|---|---|---|
| Devin CLI | `~/.claude/settings.json`, `.claude/settings*.json`, on by default (`read_config_from.claude`) | Prismor's Claude hook fires with Devin tool names (`exec`, `edit`); a `Bash` matcher never matches; MCP calls can hide inside the `mcp_call_tool` meta-tool. |
| Cursor CLI (`cursor-agent`) | `~/.claude/settings.json`, `.claude/settings*.json` alongside `.cursor/hooks.json`, no gate found | With Prismor's Claude and Cursor hooks both installed, every call is screened twice; the Claude copy sees `Shell`, not `Bash`, and `MCP:<tool>`, which `mcp__.*` never matches. From the bundle; not run live. |
| VS Code agent mode | `~/.copilot/hooks/*.json` and `.github/hooks/*.json` by default; `.claude/settings*.json` only with `chat.useClaudeHooks` (default off) | Blocks in both harnesses now that Prismor sends both deny shapes (Local: source only, not run live); see [Copilot CLI](#github-copilot-cli). |
| Copilot cloud agent | `.github/hooks/*.json` in the cloned repo, nothing else | A committed Prismor project hook points at a local absolute Python path that does not exist in the sandbox; `preToolUse` treats the resulting exit 127 as a deny, so **every tool call is blocked** (inferred from the documented exit rules; not run). |
| Trae | `~/.claude/settings.json`, `.claude/settings*.json` when "Import hooks from Claude Code" is on | Same double-fire and tool-name mismatch as Devin; the shell tool is `RunCommand`. |
| Zed, JetBrains AI Assistant | External agents over ACP (Claude Agent, Codex, OpenCode, Junie, ...) | Each hosted agent keeps its own hooks; the host adds none. From docs; not run live. |

Detecting the host from the payload fixes the labels: Devin sends `prompt_id` and sets `DEVIN_PROJECT_DIR`; Cursor sends `conversation_id` and `generation_id`; VS Code Local sends `tool_use_id` with VS Code tool ids (`run_in_terminal`, `create_file`).

### Not yet integrated, ranked

| Harness | Fit | Effort | Closest template | Biggest gotcha |
|---|---|---|---|---|
| [Factory Droid](#factory-droid) | Claude-shape hooks, live | S | Claude + Codex patch parsing | Flat deny ignored; the TUI runs no hooks until the folder is trusted |
| [Letta Code](#letta-code) | Claude-shape hooks, live | S | Claude | A repo's `.letta/settings.json` can switch off user-scope hooks |
| [Kilo CLI](#kilo-cli-and-kilo-code) | OpenCode plugin, live | S | OpenCode | Reads `.kilo/`, not `.opencode/`; `--pure` drops plugins |
| [Kimi Code CLI](#kimi-code-cli-moonshot-ai) | Claude-shape hooks, live | S | Qwen + TOML writer | Fail-open is hard-coded; no project-scope hooks |
| [CodeBuddy Code](#codebuddy-code-tencent) | Claude-shape hooks, live | S | Claude | A timeout blocks the call |
| [iFlow CLI](#iflow-cli) | Claude-shape hooks, live | S | Qwen normalizer, exit 2 | The model never sees the deny reason |
| [Devin CLI](#devin-cli-cognition-ai) | Claude-shape hooks; already fires via `~/.claude` | S | Claude | Double-fire; Devin tool names |
| [Auggie CLI](#auggie-cli-augment-code) | Claude-shape hooks | S | Claude | Nested-form `timeout` is milliseconds |
| [Qoder CLI](#qoder-cli) | Claude-shape hooks | S | Claude | `decision` must be `deny`; 600 s default timeout |
| [Junie CLI](#junie-cli-jetbrains) | Claude-like hooks, flat `decision` | S | Claude | Project hooks ignored; 10 s default timeout |
| [Amazon Q Developer CLI](#amazon-q-developer-cli-aws) | Claude-shape hooks | S | Kiro | The built-in default agent has no hooks; repo unmaintained |
| [Mistral Vibe](#mistral-vibe) | Claude-like hooks | S–M | Codex/Qwen + TOML writer | Exit 2 is ignored unless `strict = true` |
| [Pi](#pi-coding-agent) | Native extension, live | S–M | OpenCode | Package renamed to `@earendil-works/pi-coding-agent` |
| [Trae](#trae--trae-cn-bytedance) | Claude-shape hooks | S–M | Claude | Hooks must be enabled in the IDE; may run in a sandbox |
| [Cline](#cline) | SDK plugin, live | M | OpenCode | File hooks cannot deny one call; only a plugin can |
| [Amp](#amp) | TypeScript plugin | M | OpenCode | `amp.permissions` delegate was removed 2026-12-04; plugin fail mode unknown |
| [Warp](#warp-agent-mode--oz) | Cursor-shape hooks, Oz/Factory runs only | M | Cursor | No hook surface for interactive Agent Mode |
| [Zed agent](#zed) | Static `tool_permissions` + MCP gateway | M | MCP gateway | No external judge |
| [Roo Code](#roo-code) | MCP gateway + deny list | S | MCP gateway | Repo archived 2026-05-15 |
| [Codebuff / Freebuff](#codebuff--freebuff) | MCP gateway | S | MCP gateway | The agent loop runs server-side |
| [Forge](#forge) | none; LLM proxy only | L | — | Lifecycle hooks are compiled in |
| [Aider](#aider) | none | — | — | Edits are parsed from reply text, not tool calls |

Effort: S is a normalizer plus a config writer, M adds a plugin file or a new install path, L needs an upstream change.

### Gaps found in shipped integrations

1. **Fixed: VS Code Local harness ignored Prismor's Copilot deny.** VS Code loads `~/.copilot/hooks/prismor.json`, but its Local harness reads only exit 2 or the nested shape, and Prismor printed only the flat shape with exit 0, so the tool ran. Every Copilot verdict (deny, ask, crash deny) now carries both the flat keys and `hookSpecificOutput` (`hook_failclosed.copilot_decision`); Copilot CLI 1.0.114 still denies with it (run live). The harness sends its model-facing tool names (`props.toolCall.name` in `toolCalling.tsx`); `_normalize_copilot` now maps `run_in_terminal`, `create_file`, `replace_string_in_file`, `insert_edit_into_file`, `multi_replace_string_in_file` (every path), `fetch_webpage` and `runSubagent`. VS Code side read in source at `microsoft/vscode` `5b37b7c`; not run live in VS Code.
2. **Mitigated: committed Copilot project hooks in the Copilot cloud agent** (table above). A project install pins this machine's Python path, which does not exist in the cloud sandbox; going by the docs, a non-zero `preToolUse` exit there denies, so every call would be blocked (not run live). `install-hooks --agent copilot --scope project` now says not to commit that file and to use `--portable`, which finds `prismor` on PATH and exits 0 when it is missing (`PRISMOR_HOOK_REQUIRED=1` makes that fail closed). To screen the cloud agent, install prismor in `copilot-setup-steps.yml`.
3. **Fixed: Claude Code's `PreSkillShellCommand` was not registered.** It fires before a skill's injected `` !`cmd` `` runs; that command is not a tool call, so Prismor's `PreToolUse` hook never saw it. `_merge_claude` now registers it (matcher `*`). Claude Code 2.1.337 sends `tool_name` (Bash or PowerShell) and `tool_input.command`, so the pre-call path screens it unchanged, and it accepts a `PreToolUse`-named verdict, turning ask and `updatedInput` into a block (read in the binary). Prismor never rewrites this event: with the OS sandbox on, a skill's command is blocked, since it cannot be wrapped. Run live: a skill's `!` command reached the hook with that payload, and exit 2 stopped it. Claude Code 2.1.326, which predates the event, skips the entry with a one-line warning and keeps the other hooks. Still unregistered (from the docs): `UserPromptExpansion` (the expanded skill or MCP prompt, which `UserPromptSubmit` never sees), `PermissionRequest`, `ConfigChange` (can block settings edits, so hook tampering), `Elicitation`/`ElicitationResult`, `PostToolBatch`, `TaskCreated`, `SubagentStart`. From the docs.
4. **Cursor CLI runs `beforeReadFile` after the read.** A deny withholds the content from the model, but the file was read. Hooks fail open unless the entry sets `failClosed: true`, which an enforce install now writes on the events that decide a call. From the bundle.
5. **Stale entries:** `kilocode` (registry and `docs/governance-surfaces.md` say rules-only/MCP; Kilo CLI now has blocking plugins), `trae`, `warp`, `junie` (all now have hooks), `roo` (archived), `kimi-code` (wrong config path), `factory-droid` (`blocking: json-permission` names the shape Droid ignores; docs moved to docs.factory.com).

---

## Currently supported

### Claude Code (Anthropic)

- **Config:** `.claude/settings.json` (project) or `~/.claude/settings.json` (user).
- **Events hooked:** `UserPromptSubmit` (matcher `*`); `PreToolUse`, `PostToolUse` and `PostToolUseFailure` with `_CLAUDE_TOOL_MATCHER` (`Task`/`Agent` cover subagent spawns; `Monitor`, `TaskOutput`, `TaskStop`, `SendMessage`, `Workflow`, `Cron*` and `ScheduleWakeup` cover background work, a Monitor's command screened as shell; `mcp__.*` every MCP tool). A failed call (`PostToolUseFailure`) is recorded in observe mode with its error as stderr; `SessionStart` (matcher `startup|resume|clear|compact|fork`) to scan project-memory files; `InstructionsLoaded` (matcher `nested_traversal|path_glob_match|include`) to scan an instruction file loaded later, from a subfolder, a path-scoped rule or an import (the model is told on its next tool result); `Stop` and `StopFailure` record the turn's reply (`last_assistant_message`) and this turn's thinking from the transcript, observe-only (`replies.py`). The same Stop also records each `<task-notification>` (a finished background agent, shell or Monitor) found in the transcript that no UserPromptSubmit carried: the desktop app queues these without firing the hook.
- **Blocking:** exit 2 from hook → block; stderr → rejection reason.
- **Sweep target:** `~/.claude/`.
- **Cloaking:** `prismor/runtime/cloaking/` installs `PreToolUse:Bash` + `PostToolUse:mcp__.*` + `UserPromptSubmit` hooks for `@@SECRET:<name>@@` substitution and scrub-on-output.
- **Code:** `prismor/runtime/hooks.py` `_merge_claude()`, `_normalize_claude()`.
- **Skill shell commands:** `PreSkillShellCommand` (matcher `*`) screens the shell command a skill or slash command injects while loading (`` !`cmd` ``), which `PreToolUse` never sees. Deny is exit 2; Prismor never rewrites it, so with the OS sandbox on it is blocked. 24 other events in the hooks reference stay unregistered; see [gaps](#gaps-found-in-shipped-integrations).
- **Other hosts load this config:** Devin CLI and Cursor CLI read `~/.claude/settings.json` by default, Trae and VS Code on opt-in. The hook then fires with their tool names (`exec`, `Shell`, `RunCommand`). See [the survey](#prismor-already-runs-inside-these-hosts-without-a-native-install).

### Cursor

- **Config:** `.cursor/hooks.json` (schema-validated).
- **Events hooked:** `sessionStart`, `preToolUse`, `beforeSubmitPrompt`, `beforeShellExecution`, `afterShellExecution`, `beforeMCPExecution`, `afterMCPExecution`, `beforeReadFile`, `afterFileEdit`, plus `afterAgentResponse`/`afterAgentThought` to record the reply and reasoning ([Cursor hooks](https://cursor.com/docs/agent/hooks)). `preToolUse` fires for every tool, so it is registered with the matcher `^(Write|Delete|Task|Grep)$`: those have no other event before they run, while shell and reads have their own. A `--portable` install adds `^MCP:`, because `beforeMCPExecution` does not fire in Cursor's cloud agents; in a conversation Prismor saw start locally (`sessionStart`, which cloud agents do not fire either) that copy steps aside. Installs from before this change need `prismor install-hooks --agent cursor` again to get it, with the `--scope` and `--mode` they were installed with (the defaults are `project` and `observe`). Every entry sets `timeout: 60`. An enforce install sets `failClosed: true` on `preToolUse`, `beforeShellExecution`, `beforeMCPExecution` and `beforeReadFile`; an observe or portable one does not. Not run live yet: from the docs and the 2026.09.23 bundle. Reinstalling removes the `beforeShellCommand`/`afterShellCommand`/`beforeFileWrite`/`afterFileWrite` entries older releases wrote (Cursor has no such events, so they never fired).
- **Blocking:** on a deny, exit 2 with a plain-text reason on stdout. On exit 2 Cursor does not parse stdout as JSON; it denies and shows the trimmed stdout verbatim (checked against the cursor-agent `2026.10.01` hook executor). Step-up is `{"permission": "ask"}` on `beforeShellExecution` / `beforeMCPExecution`; on `beforeReadFile`, `preToolUse` and `beforeSubmitPrompt`, which cannot ask, it fails closed to deny. An allowed call answers `{}` (no opinion): Cursor counts empty output as a failed hook. `after*` and `sessionStart` are reported, never blocked.
- **Sweep target:** `~/.config/Cursor/`.
- **Code:** `prismor/runtime/hooks.py` `_merge_cursor()`, `_normalize_cursor()`.
- **Cursor CLI (`cursor-agent`, bundle 2026.09.23, not run live):** reads the same `hooks.json` files (plus enterprise `/Library/Application Support/Cursor/hooks.json` and team-managed hooks) and fires the same events with the same exit-2 contract, so this integration covers it. Differences: `beforeReadFile` runs **after** the read (a deny withholds the content from the model); hooks fail open on crash or timeout (60 s) unless the entry sets `"failClosed": true` (enforce installs do); and it also loads `~/.claude/settings.json` and `.claude/settings*.json` hooks, so with Prismor's Claude integration installed too, each call is screened twice, the Claude copy with Cursor tool names.

### Windsurf (Codeium Cascade)

- **Config:** `.windsurf/hooks.json` (project) or `~/.codeium/windsurf/hooks.json` (user).
- **Events hooked:** `pre_user_prompt`, `pre_read_code`, `post_read_code`, `pre_write_code`, `post_write_code`, `pre_run_command`, `post_run_command`, `pre_mcp_tool_use`, `post_mcp_tool_use`, `post_cascade_response` (the turn's reply, `tool_info.response`, recorded observe-only).
- **Sweep target:** `~/.codeium/`.
- **Code:** `prismor/runtime/hooks.py` `_merge_windsurf()`, `_normalize_windsurf()`.

### OpenClaw

- **Config:** a plugin Prismor writes to `~/.openclaw/extensions/prismor/` (global) or `<workspace>/.openclaw/extensions/prismor/` (project): `index.js` with the dispatcher command baked in, plus the `openclaw.plugin.json` manifest OpenClaw requires. OpenClaw enables installed extensions by default. Builds up to 1.61 wrote a `{"plugins": [...]}` entry to `~/.openclaw/config.json` / `.openclaw/plugins.json`, which OpenClaw never read, so OpenClaw ran ungoverned; install and uninstall now remove that entry.
- **Plugin hooks:** `before_tool_call` (pre), `after_tool_call` (record), `message_received` (inbound channel messages, record only).
- **Blocking:** dispatcher exit 2 → the handler returns `{block: true, blockReason}`. A hook that errors or times out lets the call run.
- **Verified live** against OpenClaw 2026.3.2 (2026-10-15): `chmod -R 777` and an agent write to `.prismor/policy.yaml` blocked, `ls` allowed, sessions recorded as `agent=openclaw`.
- **Code:** `prismor/runtime/hooks.py` `_write_openclaw_plugin()`, `_normalize_openclaw()`. **Docs:** [docs/openclaw.md](../openclaw.md).

### Hermes Agent (Nous Research)

Prismor integrates with Hermes at two layers, both Python plugins Hermes loads into its own process. Hermes loads a plugin only when its name is in `plugins.enabled` in `~/.hermes/config.yaml` (the installers add it), and loads project plugins only with `HERMES_ENABLE_PROJECT_PLUGINS=1`.

**1. Policy hooks** (`prismor install-hooks --agent hermes`):
- **Config:** `~/.hermes/plugins/prismor/` (global) or `./.hermes/plugins/prismor/` (project): `plugin.yaml` + `__init__.py`. Builds up to 1.61 wrote a JS plugin and a `~/.hermes/config.json` Hermes never read; install and uninstall now remove them.
- **Plugin hooks:** `pre_tool_call` (block), `post_tool_call` (record), `pre_llm_call` (screen the user turn; Hermes cannot stop a turn here, so a flagged prompt becomes context telling the model not to act on it).
- **Verified live** against Hermes Agent v0.19.0 (2026-10-15): `chmod -R 777` blocked, `ls` allowed, sessions recorded as `agent=hermes`.
- **Session history:** offline analysis of `~/.hermes/sessions/*.jsonl` via `prismor analyze-history --agent hermes`, which sweeps the whole store automatically. The Hermes transcript adapter is contract-tested but has not been verified against real Hermes session data — run it with `--strict` and report a zero-event sweep. See [Transcript Ingest](../transcript-ingest.md).
- **Code:** `prismor/runtime/hooks.py` `_write_hermes_plugin()`, `_normalize_hermes()`.

**2. Secret cloaking** (`prismor cloak install --agent hermes --scope global`):
- **Install:** copies the plugin to `~/.hermes/plugins/prismor-cloak/` and enables it. The `hermes_agent.plugins` entry point in `pyproject.toml` only applies when `prismor` is installed into Hermes' own virtualenv, and still needs `plugins.enabled`.
- **Hooks installed:** `pre_tool_call` (secret guard), `tool_execution` middleware (decloak: placeholders are replaced only in the copy that executes), `post_tool_call` (audit), `transform_terminal_output` / `transform_tool_result` (scrub), `pre_gateway_dispatch` (paste guard).
- **Auto-vaulting:** pasted secrets are vaulted under `auto_<hash>` names and the agent only ever sees the placeholder.
- **Verified live** against Hermes Agent v0.19.0: a placeholder in a `terminal` call ran with the real value (hash matched) while the output, transcript and Hermes' `state.db` held only the placeholder.
- **Code:** `prismor/runtime/cloaking/hermes_installer.py`, `prismor/runtime/cloaking/hermes_plugin_entry.py`.
- **Docs:** [docs/hermes.md](../hermes.md).

### GitHub Copilot CLI

- **Config:** `~/.copilot/hooks/prismor.json` (user) or `.github/hooks/prismor.json` (project). Copilot loads only `*.json` files in those directories.
- **Events hooked:** `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`. With PascalCase event names Copilot sends Claude-shaped payloads. No hook carries the reply: `Stop` gives `transcript_path` (the session's `events.jsonl`), and the reply, reasoning and model are read from its last turn (verified live, CLI 1.0.90). camelCase `agentStop` names no event, so it is not used.
- **Blocking:** hook emits `{"permissionDecision": "deny", "permissionDecisionReason": "...", "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", ...}}` on stdout with exit 0 (`hook_failclosed.copilot_decision`). Copilot CLI reads the flat keys (1.0.114, live); VS Code's Local harness reads only the nested ones. Copilot denies a call when the hook exits nonzero, so a crash or timeout in observe mode exits 0.
- **Repo settings can switch hooks off:** `disableAllHooks` in `.github/copilot/settings.json`, `.github/copilot/settings.local.json` or the two `.claude/` settings files stops every hook but the machine's own policy hooks. `prismor doctor` names the file.
- **Machine-wide:** `prismor setup --system` writes `50-prismor.json` into Copilot's policy hook directory: `/etc/github-copilot/policy.d/` on Linux and macOS, `C:\ProgramData\GitHub\Copilot\policy.d\` on Windows ([hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference#policy-hooks)). Run live on Linux with CLI 1.0.129 and a mock model:
  - With `allowManagedHooksOnly` or `strictPluginOnlyCustomization: ["hooks"]` in `managed-settings.json`, the policy hook runs and the per-user hook does not. `disableAllHooks` does not stop it either.
  - Prismor's deny wins over a managed `permissions.allow` rule for the same command.
  - **An entry needs `bash` (or `powershell`).** GitHub's reference says `command` alone will do, but in a policy file the CLI then denies every call with "Neither 'bash' nor 'powershell' specified". Prismor writes both.
  - A file that root does not own, that others can write, or that is a symlink is **skipped, and calls run unscreened**. Only Copilot's log file says so. `prismor doctor` fails on all three.
  - With `--plugin-dir`, the plugin's own hooks do not load under `allowManagedHooksOnly`, but its MCP tools do. Their calls reach Prismor as `<server>-<tool>`; nothing in the payload names the plugin or its folder.
  - From the reference, not run: a policy hook that times out lets the call through. The macOS and Windows paths have not been run live.
- **Static layer:** `--allow-tool` / `--deny-tool` / `--allow-all-tools` CLI flags apply before the hook fires (deny beats allow). Useful as defense-in-depth.
- **Payload note:** arguments arrive in `tool_input` (PascalCase events) or `toolArgs` (camelCase events), as an object or as raw `apply_patch` text. File tools use Copilot's keys: `{path}`, `{path, file_text}`, `{path, old_str, new_str}`. Captured live on Copilot CLI 1.0.88; see `tests/test_copilot_normalizer.py`.
- **Code:** `prismor/runtime/hooks.py` `_merge_copilot()`, `_strip_copilot()`, `_normalize_copilot()`.
- **VS Code agent mode loads this file** (`~/.copilot/hooks/` and `.github/hooks/` are in `chat.hookFilesLocations` by default; source `microsoft/vscode` @ `5b37b7c`, not run live). It has two harnesses:
  - **Local** (deprecated, removed February 2027): reads only exit 2 or nested `hookSpecificOutput.permissionDecision`. A flat-only deny was ignored there; Prismor now sends both shapes. It ignores matchers and sends its model-facing tool names (`run_in_terminal`, `create_file`, `replace_string_in_file`, `insert_edit_into_file`, `multi_replace_string_in_file`, `fetch_webpage`, `runSubagent`), which `_normalize_copilot` maps. Fails open, 30 s.
  - **Copilot** (the Copilot CLI runtime): likely behaves as Copilot CLI does, but VS Code warns that PascalCase files "may not work in Copilot sessions"; the camelCase form (`preToolUse` with `toolName`/`toolArgs`) is the forward path.
- **Copilot cloud agent** runs only `.github/hooks/*.json` from the repository, in a Linux sandbox. A committed Prismor project hook names a local absolute Python path, which exits 127 there, and `preToolUse` treats a non-zero exit as deny, so every call would be blocked (from the docs; not run). `install-hooks` says so for a project install; commit a `--portable` install instead.

### Google Antigravity

- **Config:** `~/.gemini/config/hooks.json` (user, every workspace) or `<repo>/.agents/hooks.json` (project). Antigravity 2.19+ (desktop app and `agy` CLI) reads lifecycle hooks from a `hooks.json` in its customization roots, keyed by hook name; Prismor registers itself as the `prismor` entry.
- **Before each model call:** `PreInvocation` can add a system message and can stop the turn. Prismor uses it to warn the model about a tool result flagged as an injection, and in enforce mode to stop a prompt that holds a raw secret. A stopped prompt stays in agy's conversation and is sent with the next message (seen live on `agy` 1.5.30), so the conversation stays stopped until you start a new one. agy's own files keep the raw value: Prismor does not rewrite a transcript agy is still appending to.
- **Events hooked:** `PreToolUse` with matcher `*`. `PostToolUse` carries no tool call (only `stepIdx`/`error`), so it is not registered.
- **Blocking:** hook prints `{"decision": "deny", "reason": "..."}` on stdout; a step-up rule prints `force_ask` (prompts even if the user chose "Always Allow"). An allowed call prints nothing, which leaves Antigravity's own permission settings in charge: Prismor never auto-approves. Verified end to end on `agy` 2.19.1: a blocked `chmod -R 777` came back to the model as `tool call denied by pre-tool hook: Prismor blocked this action ...`.
- **Payload note:** camelCase, `{toolCall: {name, args}, conversationId, workspacePaths, transcriptPath}`. Tool names are lowercased step types with PascalCase args: `run_command {CommandLine, Cwd}`, `view_file {AbsolutePath}`, `write_to_file {TargetFile, CodeContent}`, `call_mcp_tool {ServerName, ToolName, Arguments}` (captured live). The hook runs from the `hooks.json` directory, so the workspace comes from `workspacePaths`. Hook timeout is set to 60s (Antigravity's default is 30s).
- **Tool output:** no Antigravity hook payload carries it. Prismor reads it from the conversation transcript (`transcriptPath`, `GENERIC` rows; background-command results from `SYSTEM_MESSAGE` rows) on `PostInvocation`, `Stop` and the next `PreToolUse`, and records each as a `tool_result`: scanned and redacted like other agents' output, after the call, so never blocked. `PostToolUse` is not registered because the row is written only after it returns ([antigravity-cli#1138](https://github.com/google-antigravity/antigravity-cli/issues/1138); confirmed on `agy` 1.5.17). Hooks installed earlier have no `PostInvocation`/`Stop` and miss the last results of a turn until `prismor install-hooks` is re-run.
- **Install:** `prismor install-hooks --agent antigravity --scope global --mode enforce`, or pick Antigravity in `prismor setup`.
- **Snap package:** the community `antigravity-cli` snap is confined: its home folder is `~/snap/antigravity-cli/common`, and it can't read hidden folders in your home or the system Python. A normal install can't start there, and `agy` 1.5.30 runs the call when a hook fails to start. `install-hooks`, `setup`, `status` and `doctor` check for this. Use an `agy` that is not a snap.
- **Code:** `prismor/runtime/hooks.py` `_merge_antigravity()`, `_strip_antigravity()`, `_normalize_antigravity()`.

### Codex (OpenAI)

- **Config:** `~/.codex/hooks.json` (user) or `<repo>/.codex/hooks.json` (project). MCP/skill scan also reads `~/.codex/config.toml` and `<repo>/.codex/config.toml` — both `hooks.json` and inline `[[hooks.PreToolUse]]`-style TOML hook declarations work identically.
- **Events hooked:** `UserPromptSubmit`, `PreToolUse`, `PermissionRequest`, `PostToolUse`, `SubagentStop`, `Stop` (the turn's reply, plus any readable reasoning summary from the rollout).
- **Matchers installed:** `Bash|apply_patch|spawn_agent|collaborationspawn_agent|webrun|mcp__.*` (`webrun` is the web tool; re-run `prismor install-hooks --agent codex` on older installs). Not `*`: Codex also fires hooks for `update_plan`, which would add a hook run to a frequent, harmless tool. Text typed into a running shell (`write_stdin`) fires no hook (codex-cli 0.171.0). Verified against a real `codex exec` session: `Bash` is the actual tool name Codex reports to `PreToolUse`/`PostToolUse`.
- **Blocking:** exit 2 from hook → block; stderr → rejection reason. Verified end to end — a policy-blocked command (`rm package-lock.json`, matched by the `lockfile-deletion` rule) was actually denied by Codex's tool router before execution, with the file left untouched.
- **Sweep target:** `~/.codex/`.
- **Minimum version: `codex-cli` ≥ `0.141.0-alpha.1`.** Earlier versions, including the `0.140.0` stable release, have an upstream bug ([openai/codex#26383](https://github.com/openai/codex/issues/26383), [#26452](https://github.com/openai/codex/issues/26452)) where `codex exec` never dispatches *any* hook — not because of config shape, matcher syntax, or hook trust, but because `--dangerously-bypass-hook-trust` silently failed to propagate to the exec thread, so hooks (which require persisted trust) were dropped before dispatch even without `exec` printing an error. Fixed in [openai/codex#26434](https://github.com/openai/codex/pull/26434), merged 2026-06-16, first shipped in `rust-v0.141.0-alpha.1`. As of this writing that fix has not yet reached a stable release tag — pin to an alpha ≥ that build if you need working Codex hooks today, and watch for the next `0.141.x` (or later) stable release.
- **Required feature flag:** Codex's hook dispatcher additionally requires `[features].hooks = true` (previously `codex_hooks`, deprecated in current stable) in the **user-level** `~/.codex/config.toml` — read from nowhere else, not even a project-scoped `.codex/config.toml`. Without it, hooks are silent no-ops: no error, no warning, every tool call passes straight through. `install_hooks()` now sets/migrates this automatically as of PrismorSec/prismor#149 (verified live against `codex-cli 0.142.5`: a destructive command that should have been blocked instead ran and deleted its target file before this fix).
- **Input rewrite (MODIFY verdicts, sandbox):** Codex only applies `updatedInput` next to `permissionDecision: "allow"`, which also skips Codex's own approval prompt for that call. So rewriting is opt-in via `PRISMOR_REWRITE_AUTO_APPROVE=1`; without it a MODIFY verdict fails closed to a deny. Qwen Code behaves the same way. See `prismor/runtime/hook_caps.py`.
- **Code:** `prismor/runtime/hooks.py` `_merge_codex()`, `_strip_nested()`, `_normalize_codex()`, `_ensure_codex_hooks_feature_enabled()`.

### Grok Build (xAI)

- **Config:** `~/.grok/hooks/prismor.json` (user) or `<repo>/.grok/hooks/prismor.json` (project). Grok reads a directory of independent hook files (`~/.grok/hooks/*.json` / `<repo>/.grok/hooks/*.json`), so Prismor owns a dedicated file instead of merging into a shared one.
- **Events hooked:** `UserPromptSubmit`, `PreToolUse`, `PostToolUse`. `PreToolUse` is Grok's only blocking event.
- **Matchers installed:** `PreToolUse` matches `Bash|monitor|Read|Edit|MultiEdit|Write|WebFetch|WebSearch|mcp__.*|.+__.+`; `PostToolUse` matches every tool (`""`). Grok's matcher maps the Claude names to its own, but the payload carries Grok's real names (`run_terminal_command`, `read_file`, `search_replace`, `web_search`) and puts its snake_case event (`pre_tool_use`) in `hookEventName` with the PascalCase one in `hook_event_name` ([grok-build hooks guide](https://github.com/xai-org/grok-build/blob/main/crates/codegen/xai-grok-pager/docs/user-guide/10-hooks.md)).
- **Blocking:** exit 2 from hook → block; stdout `{"decision": "deny", "reason": "..."}` supplies the reason shown to the user. Exit 0 → allow. Any other exit code, a crash, or a timeout fails **open** on Grok's side (documented behavior, not a Prismor choice).
- **Sweep target:** `~/.grok/`.
- **Verified live (2026-11, grok 1.0.5 and 1.0.92):** tool output arrives in `toolResult`, with shell output and grep matches as byte arrays (Prismor decodes them). `monitor` runs a shell command, so `PreToolUse` screens it as one; a deny on it stops the command. `PreToolUse` does **not** match `list_dir` or `grep`.
- **Project-hook trust:** Grok requires trust before running project-level hooks (`/hooks-trust` or `--trust` inside `grok`, recorded in `~/.grok/trusted_folders.toml`). This is a one-time manual step Prismor does not automate.
- **Code:** `prismor/runtime/hooks.py` `_merge_grok()`, `_strip_grok()`, `_normalize_grok()`.

### Kiro CLI (AWS)

- **Config:** `~/.kiro/agents/kiro_default.json` (user) or `<repo>/.kiro/agents/kiro_default.json` (project). Unlike every other shipped agent, Kiro's hooks are not a dedicated hooks file — they're a `"hooks"` field inside a *named agent config*, and the one that runs by default (`kiro_default`) has no on-disk file until one is created.
- **Events hooked:** `userPromptSubmit`, `preToolUse`, `postToolUse` (lowerCamelCase — Kiro's own convention, distinct from every other agent's PascalCase event names). `preToolUse` is the only blocking event; a `stop` hook also exists (can block session termination via JSON) but is intentionally not wired, same precedent as skipping Claude's `Stop` hook.
- **Matcher:** entries omit the `matcher` field entirely, which Kiro documents as applying the hook to every tool — the broadest coverage, equivalent to the `"*"`/`mcp__.*` matchers used elsewhere.
- **Blocking:** exit 2 from the `preToolUse` hook blocks the tool call, with stderr surfaced back to the model as context. No structured stdout JSON response is required (unlike Grok/Copilot) — this fits the same fail-closed `else` branch already used for Cursor/Windsurf/Codex.
- **Self-contained install, not a hooks-only fragment.** Whether Kiro merges a partial `kiro_default.json` override with its built-in tool list, or replaces it outright, is undocumented — kiro.dev has no example of overriding the built-in default agent, only creating new named ones. To avoid silently stripping a user's default tools (`read`, `write`, `shell`, ...) the moment Prismor installs hooks, a *fresh* file is seeded with an explicit tools list (`_KIRO_DEFAULT_TOOLS`) alongside the hooks. An existing file — the user's own customized `kiro_default`, or a prior Prismor install — is left otherwise untouched; only `"hooks"` is merged into it.
- **Tool-name taxonomy:** canonical snake_case (`execute_bash`, `fs_read`, `fs_write`, `use_aws`) plus short aliases (`shell`, `read`, `write`, `aws`) — normalization matches on both forms. `fs_write`'s `tool_input` shape (`{"operations": [{"mode": ..., "path": ...}]}`) is not fully documented past the `path` field; content extraction from the first operation is best-effort with several fallback field names.
- **Sweep target:** `~/.kiro/`.
- **Not yet verified against a live `kiro-cli` binary.** Built from [kiro.dev/docs/cli/hooks](https://kiro.dev/docs/cli/hooks/), the [agent configuration reference](https://kiro.dev/docs/cli/custom-agents/configuration-reference/), and community documentation at [Ar9av/agent-manual](https://github.com/Ar9av/agent-manual/blob/main/tools/kiro/README.md). Before relying on this in `enforce` mode, confirm live whether a partial `kiro_default.json` is merged or replaces built-in defaults, and verify a deliberately blocked command is actually denied end to end.
- **Code:** `prismor/runtime/hooks.py` `_merge_kiro()`, `_strip_kiro()`, `_normalize_kiro()`.

### Crush (Charmbracelet)

- **Config:** `crush.json` (project root) or `~/.config/crush/crush.json` (user).
- **Events hooked:** `PreToolUse`, `PostToolUse`. `PostToolUse` carries the tool output in `tool_response` (verified live 2026-11, crush v0.102.0, including a shell command that exited non-zero). It was added in v0.99; v0.86 and v0.98 ignore the entry and start normally. There is no prompt-submit event.
- **Matcher:** an empty-string matcher (`""`) is used for full coverage — verified it fires for a non-bash tool, not just the shell tool.
- **Blocking:** exit 2 blocks the tool call, with the reason read from **stderr only**. A `{"decision":"block","reason":"..."}` stdout envelope — the convention several other agents in this table use — was tested live and silently ignored; do not copy that pattern here.
- **Tool-name taxonomy:** shell tool is `bash`. `view` reads a file; `write`/`edit`/`multiedit` write; `fetch`/`download`/`sourcegraph` are network.
- **Sweep target:** `~/.config/crush/`.
- **Code:** `prismor/runtime/hooks.py` `_merge_crush()`, `_strip_crush()`, `_normalize_crush()`.

### OpenHands

- **Config:** `<repo>/.openhands/hooks.json` (project). No documented global path; a "global"-scope install falls back to `~/.openhands/hooks.json` (unverified — matches where OpenHands' other global state lives, but no official doc confirms a global hooks.json is ever read).
- **Events hooked:** `PreToolUse`, `PostToolUse`, `UserPromptSubmit`. Verified live (2026-07, openhands v1.21.0): a `PreToolUse` hook fires and a non-zero exit genuinely blocks the tool call (confirmed via the CLI's own `--headless` output). `PostToolUse` carries the observation in `tool_response` (verified live 2026-11, OpenHands CLI 1.16.0).
- **Tool-name taxonomy:** shell tool is `terminal` — **not** `execute_bash`, which is the name used elsewhere in this codebase's own docs for other agents and is easy to copy by mistake.
- **Payload shape note:** the event-name field in the hook's stdin JSON is `event_type`, not `hook_event_name` like the Claude/Codex-family agents — a real schema difference between OpenHands and most of this table, not a typo.
- **Blocking:** exit 2 from the hook blocks the tool call; falls into the same fail-closed `else` branch as Cursor/Windsurf/Codex/Kiro.
- **Sweep target:** `~/.openhands/`.
- **Code:** `prismor/runtime/hooks.py` `_merge_openhands()`, `_strip_openhands()`, `_normalize_openhands()`.

### Qwen Code (Alibaba)

- **Config:** `.qwen/settings.json` (project) or `~/.qwen/settings.json` (user).
- **Events hooked:** `UserPromptSubmit`, `PreToolUse`, `PostToolUse`. Verified live (2026-07, qwen-code v0.20.1): a `PreToolUse` hook fires and genuinely blocks via a `hookSpecificOutput.permissionDecision: "deny"` stdout envelope.
- **Tool-name taxonomy:** hooks are Claude-Code-shaped (same field names, matcher syntax), but with Qwen's **own** tool ids — the shell tool is `run_shell_command`, not `Bash`. A matcher of `"Bash"` copied from the Claude integration silently never fires; `"*"` is used here instead for guaranteed coverage.
- **Blocking:** a **nested** stdout JSON envelope (`{"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": "..."}}`), not the flat shape Copilot uses. This needed its own `cli.py` branch — it doesn't fit any existing blocking pattern in this table. Verified the deny is honored even without a non-zero exit code, so this dispatcher path intentionally does not `raise SystemExit(2)` afterward.
- **Non-interactive gotcha (not a hook bug, but easy to mistake for one):** running `qwen -p "..."` without `-y`/`--yolo` leaves shell-tool approval unable to proceed in a non-interactive session; a small/cheap model can then narrate a plausible-sounding fake "command succeeded" or "blocked by your hook" result without any tool call — or hook — actually running. Always pass `-y` when testing or scripting this integration, and don't trust the model's narration as proof a hook fired; check the hook's own side effects.
- **Sweep target:** `~/.qwen/`.
- **Code:** `prismor/runtime/hooks.py` `_merge_qwen()`, `_strip_qwen()`, `_normalize_qwen()`.

### Continue CLI

- **Config:** `.continue/settings.json` (project) or `~/.continue/settings.json` (user). Continue CLI also reads `.claude/settings.json`/`~/.claude/settings.json` for cross-compatibility, but this integration targets its own native path.
- **Events hooked:** `UserPromptSubmit`, `PreToolUse`, `PostToolUse` — schema is deliberately Claude-Code-compatible (same field names, same tool-name convention: `Bash`, `Read`, `Edit`, `MultiEdit`, `Write`).
- **Blocking:** exit 2, same as Claude/Codex/Kiro — falls into the generic fail-closed `else` branch.
- **⚠️ Installed hooks do not run:** verified live (2026-11, `cn` v1.5.47): no hook event fired in headless (`cn -p`) mode or in the interactive TUI. The published build defines a hook service whose `fireEvent` has no caller. Do not treat Continue CLI as protected.
- **Sweep target:** `~/.continue/`.
- **Code:** `prismor/runtime/hooks.py` `_merge_continue()`, `_strip_continue()`, `_normalize_continue()`.

### Goose (Agentic AI Foundation, formerly Block)

- **Config:** a scaffolded plugin directory following goose's Open Plugins spec — `<repo>/.agents/plugins/prismor/hooks/hooks.json` (project) or `~/.agents/plugins/prismor/hooks/hooks.json` (user). Goose auto-discovers any directory under `.../plugins/<name>/` containing `hooks/hooks.json`; unlike OpenClaw/Hermes there's no central `"plugins": [...]` list to register — a static `plugin.json` manifest is scaffolded alongside the hooks file as a one-time side effect.
- **Events hooked:** `PreToolUse`, `UserPromptSubmit`. Tool output is **not** captured: goose v1.61.1 fires `PostToolUse` but its payload has no output (`HookContext.tool_output` is declared and never set; verified live 2026-11), so it is not registered.
- **Tool-name taxonomy:** the built-in shell tool's real name is `shell` — verified live (2026-07, goose v1.44.0) that this is **not** `developer__shell`, which is what goose's own official documentation example currently shows. A matcher copied straight from goose's docs would silently never fire; `".*"` is used here instead.
- **Payload shape note:** the event-name field is `event`, not `hook_event_name`.
- **Blocking:** exit 2 blocks (stderr reason), OR a `{"decision":"block","reason":"..."}` stdout envelope — both confirmed live. This fits the generic fail-closed `else` branch; no special-case needed in `cli.py`.
- **Sweep target:** `~/.config/goose/`.
- **Code:** `prismor/runtime/hooks.py` `_merge_goose()`, `_strip_goose()`, `_normalize_goose()`.

### Gemini CLI (Google)

- **Config:** `.gemini/settings.json` (project) or `~/.gemini/settings.json` (user). Gemini also layers `/etc/gemini-cli/settings.json` (system), which Prismor does not write. Same nested Claude-shape `hooks.<Event>[].matcher` + `.hooks[]` entries, each `{type: "command", name: "prismor", command}`.
- **Events hooked:** `BeforeTool`, `AfterTool` with matcher `run_shell_command|read_file|read_many_files|write_file|replace|replace_in_file|web_fetch|google_web_search|web_search|mcp__.*` (gemini-cli 0.63 names its edit tool `replace` and web search `google_web_search`; the older names are kept); `SessionStart` (matcher `*`) to scan `GEMINI.md` / `AGENTS.md`; `BeforeAgent` (the prompt) and `AfterAgent` (the reply, `prompt_response`, recorded only: exit 2 there makes Gemini retry). Gemini's other events (`BeforeModel`, `BeforeToolSelection`, `AfterModel`, `SessionEnd`, `Notification`, `PreCompress`) are not hooked.
- **Payload:** JSON on stdin with `session_id`, `transcript_path`, `cwd`, `hook_event_name`, `timestamp`, `tool_name`, `tool_input`.
- **Blocking:** exit 2 from `BeforeTool` blocks the call; stderr is the rejection reason.
- **Verified live (2026-10, gemini-cli 0.63.0):** hooks fire for `SessionStart`, `BeforeTool` and `AfterTool`. A lockfile deletion and a secret read were blocked. The post-tool injection notice and the `GEMINI.md` memory-poisoning notice reached the model. Built from the [hooks reference](https://geminicli.com/docs/hooks/reference/).
- **Project hooks need a trusted folder.** Gemini loads no project-scope hooks in an untrusted folder (`--skip-trust` alone is not enough; the debug log shows "Hook registry initialized with 0 hook entries"). Trust the folder, set `GEMINI_CLI_TRUST_WORKSPACE=true`, or install at user scope.
- **Code:** `prismor/runtime/hooks.py` `_merge_gemini()`, `_strip_nested()`, `_normalize_gemini()`.

### OpenCode

- **Config:** a plugin module Prismor writes to `.opencode/plugins/prismor.js` (project) or `~/.config/opencode/plugins/prismor.js` (user). OpenCode auto-loads every JS/TS file in those directories, so nothing is registered in `opencode.json`. Builds before this one wrote a `"plugins"` list to `.opencode/plugins.json`, which OpenCode never reads; install and uninstall remove that legacy entry (and the file, if nothing else is in it).
- **Hooks:** `tool.execute.before`, `tool.execute.after`, sent to the dispatcher as `PreToolUse` / `PostToolUse` with the session's directory as `cwd`. The module exports a single plugin, `export const PrismorPlugin = async ({ directory }) => ({ ... })`; the tool name is `input.tool`, its arguments are `output.args` (before) or `input.args` (after), and the result is `output.output` (built-ins) or `output.content` (MCP tools).
- **Blocking:** the plugin pipes the event to the Prismor dispatcher without blocking OpenCode's event loop; on exit 2 it does `throw new Error(reason)` inside `tool.execute.before`, which is how OpenCode blocks a call. The after hook never throws (the call already ran): a finding about the output, such as a prompt injection, and any `additionalContext` the dispatcher prints are appended to the output the model sees.
- **Tools:** `bash`, `read`, `write`, `edit` (`filePath`, `newString`), `apply_patch` (`patchText`, the edit tool OpenCode gives GPT models; path from the patch headers), `webfetch`/`websearch`. MCP tools arrive as `<server>_<tool>` and are matched against the servers in OpenCode's config, then classified like every other agent's `mcp__server__tool`. `glob`/`grep` reach policy as tagged unmapped tools.
- **Discovery:** `opencode.json`/`opencode.jsonc`/`config.json` in `~/.config/opencode` (or `$OPENCODE_CONFIG_DIR`) and `opencode.json(c)` in the project or `.opencode/`; JSONC is parsed. Its `mcp` servers are part of the MCP inventory, and skills under `{skill,skills}/` there and `.agents/skills` are scanned.
- **Verified live** against `opencode` 1.19.0 (2026-10-15): `chmod -R 777` blocked, benign commands recorded as `agent=opencode`, reads of `.env` and writes to `.prismor/policy.yaml` blocked. Plugin contract rechecked against the `opencode` 1.19.2 source and binary (2026-10-16). The plugin only blocks on dispatcher exit 2, so if the dispatcher crashes or exceeds its 60 s timeout the call runs (fails open). OpenCode logs a plugin that fails to load and never shows it, so when `opencode` is on PATH `install-hooks` and setup ask it (`opencode debug config`, then `opencode debug agent build --print-logs`) and print `NOT active: <why>` instead of "Installed"; and `opencode --pure` skips external plugins; the MCP mirror still holds there.
- **MCP mirror:** `prismor mirror on --agent opencode` disables the natives with `permission` denies (project block and each built-in agent); `tools: {x: false}` alone loses to any `permission` allow. Mirrored calls (`prismor-tools_Bash`, ...) are screened by the gateway and skipped by the plugin, so they are logged once.
- **Code:** `prismor/runtime/hooks.py` `_write_opencode_plugin()`, `_normalize_opencode()`, `opencode_mcp_tool_name()`; `prismor/runtime/scanner.py` `_opencode_configs()`; `prismor/runtime/mirror_cli.py` `mirror_on_opencode()`.

---

## Production frameworks — in-process SDK adapters

Framework agents deployed in production (not coding IDEs) expose no hook-config
files. The control point is an **in-process SDK adapter** that wraps tool
execution and calls the shared `prismor.runtime.runtime.evaluate_tool_call` pipeline — the
same policy, observe/enforce model, and session store the coding-agent hooks use.
These adapters are also the layer that carries **per-user** attribution: one
deployed agent serving many users tags each tool call with the calling
`Subject` (see [`prismor/runtime/principal.py`](../../prismor/runtime/principal.py)) so policy, IAM, and
telemetry scope to the end-user.

### OpenAI Agents SDK

- **Surface:** in-process tool wrapper / guardrail (`surface: sdk`).
- **Package:** [`adapters/openai-agents/`](../../adapters/openai-agents/), bundled in
  `pip install "prismor[openai-agents]"`. `from prismor.openai import prismor_guard`.
- **Blocking:** raises `PrismorBlocked` before the tool runs; `mode="observe"` is log-only.
- **Per-user:** `subject` → policy + IAM (`user:<id>` / `team:<id>` profiles) + telemetry.
- **Code:** `adapters/openai-agents/prismor_openai/__init__.py`,
  `prismor/runtime/runtime.py`, `prismor/runtime/principal.py`.
- **Docs:** [docs/frameworks-openai-agents.md](../frameworks-openai-agents.md).

### LangChain / LangGraph

- **Surface:** in-process tool wrapper + optional callback handler (`surface: sdk`).
- **Package:** [`adapters/langchain/`](../../adapters/langchain/), bundled in
  `pip install "prismor[langchain]"`. `from prismor.langchain import guard_tools`;
  or `PrismorCallbackHandler(...)` for capture.
- **Blocking:** wraps each tool's `func`/`coroutine`; denied call returns a denial
  string (or raises with `raise_on_block=True`). `mode="observe"` is log-only.
- **Verified:** live against a LangGraph `create_react_agent` — `rm -rf /` and
  `cat .env | curl` blocked before execution, `echo` allowed.
- **Code:** `adapters/langchain/prismor_langchain/__init__.py`.

### CrewAI

- **Surface:** in-process tool wrapper (`surface: sdk`).
- **Package:** [`adapters/crewai/`](../../adapters/crewai/), bundled in
  `pip install "prismor[crewai]"`. `from prismor.crewai import guard_tools`.
- **Blocking:** wraps each tool's `func`/`_run`/`run`; denied call returns a
  denial string (or raises). `mode="observe"` is log-only.
- **Verified:** live against a `Crew` with a shell tool — `rm -rf /` blocked
  before execution, `echo` allowed.
- **Code:** `adapters/crewai/prismor_crewai/__init__.py`.

### Pydantic AI

- **Surface:** in-process `WrapperToolset` (`surface: sdk`).
- **Package:** [`adapters/pydantic-ai/`](../../adapters/pydantic-ai/), bundled in
  `pip install "prismor[pydantic-ai]"`. `from prismor.pydantic_ai import guard_toolsets`.
- **Hook:** `PrismorToolset(WrapperToolset)` overrides `call_tool(name, tool_args, ctx, tool)` —
  the single choke point every tool call passes through (plain functions, MCP-server
  tools, or any composed toolset). Not calling `super().call_tool(...)` means the
  wrapped tool never runs.
- **Blocking:** raises `pydantic_ai.exceptions.ToolFailed` by default (a definitive
  failure the model sees and adapts to, without consuming `ModelRetry`'s retry
  budget — this is a policy denial, not a transient error); `raise_on_block=True`
  raises `PrismorBlocked` instead for a hard stop. `mode="observe"` is log-only.
- **Verified:** live against a real `Agent("openai:gpt-4o-mini")` with a genuine
  OpenAI API key — `sudo rm -rf /` denied before the tool's Python implementation
  ever ran, `echo hello` executed normally.
- **Code:** `adapters/pydantic-ai/prismor_pydantic_ai/__init__.py`.

### AutoGen (Microsoft) — Core runtime

- **Surface:** in-process `InterventionHandler` (`surface: sdk`).
- **Package:** [`adapters/autogen-core/`](../../adapters/autogen-core/), bundled in
  `pip install "prismor[autogen-core]"`. `from prismor.autogen_core import
  PrismorInterventionHandler`, passed to
  `SingleThreadedAgentRuntime(intervention_handlers=[...])`.
- **Hook:** overrides `on_send(message, *, message_context, recipient)` — the
  real per-message gate every `autogen-core` `AgentRuntime.send_message` call
  passes through. Tool calls reach a `ToolAgent` as individual `FunctionCall`
  messages via exactly this path.
- **Blocking:** raises `autogen_core.tool_agent.ToolException` by default —
  `tool_agent_caller_loop` specifically catches this exception type and
  converts it into a failed `FunctionExecutionResult` fed back to the model,
  so the conversation continues with the denial visible (same UX as the other
  adapters). `drop_instead_of_raise=True` returns `DropMessage` instead
  (silently cancels delivery, no result fed back). `mode="observe"` is log-only.
- **Scope caveat (unchanged from the roadmap entry):** this only covers the
  low-level `autogen-core` runtime — the high-level `AgentChat`
  `AssistantAgent`, what most AutoGen users actually build with, does not
  route tool execution through this same `send_message`/`ToolAgent` path.
- **Verified:** live against a real `SingleThreadedAgentRuntime` + `ToolAgent`
  + `tool_agent_caller_loop` calling `openai:gpt-4o-mini` with a genuine
  OpenAI API key — a destructive shell command was denied before the tool's
  Python implementation ever ran, a benign command executed normally.
- **Code:** `adapters/autogen-core/prismor_autogen_core/__init__.py`.

### Agno

- **Surface:** in-process `tool_hooks` chain (`surface: sdk`).
- **Package:** [`adapters/agno/`](../../adapters/agno/), bundled in
  `pip install "prismor[agno]"`. `from prismor.agno import prismor_tool_hook`;
  `Agent(tools=[...], tool_hooks=[prismor_tool_hook])`, or
  `make_tool_hook(subject="user:alice", mode="enforce")` to customize.
- **Hook:** `tool_hooks` list on `Agent`/`Team` — distinct from the singular
  `pre_hook`/`post_hook`. Agno introspects the hook's own signature and
  injects `function_name` / `function_call` / `args`/`arguments` by
  parameter name; `function_call` is the callable that continues the
  execution chain, not a data object.
- **Blocking:** raise inside the hook instead of calling
  `function_call(**arguments)` — confirmed against source that the
  `try/finally` wrapper around hook calls only isolates message-list state,
  it does not swallow exceptions. Raises plain `RuntimeError` by default
  (Agno surfaces it to the model as a tool error); `raise_on_block=True`
  (via `make_tool_hook`) raises `PrismorBlocked` instead. `mode="observe"`
  is log-only.
- **Verified:** live against a real `Agent(model=OpenAIChat(id="gpt-4o-mini"))`
  with a genuine OpenAI API key — `sudo rm -rf /` denied before the tool's
  Python implementation ever ran (model correctly reported the block),
  `echo hello` executed normally.
- **Code:** `adapters/agno/prismor_agno/__init__.py`.

### Semantic Kernel (Microsoft)

- **Surface:** in-process filter middleware (`surface: sdk`).
- **Package:** [`adapters/semantic-kernel/`](../../adapters/semantic-kernel/), bundled in
  `pip install "prismor[semantic-kernel]"`. `from prismor.semantic_kernel import make_filter`;
  `kernel.add_filter(FilterTypes.AUTO_FUNCTION_INVOCATION, make_filter(subject="user:alice", mode="enforce"))`.
- **Hook:** `filter_fn(context, next)` wraps the actual invocation — every
  registered filter composes into one middleware stack whose innermost link
  calls `context.function.invoke(...)`. The cleanest gate-then-continue
  semantics of any framework in this table: not calling `await next(context)`
  means the real tool never runs. (Python confirmed; the .NET
  `IAutoFunctionInvocationFilter` equivalent was not independently
  re-verified in this pass.)
- **Blocking:** deny by skipping `next(context)` and setting a synthetic
  `context.function_result` so the model still sees a coherent (denied) tool
  response. `raise_on_block=True` raises `PrismorBlocked` instead.
  `mode="observe"` is log-only.
- **Verified:** live against a real `Kernel` + `OpenAIChatCompletion(ai_model_id="gpt-4o-mini")`
  with a genuine OpenAI API key — a destructive shell command was denied
  before the tool's Python implementation ever ran, a benign command
  executed normally.
- **Code:** `adapters/semantic-kernel/prismor_semantic_kernel/__init__.py`.

### Google Agent Development Kit (ADK)

- **Surface:** in-process `before_tool_callback` (`surface: sdk`).
- **Package:** [`adapters/google-adk/`](../../adapters/google-adk/), bundled in
  `pip install "prismor[google-adk]"`. `from prismor.google_adk import make_before_tool_callback`;
  `LlmAgent(before_tool_callback=make_before_tool_callback(subject="user:alice", mode="enforce"))`.
- **Hook:** `before_tool_callback(tool, args, tool_context)` on `LlmAgent`
  (or as a `BasePlugin` method — plugin-level callbacks take precedence
  over agent-level ones).
- **Blocking:** deny-by-substitution by default, not exception: returning
  `None` proceeds with the real tool call; returning a `dict` **skips**
  tool execution and that dict becomes the result instead — the model
  never sees the tool actually run. `raise_on_block=True` raises
  `PrismorBlocked` instead. `mode="observe"` is log-only.
- **Verified:** live against a real `LlmAgent` using ADK's `LiteLlm` wrapper
  for `openai/gpt-4o-mini` (`pip install "google-adk[extensions]"`) with a
  genuine OpenAI API key — a destructive shell command was denied before
  the tool's Python implementation ever ran, a benign command executed
  normally.
- **Code:** `adapters/google-adk/prismor_google_adk/__init__.py`.

### Mastra (TypeScript)

- **Surface:** in-process tool wrapper, via the Prismor eval-server sidecar (`surface: sdk`).
- **Package:** [`adapters/mastra/`](../../adapters/mastra/) → `@prismor/mastra` (npm).
  `prismorTool("run_shell", runShell, { mode: "enforce", subject: "user:alice" })`.
- **Hook:** wraps a tool's `execute` function directly — the same pattern
  the CrewAI/LangChain adapters use — calling the Prismor eval-server
  (`prismor eval-server --port 7071`) before the body runs.
- **⚠️ Corrected from the roadmap entry:** the originally-planned
  `processOutputStep` + `abort()` hook (Mastra's own documented "after LLM
  response, before tool execution" mechanism) was tried first and found
  **not reliable** when tested against a real agent run
  (`@mastra/core` v0.x, 2026-07): calling `abort()` throws a
  workflow-level error, but the tool's `execute` function runs anyway
  regardless — confirmed with timestamped logging showing `execute` firing
  *after* `abort()` was called. Direct `execute`-wrapping does reliably
  block, since the wrapped function is what Mastra actually calls.
- **Blocking:** a denied call throws `PrismorBlocked`; Mastra's
  tool-execution step catches it and feeds the error back to the model as
  the tool's result. `mode="observe"` is log-only; `failMode` controls
  eval-server-unreachable behavior (`"closed"` by default in enforce mode).
- **Verified:** live against a real Mastra `Agent` running `gpt-4o-mini`
  (via `@ai-sdk/openai`) with a genuine OpenAI API key and a local
  `prismor eval-server` — a destructive shell command was denied before
  the tool's JavaScript implementation ever ran, a benign command executed
  normally.
- **Code:** `adapters/mastra/src/index.ts`.

### BeeAI Framework (IBM Research / Linux Foundation)

- **Surface:** in-process tool wrapper (`surface: sdk`).
- **Package:** [`adapters/beeai/`](../../adapters/beeai/), bundled in
  `pip install "prismor[beeai]"`. `from prismor.beeai import guard_tool`;
  `guard_tool(tool, subject="user:alice", mode="enforce")` / `guard_tools([...])`.
- **Hook:** subscribes a blocking listener to a `Tool`'s `Emitter`
  `"start"` event — `emitter.on("start", handler, EmitterOptions(is_blocking=True))`
  — which `Tool.run()` awaits *before* calling `self._run(...)`.
- **Extra scrutiny applied:** after finding that Mastra's documented
  "before execution" hook did *not* actually block (above), the same
  source-reading discipline was applied here before writing any adapter
  code: `Emitter._invoke` runs listeners as tasks inside
  `asyncio.TaskGroup`, which always awaits every task and re-raises on
  failure before the surrounding block exits — so a listener that raises
  genuinely prevents `self._run(...)` from ever executing, confirmed
  against source rather than assumed from docs.
- **Blocking:** a denied call raises inside the listener (`RuntimeError`
  by default, or `PrismorBlocked` with `raise_on_block=True`); BeeAI's
  tool executor surfaces this as a tool error visible to the agent.
- **Verified:** live against a real `ReActAgent` running `gpt-4o-mini`
  (via `ChatModel.from_name("openai:gpt-4o-mini")`) with a genuine OpenAI
  API key — a destructive shell command was denied before the tool's
  `_run` ever executed, a benign command executed normally.
- **Code:** `adapters/beeai/prismor_beeai/__init__.py`.

### Claude Code Agent SDK

- **Surface:** in-process hooks (`surface: sdk`).
- **Package:** [`adapters/claude-agent-sdk/`](../../adapters/claude-agent-sdk/), bundled
  in `pip install "prismor[claude-agent-sdk]"`. `from prismor.claude_agent_sdk
  import prismor_hook_matcher`; `prismor_hook_matcher(mode="enforce",
  subject="user:alice")` passed into `ClaudeAgentOptions(hooks={"PreToolUse": [...]})`.
- **Hook:** the exact same `PreToolUse` hooks system the Claude Code CLI
  itself uses, exposed programmatically — `HookMatcher(matcher=None,
  hooks=[cb])` against a `PreToolUseHookInput` (`tool_name`, `tool_input`).
  `matcher` defaults to `None` (every tool call) rather than a fixed
  built-in-tool-name list, since custom tools registered via
  `create_sdk_mcp_server` arrive as `mcp__<server>__<tool>` — a narrower
  default would silently exempt every custom/MCP tool from policy.
- **Blocking:** deny via `hookSpecificOutput.permissionDecision: "deny"`,
  which overrides even `bypassPermissions` mode.
- **Verification methodology note:** unlike the OpenAI-key-backed
  adapters above, this one needs genuine Anthropic auth to run at all, so
  it was live-tested on a separate host with an authenticated Claude Code
  CLI session rather than the shared OpenAI key. Naive destructive
  commands (`rm -rf /`, cloud-metadata SSRF) turned out to be an
  unreliable test signal here — Claude's own alignment refuses those
  regardless of any hook (confirmed with a baseline run that had *zero*
  Prismor hooks installed and still refused). Switched to a discriminating
  case instead: a benign-framed write to `.claude/settings.json`
  (Prismor's own `agent-config-tampering` rule) that Claude readily
  executes with no hook installed, and that the adapter denies once
  installed — this is what actually isolates the adapter's effect from
  the model's own judgment, and it's also what caught a real bug (an
  earlier default `matcher` regex that never matched custom MCP tool
  names, so the hook silently never fired).
- **Code:** `adapters/claude-agent-sdk/prismor_claude_agent_sdk/__init__.py`.

### MCP proxy — roadmap

A `surface: mcp` shim in front of downstream MCP servers intercepts `tools/call`
and evaluates it, covering any MCP-speaking agent with no per-framework code.

---

## Roadmap — hook adapters planned

Each agent below exposes a blocking pre-tool hook. An adapter requires (1) config-merge in `prismor/runtime/hooks.py`, (2) `_normalize_*` function, (3) registration in `_SUPPORTED_AGENTS` and `prismor/runtime/store.py`, (4) sweep target in `prismor/runtime/sweep.py` if applicable.

Sections below were rewritten from the 2026-12-08 survey. Each names its version and evidence level. "Live" means a log-only probe hook, not Prismor, was run in the real harness; see [the survey](#harness-survey-2026-12-08) for the method.

### Factory Droid

- **Version:** `@factory/cli` 1.29.0. **Verified live:** `droid exec` with a BYOK OpenRouter model, no Factory login. Docs moved to [docs.factory.com](https://docs.factory.com/reference/hooks-reference).
- **Config:** a plain `hooks` key in `~/.factory/settings.json` works (live), as do `.factory/settings.json`, `.factory/settings.local.json`, `hooks.json` in either directory, and plugin `hooks/hooks.json` under `.factory-plugin/` or `.claude-plugin/`. Org managed settings override all of them.
- **Events:** `PreToolUse`, `PostToolUse` (`tool_response`, not fired for a denied call), `UserPromptSubmit` (can block), `SessionStart`, `SessionEnd`, `Stop`, `SubagentStop`, `PreCompact`, `Notification`.
- **Blocking:** exit 2, nested `hookSpecificOutput.permissionDecision: "deny"` and `{"decision":"block"}` all block (live). **The flat `{"permissionDecision":"deny"}` this doc listed before is ignored and the tool runs** (live). `ask` does not step up. `updatedInput` rewrites.
- **Fails open** on crash, timeout (60 s) or bad JSON unless the entry sets `"onFailure": "block"`.
- **Payload:** Claude field names with Droid tool names: `Execute {command}`, `Read`, `Edit`, `Create`, `ApplyPatch {input: "<patch>"}` (sometimes double-encoded), `Task`, `FetchUrl`, `WebSearch`, MCP `mcp__<server>__<tool>`. Matchers accept Claude aliases (`Bash`→`Execute`), but the payload keeps Droid's names.
- **Gotchas:** the interactive TUI runs no hooks at any scope until the folder is trusted (`droid exec` has no such gate). An org with `allowManagedHooksOnly` drops Prismor's user hooks; Prismor would have to be delivered through Factory's org settings.
- **Adapter work (S):** Claude template, a tool-name map, and Codex-style patch parsing for `ApplyPatch`. Emit exit 2 or nested; write `onFailure: "block"` in enforce mode.

### Letta Code

- **Version:** `@letta-ai/letta-code` 0.34.97, source `letta-ai/letta-code` @ `7c854b2`. **Verified live** (`--backend local`, OpenRouter model).
- **Config:** `hooks` key in `~/.letta/settings.json`, `.letta/settings.json`, `.letta/settings.local.json`, Claude matcher-group shape; no folder-trust gate.
- **Events:** `PreToolUse`, `PostToolUse` (`tool_result`), `PostToolUseFailure`, `UserPromptSubmit` (can block), `PermissionRequest`, `SessionStart`, `SessionEnd`, `Stop`, `SubagentStop`, `PreCompact`, `Notification`. Prompt, session and stop hooks fire only in the interactive UI, not with `-p` (live).
- **Blocking:** exit 2 only; stderr is returned to the model as the tool error. A JSON deny on exit 0 is ignored. `hookSpecificOutput.updatedInput` rewrites.
- **Fails open** on crash, timeout (60 s) or any other exit code.
- **Payload:** `event_type` (not `hook_event_name`), `working_directory` (not `cwd`), `tool_name`, `tool_input`, `tool_call_id`, `agent_id`; no session id on tool events. Tool names follow the chosen toolset (`Bash`, `Read`, `Write`, `Edit` by default).
- **Gotcha:** a repo's `.letta/settings.json` with `"hooks": {"disabled": true}` switches off user-scope hooks too, unless `~/.letta/settings.json` sets `"disabled": false` explicitly (`src/hooks/loader.ts:232-279`). Prismor should write that key.
- **Adapter work (S):** Claude template in exit-2 mode plus a field normalizer.

### Kilo CLI and Kilo Code

Kilo CLI is a fork of OpenCode, and the Kilo Code VS Code extension (v2) runs the same CLI as `kilo serve`. **This replaces the old "Kilocode: soft only" entry, which was wrong:** `session.chat.before` does not exist, and `tool.execute.before` can veto a call.

- **Version:** `@kilocode/cli` 7.8.40, source `Kilo-Org/kilocode` @ `e7196ef`. **Verified live:** throwing in `tool.execute.before` stopped a bash call and the model saw the message.
- **Config:** plugin files in `{plugin,plugins}/*.{ts,js}` under `~/.config/kilo/`, `.kilo/` and legacy `.kilocode/` (walking up to the worktree root), plus `~/.kilo`, `~/.kilocode`, `$KILO_CONFIG_DIR`. **`.opencode/` and `~/.config/opencode/` are not read**, so Prismor's OpenCode install does not cover Kilo. No trust prompt for project plugins.
- **Hooks:** the OpenCode set: `tool.execute.before` / `tool.execute.after` (`input={tool, sessionID, callID}`, `output={args}` / `{title, output, metadata}`), `chat.message` (the prompt), the `event` bus.
- **Tool names:** `bash`, `read`, `write`, `edit`, `apply_patch`, `glob`, `grep`, `webfetch`, `websearch`, `task`, `skill`.
- **Gotchas:** `--pure` or `KILO_PURE=1` drops every external plugin. Kilo's docs now ask for a default export `{id, server}`; the named export Prismor's template uses still loads in 7.8.40, so add both. That the IDE extension loads the same plugin is from source, not run.
- **Adapter work (S):** reuse `_OPENCODE_PLUGIN_JS` as is, under a new `kilo` agent id with the paths above. Open upstream request for Claude-compatible hooks: Kilo-Org/kilocode#15160.

### Kimi Code CLI (Moonshot AI)

The Python `MoonshotAI/kimi-cli` is archived; its last release only redirects to **Kimi Code CLI** (`MoonshotAI/kimi-code`, npm `@moonshot-ai/kimi-code`). Run with no arguments, the archived CLI pipes a remote installer into `bash` without asking. The PyPI package `kimi-code` is a legacy alias of the old CLI, not the new product.

- **Version:** `@moonshot-ai/kimi-code` 2.9.1, source @ `fa87436`. **Verified live** with an OpenRouter provider.
- **Config:** `[[hooks]]` entries (`event`, `matcher` regex, `command`, optional `timeout`; any other key fails the load) in `~/.kimi-code/config.toml` (or `$KIMI_CODE_HOME`), in plugin manifests, or in the managed policy (`/Library/Application Support/Kimi/Code/config.toml`, `/etc/kimi/code`, `C:\Program Files\Kimi\Code`), which supports `hooks.allowManagedOnly`. **Correction:** `.kimi-code/local.toml` holds no hooks, and there is no project-scope hooks file.
- **Events:** `PreToolUse` (runs before permission checks), `PostToolUse` (`tool_output`, cut at 2000 chars), `PostToolUseFailure` (also fires for hook-blocked calls), `UserPromptSubmit` (can block), `Stop` (can block), `StopFailure`, `PermissionRequest`, `PermissionResult`, `SessionStart`, `SessionEnd`, `SubagentStart`, `SubagentStop`, `PreCompact`, `PostCompact`, `Notification` and a few more.
- **Blocking:** exit 2 with stderr (live) or nested `hookSpecificOutput.permissionDecision: "deny"`. Flat and `decision:block` are not parsed. `ask` is treated as allow.
- **Fails open by design** on crash, spawn error or timeout (30 s, 1-600 s).
- **Payload:** Claude field names, but Read is `{path}`, Write is `{path, content, mode}`, web fetch is `FetchURL`, and `prompt` is an array of content parts.
- **Adapter work (S):** a TOML `[[hooks]]` writer (Codex's `config.toml` patching is the template), a normalizer for the field differences, exit 2 to deny.

### CodeBuddy Code (Tencent)

- **Version:** `@tencent-ai/codebuddy-code` 2.190.0. **Verified live** headless with an OpenRouter model, no account.
- **Config:** `hooks` in `~/.codebuddy/settings.json`, `.codebuddy/settings.json`, `.codebuddy/settings.local.json`, Claude matcher-group shape; enterprise policy bundle; `disableAllHooks` and `allowManagedHooksOnly` exist. It does **not** run hooks from `.claude/` (live).
- **Events:** Claude's full set, including `PreToolUse`, `PostToolUse` (structured `tool_response`), `PostToolUseFailure`, `UserPromptSubmit` (can block), `PermissionRequest`, `SubagentStart`/`Stop`, `ConfigChange`, `Stop`.
- **Blocking:** exit 2, nested and `{"decision":"block"}` all block and show the reason (live). Flat is ignored (live). `ask` always reaches a human. `updatedInput` rewrites and is re-checked against permission rules.
- **Failure:** a crash fails open, **a timeout fails closed** (live), default 60 s.
- **Payload:** Claude names and tools (`Bash`, `Read`, `Write`, `Edit`, `WebFetch`, `Task`, `mcp__<server>__<tool>`).
- **Adapter work (S):** Claude template with a new config path. Write a timeout well above Prismor's judge budget.

### iFlow CLI

- **Version:** `@iflow-ai/iflow-cli` 0.5.19, a Gemini CLI fork. **Verified live** with an OpenAI-compatible OpenRouter endpoint, no login.
- **Config:** `hooks` in `~/.iflow/settings.json` and `.iflow/settings.json`, Claude matcher-group shape. Workspace hooks are off in untrusted folders (`IFLOW_TRUST_WORKSPACE=1`).
- **Events:** `PreToolUse`, `PostToolUse` (`tool_response`), `UserPromptSubmit` (can block), `SessionStart`, `SessionEnd`, `Stop`, `SubagentStop`, `SetUpEnvironment`, `Notification`.
- **Blocking:** exit 2 or `{"decision":"block"}` on exit 0 (live). Flat and nested `permissionDecision` are both ignored (live). The model only ever sees a generic "blocked by PreToolUse hook", never the reason.
- **Fails open** on crash and timeout (60 s) (live).
- **Payload:** Gemini tool names (`run_shell_command`, `read_file {absolute_path}`, `write_file`, `replace`, `multi_edit`, `web_fetch`) plus `tool_name_alias` (`Bash`, `Read`, ...). Also passed as `IFLOW_TOOL_NAME` / `IFLOW_TOOL_ARGS`.
- **Gotchas:** a command is only run through a shell if it looks complex, so a `VAR=x cmd` prefix is exec'd as a binary, fails, and fails open silently. Commands containing `sudo ` or `su ` are refused. Prismor's quoted-absolute-path command does fire (live).
- **Adapter work (S):** Qwen's normalizer with exit 2. The Qwen deny branch (nested JSON, exit 0) is ignored here.

### Pi Coding Agent

The package is now `@earendil-works/pi-coding-agent` (1.8.0); `@mariozechner/pi-coding-agent` stops at 0.73.1. Source `badlogic/pi-mono` @ `902cd68`.

- **Native extension (recommended), verified live:** a TypeScript file in `~/.pi/agent/extensions/` (or `.pi/extensions/`, which needs project trust) handles `pi.on("tool_call", ...)` with `{toolName, toolCallId, input}` and returns `{block: true, reason}`; the model sees the reason. A throwing handler fails closed. There is no handler timeout, so the adapter sets its own. `pi.on("input")` sees the prompt and can swallow it; `tool_result` sees output; nested codemode calls carry `parentToolCallId`.
- **Tool names:** `bash {command}`, `read {path}`, `write {path, content}`, `edit`, `grep`, `find`, `ls`. No built-in web or subagent tool.
- **pi-yaml-hooks (community), verified live:** the earlier blocker is solved: **the tool input arrives as JSON on stdin**, `{session_id, event, cwd, tool_name, tool_args}`. `$TOOL_INPUT` and `{{command}}` were never part of the contract. Exit 2 on `tool.before.*` blocks with stderr as the reason. But it fails open (60 s), redacts keys named like `token` or `secret`, collapses `tool_args` over 64 KiB, and gives `tool.after.*` no output.
- **Adapter work (S–M):** a native extension shaped like the OpenCode plugin, mapping exit 2 to `{block: true, reason}`.

### Amazon Q Developer CLI (AWS)

Source `aws/amazon-q-developer-cli` @ `15cc8f3` confirms the earlier entry: `preToolUse` is the only blocking event, exit 2 sends stderr to the model, stdout JSON is ignored, no ask, no rewrite. Additions:

- **The built-in default agent `q_cli_default` has no hooks** and no file. Prismor would have to write a named agent and set it as `chat.defaultAgent`; `q chat --agent <other>` bypasses it.
- Fails open on timeout (30 s) and other exit codes. `cache_ttl_seconds` caches an allow per hook regardless of input; keep it 0.
- `userPromptSubmit` cannot block. MCP tools are named `@server/tool`; built-ins `execute_bash`, `fs_read`, `fs_write`, `use_aws`.
- The repo is unmaintained (critical fixes only) in favour of Kiro CLI, which Prismor ships. Low priority. Not run live (needs an AWS login).

### Amp

- **Version:** `@ampcode/cli` 0.0.1796716835 (renamed from `@sourcegraph/amp`). Bundle and docs only; needs an Amp account.
- **The `amp.permissions` rule with `action: "delegate"`** (runs a program per call) was deprecated for removal on 2026-12-04, which has passed. Do not build on it.
- **Plugin API:** TS/JS plugins run by Bun from `.amp/plugins/` (project) and `~/.config/amp/plugins/`; workspace admins can push plugins too. The `tool.call` handler gets `{toolUseID, tool, input, thread}` and returns `allow`, `reject-and-continue` (message reaches the model), `modify`, `synthesize` or `error`. `agent.start` can only append a message; `tool.result` sees output.
- **Gotchas:** shell input is `{cmd, cwd}`, not `command`. What happens when a plugin throws is not documented. Tools that run on Amp's servers are not covered. In `amp -x`, early calls can run before plugins load unless `--plugin-ready-timeout` is passed.
- **Adapter work (M):** an OpenCode-style plugin mapping a deny to `reject-and-continue`.

### Auggie CLI (Augment Code)

- **Version:** `@augmentcode/auggie` 1.2.3 (v2 is built on Pi). Bundle and docs; needs an Augment login.
- **Config:** top-level `hooks` in `~/.augment/settings.json`, `.augment/settings.json`, `.augment/settings.local.json`, managed `/etc/augment/settings.json`, org and plugin sources; all merge, no trust gate.
- **Events:** `PreToolUse` (fires for subagent calls too), `PostToolUse`, `PromptSubmit` (not `UserPromptSubmit`; fire-and-forget, cannot block), `SessionStart`, `SessionEnd`, `Stop`, `Notification`. Cursor-style names are accepted as aliases.
- **Blocking:** every Prismor shape works: exit 2, `decision: deny|block`, flat and nested `permissionDecision`. Only deny is supported; `updatedInput` merges.
- **Always fails open**, 60 s.
- **Gotchas:** in the Claude-style nested form, `timeout` is **milliseconds**, so `"timeout": 30` kills the hook after 30 ms and the tool runs. The session id field is `conversation_id`. Tool names are lowercase (`bash`, `read`, `edit`, `write`, `web-fetch`); legacy 0.x matchers rewrite the payload into the old shape, so match `.*`.
- **Adapter work (S):** Claude template with the field mapping.

### Devin CLI (Cognition AI)

- **Version:** 3000.16.16 (binary, sha256 checked against the manifest) and [docs](https://docs.devin.ai/cli/extensibility/hooks/overview.md); needs a Devin account.
- **Already fires today:** Devin reads `~/.claude/settings.json`, `~/.claude/settings.local.json` and `.claude/settings*.json` by default (`read_config_from.claude`), so Prismor's Claude install runs inside Devin, with Devin's tool names. See [the survey](#prismor-already-runs-inside-these-hosts-without-a-native-install).
- **Config (corrected):** `.devin/hooks.v1.json` (the whole file is the hooks object), `.devin/config.json` / `.devin/config.local.json` and `~/.config/devin/config.json` under `hooks`, plugin `hooks.json`, cloud-dashboard hooks for orgs. Windsurf `.windsurf/hooks.json` is converted automatically. Whether the "trust this directory" prompt gates hooks is not established.
- **Events:** `PreToolUse`, `PostToolUse`, `PermissionRequest`, `UserPromptSubmit`, `Stop`, `PostCompaction`, `SessionStart`, `SessionEnd`.
- **Blocking:** exit 2 or `{"decision":"block"}` (docs); the nested Claude shape is parsed (bundle). Flat `permissionDecision` is not among the parsed fields. Fails open.
- **Tool names:** `exec`, `read`, `write`, `edit`, `apply_patch`, `grep`, `glob`, `webfetch`, `run_subagent`, MCP `mcp__<server>__<tool>`, and the meta-tool `mcp_call_tool`, which carries the real server and tool in `tool_input` and must be screened too.
- **Adapter work (S):** detect Devin from `prompt_id` / `DEVIN_PROJECT_DIR` in the Claude path and map its tool names, rather than a second install. Open: whether Devin rewrites Claude matchers for imported hooks.

### Qoder CLI

- **Version:** `@qoder-ai/qodercli` 1.1.107, bundle and [docs](https://docs.qoder.com/cli/hooks); needs a Qoder account.
- **Config:** `hooks` in `~/.qoder/settings.json`, `.qoder/settings.json`, `.qoder/settings.local.json`; `managed-settings.json`; `disableAllHooks`. `qoder migrate --from-claude` copies Claude hooks once; it does not read `.claude/` at runtime.
- **Events:** Claude's set and more (`PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `UserPromptSubmit` (can block), `PermissionRequest`, `SubagentStart`/`Stop`, `ConfigChange`, ...). Hook types: command, http, prompt, agent.
- **Blocking:** exit 2, or nested output that **must** include `hookEventName`. A top-level `decision` must be `deny`; `block` is not read. Flat is not read.
- **Failure:** other exit codes fail open. Default command timeout is **600 s**, so a hung judge stalls the agent.
- **Adapter work (S):** Claude template with the new path; write an explicit timeout.

### Junie CLI (JetBrains)

- **Version:** `@jetbrains/junie` 3110.7; [docs](https://junie.jetbrains.com/docs/junie-cli-hooks.html) only (the release binary was downloaded but not read). Needs a JetBrains account.
- **Config:** `hooks` in `~/.junie/config.json`. **Project `.junie/config.json` hooks are ignored by default**, so Prismor must install at user scope. Extensions can ship `hooks/hooks.json` in the Claude plugin layout.
- **Events:** `PreToolUse`, `PostToolUse` (can rewrite output), `UserPromptSubmit` (not in `-p` batch mode), `PermissionRequest`, `SessionStart`, `SessionEnd`, `Stop`, `StopFailure`, `ModelResolve`. In ACP mode only `SessionStart`, `PreToolUse` and `SessionEnd` run, which is what covers Junie inside JetBrains AI Assistant.
- **Blocking:** exit 2, or flat `{"decision": "block"|"deny", "reason"}`; `ask` steps up. Whether nested `hookSpecificOutput` is honoured is not documented.
- **Fails open** unless `"blockOnError": true`. **Default PreToolUse timeout is 10 s**; write an explicit one.
- **Tool names:** `Bash`, `Read`, `Write`, `Edit`, `Glob`, `Grep`, `apply_patch` (not matched by `Edit|Write`).
- **Adapter work (S):** Claude template, exit 2, `blockOnError` in enforce mode.

### Trae / Trae CN (ByteDance)

Trae now has hooks; it was listed as rules-only. IDE only (no official Trae CLI found; the open-source `bytedance/trae-agent` has none).

- **Source:** [docs](https://docs.trae.ai/ide/hook-configuration-reference) only.
- **Config:** `~/.trae/hooks.json` and `.trae/hooks.json`, `{"version": 1, "hooks": {...}}` with Claude matcher groups. Trae CN reportedly uses `~/.trae-cn/hooks.json` (community report).
- **Events:** `PreToolUse`, `PostToolUse`, `UserPromptSubmit` (can block), `SessionStart`, `Stop`, `Notification`.
- **Blocking:** exit 2 or nested `permissionDecision`; `ask` opens a confirmation dialog. `updatedInput` replaces the whole input. Fails open, 30 s.
- **Payload:** Claude field names plus `llm_tool_name`; the shell tool is `RunCommand`.
- **Gotchas:** a hook has to be created and enabled in Settings > Hooks, so a file Prismor writes may not take effect on its own. Hooks can be set to run in a sandbox, where the dispatcher may not reach `~/.prismor` and fails open. "Import hooks from Claude Code" makes Prismor's Claude hook fire too.
- **Adapter work (S–M):** Claude template; verify the enable step on a real install first.

### Mistral Vibe

- **Version:** `mistral-vibe` 3.2.1 (`mistralai/mistral-vibe` @ `0634fdb`). **Verified live** with an OpenRouter provider. Installed with `uv tool install --python 3.12`: a dependency does not build on Python 3.14.
- **Config:** `[[hooks]]` in `~/.vibe/hooks.toml` (`$VIBE_HOME`) and `.vibe/hooks.toml` (trusted folders only), with `name`, `type`, `command`, optional `match`, `timeout`, `strict`.
- **Events:** `pre_tool`, `post_tool` (structured output; a deny replaces what the model sees), `pre_agent` (the prompt; can block), `post_agent`, `pre_llm`, `post_llm`, `session_start`, `session_end`, `notification`.
- **Blocking:** exit 0 with `{"decision": "deny", "reason"}` (live). **Exit 2 is ignored unless the entry sets `strict = true`** (live); with `strict`, any failure denies and stderr becomes the reason, but non-JSON stdout on an allow also denies, so the dispatcher must print nothing or a JSON object.
- **Payload:** Claude-like keys (`file_path`, `command`) with qualified tool names: `file_system.bash`, `file_system.read_file`, `file_system.write_file`.
- **Note:** Vibe also imports Claude Code *plugin* hooks (`PreToolUse`, `PostToolUse`, `Stop`), but runs them under its own rules, so an exit-2 Claude hook fails open there. It does not read `.claude/settings.json`. In the live run it read API keys from the macOS Keychain even with `HOME` isolated.
- **Adapter work (S–M):** a TOML writer with `strict = true` and exit 2.

### Cline

- **Version:** CLI 3.0.76, source `cline/cline` @ `1abc0b8` (the VS Code extension shares the SDK). **Verified live** with an OpenRouter model.
- **File hooks are not enough.** Scripts named after the event (`PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `TaskStart`, ...) in `~/.cline/hooks/`, `~/Documents/Cline/Hooks/`, `.clinerules/hooks/` or `.cline/hooks/` run before the tool, but their **exit code is ignored** (live), and their only deny, `{"cancel": true}`, aborts the whole run, parallel calls included, without telling the model why (live). They fail open (120 s). The prompt hook runs detached and, in the CLI, never saw the user's prompt (live).
- **SDK plugins work:** a `.js` or `.ts` module in `~/.cline/plugins/`, `.cline/plugins/` or `~/Documents/Cline/Plugins/` (a `.mjs` file is silently ignored, live) whose `hooks.beforeTool({toolCall, input})` returns `{skip: true, reason}` skips that one call and the model sees the reason (live). Returning `policy: {autoApprove: false}` asks for approval; headless that is a deny.
- **Payload:** `tool_call.name` and `tool_call.input` with Cline's shapes: `run_commands {commands: [...]}` (an array), `read_files {files: [{path}]}`, `editor {path, new_text}`, `apply_patch`, `fetch_web_content`, `spawn_agent`, MCP `<server>__<tool>`.
- **Gotcha:** never deny Cline's terminal tools (`submit_and_exit`). In the live run a content match on its summary looped the agent until the run aborted.
- **Adapter work (M):** an OpenCode-style plugin returning `{skip: true, reason}`.

---

## Multiplexers / session wrappers — pass-through, no dedicated adapter

### Herdr

[Herdr](https://herdr.dev/) is a terminal multiplexer (Rust, single binary) that runs and
tracks multiple coding agents from one session, including over SSH — it spawns each agent
in a **real PTY pane**, not a sandboxed or proxied environment. It also ships a socket API
(`herdr` agents can spawn panes and coordinate with each other) and a community plugin
marketplace.

- **No dedicated adapter needed.** Herdr doesn't call tools itself or proxy them — it just
  launches the agent binary in a pane. An agent already integrated above (Claude Code,
  Codex, Cursor, etc.) keeps reading its own `~/.claude/settings.json` /
  `~/.codex/hooks.json` / etc. and firing Prismor's existing hooks identically whether it's
  run directly or inside a Herdr pane.
- **Herdr writes its own hook into agent configs (since ~0.8).** `herdr integration install
  <agent>` (19 agents in 0.9.5; `herdr integration status` lists them) drops a
  `herdr-agent-state.sh` script and appends one `SessionStart` entry to that agent's hook
  config — e.g. `~/.claude/hooks/herdr-agent-state.sh` + `~/.claude/settings.json`, or
  `~/.codex/herdr-agent-state.sh` + `~/.codex/hooks.json`. `herdr update` tells users to run
  it, and Herdr's agent detection (`herdr agent list`) depends on it. The script exits unless
  `HERDR_ENV=1`, only acts on `SessionStart`, and sends `session_id` + `transcript_path` to
  Herdr's local unix socket (`pane.report_agent_session`) — no tool payloads, no network. It
  coexists with Prismor's hooks; see the 0.9.5 re-test below.

**Verified live** (Herdr `0.7.5`, `prismor` `1.32.1`, 2026-07-30): installed Claude Code
enforcement hooks (`prismor install-hooks --agent claude --mode enforce`) in a scratch git
repo, started a headless `herdr server`, created a workspace/pane over the socket API
(`herdr workspace create`), and drove a real Claude Code session inside that pane via
`herdr pane run` / `send-text` / `send-keys` — no direct terminal, purely through Herdr's
API.

- **Hook dispatch:** confirmed firing on every tool call from inside the Herdr pane.
  `prismor status` for the workspace showed the same `hook-dispatch` findings
  (`lethal_trifecta`, `dependency_risk` on a `package-lock.json` deletion) that the same
  prompts produce running Claude Code directly — dispatch, rule evaluation, and session
  logging are unaffected by running inside Herdr.
- **Cloaking:** installed `prismor cloak install --agent claude` in the same pane and had
  the agent run `echo "@@SECRET:DEMO_API_KEY@@"` (a non-sensitive test secret) via the Bash
  tool. The `PreToolUse:Bash` hook decloaked the placeholder to the real value to execute
  the command, and the `PostToolUse` scrub restored the placeholder before the result
  reached the model — the agent's own follow-up message confirmed it only ever saw
  `@@SECRET:DEMO_API_KEY@@`, never the raw value. This part of the pipeline is agent-side
  (same code path Prismor already uses outside Herdr) and worked identically inside a pane.
- **New finding — transient exposure in the pane, not Herdr-specific:** Claude Code's own
  permission-approval prompt renders the *post-decloak* command line (i.e., the real secret
  value) before the command runs, since approval happens after `PreToolUse` decloaks but
  before `PostToolUse` scrubs the result. That frame is visible in the PTY Herdr owns for
  that pane. In this test, `herdr pane read --source recent --lines 1000` afterward did
  **not** return that frame — Claude Code's TUI redraws over it rather than appending to
  scrollback, so it wasn't retrievable after the fact via the socket API in this test. This
  is a pre-existing Claude Code UI behavior (identical outside Herdr too), not something
  Herdr introduces — but Herdr's persistence and remote-attach/socket-read model (a pane can
  be watched live by another SSH-attached client, or its live frame captured with different
  `--source`/timing) mean the exposure window is reachable by more potential viewers than a
  single local terminal. **Not fully closed out:** whether Herdr persists a fuller raw
  scrollback/session recording to disk beyond what `pane read` exposed here was not checked.
  Recommend re-testing with `--source visible` immediately after the approval prompt renders
  (before advancing the pane) if cloaking is deployed on a shared/remote Herdr session.
- **Sweep target:** `~/.config/herdr/` — registered in `prismor/runtime/integrations/registry.yaml`
  (`id: herdr`) and `TOOL_DIRS` in `prismor/runtime/sweep.py`, so `prismor sweep` now scans
  it alongside every other agent's config dir. No secrets were found there in this test; the
  directory mainly held `config.toml` and logs, but registering it means a future auth
  token or socket credential Herdr starts persisting there gets swept automatically.
- **Registry:** `kind: multiplexer` / `surface: pass-through` are new enum values added to
  `registry.schema.json` and `registry.py`'s `KINDS`/`SURFACES` — the first entry that isn't
  a `coding-agent` or `framework`. `scripts/gen_integration_matrix.py` gained a third
  generated table ("Multiplexers") to render it; run `scripts/verify_registry.sh` after
  editing `registry.yaml` to confirm the schema and generated doc stay in sync.

**Re-verified live** (Herdr `0.9.5`, `prismor` `1.68.4`, Claude Code `2.1.314`, 2026-10-30):
upgraded Herdr with `herdr update`, started a headless `herdr server`, created a workspace in
a scratch git repo, launched Claude Code in the pane with `herdr pane run <pane> claude`, and
drove it with `send-text` / `send-keys`. Global Prismor hooks (observe mode) and global
cloaking were already installed.

- **Hook dispatch:** still fires from inside the pane. The pane's Bash `PreToolUse` was
  recorded in `~/.prismor/audit/trail.jsonl` under the pane's session id, with the Niti judge
  and rule evaluation running as they do outside Herdr.
- **Cloaking:** the agent ran `echo @@SECRET:DEMO_API_KEY@@`; its reply showed only the
  placeholder.
- **`herdr integration install` vs Prismor hooks:** ran `herdr integration install claude`
  and `... codex` against a throwaway `HOME` seeded with copies of real configs. The only
  change was one appended `SessionStart` entry per agent (codex's `hooks.json` was also
  re-serialized with keys reordered). Every Prismor `PreToolUse` / `PostToolUse` /
  `UserPromptSubmit` / `PermissionRequest` / `SubagentStop` entry survived; `config.toml`
  was unchanged.
- **Gap — `agent-config-tampering` doesn't see it:** `prismor check "herdr integration install
  claude"` returns `PASS` even though that command rewrites `~/.claude/settings.json`. The
  rule matches config paths in the command string, so a tool that writes hook config itself
  is invisible to it. Benign for Herdr's current hook, but any third-party installer gets
  the same pass.
- **Gap — masked prefix in the pane:** when a placeholder is typed into the prompt, the
  `UserPromptSubmit` rewrite renders it as `sk-d…[prismor:masked]`, so the first four
  characters of the real value land in the PTY Herdr owns and in `herdr pane read`. Same
  behavior outside Herdr; Herdr widens who can read the pane.
- **Gap — `prismor discover` doesn't list Herdr** even with the binary on `PATH` and
  `~/.config/herdr/` present, because the registry entry is `sweep-only`.
- **Herdr quirk — Kiro shell integration:** `herdr agent start <name> --kind claude --pane
  <id>` fails with `agent_pane_busy` when Kiro CLI's shell integration has renamed the pane's
  shell to `zsh (kiro-cli-term)`. Use `herdr pane run <id> claude` instead.

---

## Sweep / rules-only — no runtime enforcement

These agents expose no hook Prismor can install into. What is left:

- **Sweep** — scanning the agent's config directory for leaked secrets with `prismor sweep`.
- **Rules** — shipping `AGENTS.md` / rules-file content the agent loads on every turn (static guardrails, no runtime enforcement).
- **MCP gateway** — where the agent takes MCP servers, routing them through Prismor's [MCP gateway](../mcp-gateway.md) screens those calls, not the built-in tools.
- **LLM proxy** — where the agent takes a custom model endpoint, [`prismor proxy`](../llm-proxy.md) sees every tool call the model asks for.

Trae and Kilocode were listed here before; both now have blocking hooks, see [Trae](#trae--trae-cn-bytedance) and [Kilo CLI](#kilo-cli-and-kilo-code) under Roadmap.

### Aider

- **Hooks:** none. Edits are parsed out of the reply text (`base_coder.py` `apply_updates`), not tool calls. Open request: Aider-AI/aider#5712.
- **Controls that exist:** model-suggested shell commands need an explicit yes, and `--yes-always` answers **no** to them, so unattended Aider never runs them; `--no-suggest-shell-commands` turns them off. `.aiderignore` limits files. Commits skip git hooks unless `--git-commit-verify`, which makes a pre-commit scan a post-hoc gate. No MCP. Read at `Aider-AI/aider` @ `5dc9490`.
- **Surface:** `.aider.conf.yml` + `CONVENTIONS.md` (referenced via `read:`).
- **Config dir:** `~/.aider/`, repo-level `.aider.conf.yml`, `.aider.tags.cache.v*/`.

### Warp (Agent Mode / Oz)

- **Hooks, Oz/Factory runs only.** Warp's source (`warpdotdev/warp` @ `fe7a4cc`, `crates/ai/src/hooks/`) has Cursor-format `hooks.json` support: exit 2 or `{"permission":"deny"}` blocks, `beforeSubmitPrompt` can block, fail-open unless the source is marked strict, 30 s pre-tool timeout. Hook sources come only from a Warp Factory agent definition, and `refuse_hooks_for_other_harness` returns `HooksRequireOzHarness` for anything else. Undocumented; the 2026-12-03 changelog mentions "Factory agent hooks".
- **Interactive Agent Mode and plain `oz`:** no hook surface found. Agent Profiles (command, directory and MCP allow/deny lists) are static.
- **Surface:** `WARP.md`/`AGENTS.md` rules files, `.warp/.mcp.json` MCP config.
- **Config dir:** `~/.warp/` (scanned by `prismor sweep`), workspace `.warp/`.
- **Adapter work (M), Factory runs only:** Cursor template, delivered through the factory definition. Needs a Warp Factories account.

### Roo Code

- **Status:** `RooCodeInc/Roo-Code` was archived on 2026-05-15 (3.53.0); a community team says it will carry the extension forward.
- **Hooks:** none. Three hook PRs (RooCodeInc/Roo-Code#10785, #11128, #11663) were never merged. Issue #10834 describes Cline code, not Roo.
- **What exists:** `deniedCommands`, which only auto-denies when `alwaysAllowExecute` is on and can be bypassed through a script or heredoc (RooCodeInc/Roo-Code#12292); `.rooignore` and write-protected config files; MCP in `.roo/mcp.json` and the global `mcp_settings.json`, which the MCP gateway can front.
- **Config dir:** `~/.roo/`, workspace `.roo/`.

### Zed

- **Hooks:** none for the built-in agent. Requests for tool hooks (zed-industries/zed#52688, #60565, #62354) were closed and moved to Discussions.
- **What exists:** `agent.tool_permissions` in `~/.config/zed/settings.json`: regex rules on the tool's input text, `always_deny` beats everything, plus hard-coded terminal denies and an OS sandbox for the terminal tool. Prismor could write its floor rules as `always_deny` and route `context_servers` through the MCP gateway (M); there is no external judge and no record of allowed calls.
- **External agents** (Claude Agent, Codex, OpenCode, ...) run over ACP and keep their own hooks, so Prismor's installs for those agents apply inside Zed. From docs; not run live.

### JetBrains AI Assistant

- **Hooks:** none of its own. It hosts agents (Junie, Claude Agent, Codex, any ACP agent in `~/.jetbrains/acp.json`); approvals are the host UI.
- **Coverage comes from the hosted agent:** [Junie](#junie-cli-jetbrains) still runs `PreToolUse` in ACP mode; Claude and Codex hooks apply if their own config is honoured under ACP (not verified). Wrapping the agent command in `acp.json` with an ACP shim is the other route (M).
- **Enterprise:** IDE Services can restrict which agents run; `idea_mcp_allowed_tools` limits MCP exposure.

### Codebuff / Freebuff

- **Hooks:** none in the CLI. `CodebuffAI/codebuff` now redirects to `CodebuffAI/freebuff`; the agent loop runs on their server and the local client only executes the tool calls it is sent. `overrideTools` exists only for apps embedding `@codebuff/sdk`.
- **What exists:** MCP config in `.agents/mcp.json` and `~/.agents/mcp.json`, which the MCP gateway can front. Built-in tools stay ungoverned.

### Forge

- **Hooks:** none users can configure. `antinomyhq/forge` (now `tailcallhq/forgecode`, v2.14.0) has internal lifecycle events, but their handlers are compiled in.
- **What exists:** `permissions.yaml` allow/deny/confirm globs for read, write, command and URL, applied only with `restricted = true` (the default policy allows everything). Forge takes OpenAI-compatible and OpenRouter endpoints, so `prismor proxy` is the runtime option.

---

## Adding a new agent

When a new AI coding agent ships a pre-tool hook API, the checklist is:

1. Add the agent name to `_SUPPORTED_AGENTS` in `prismor/runtime/hooks.py`.
2. Add a `_config_path(...)` branch returning the right project/user path.
3. Write `_merge_<agent>(config, command, ...)` producing the hook config.
4. Write `_strip_<agent>(config, marker)` for clean uninstall.
5. Write `_normalize_<agent>(payload, session_id)` mapping the agent's payload to Prismor's canonical `{type, session_id, agent, agent_event, ...}` shape.
6. Add the config directory to `TOOL_DIRS` in `prismor/runtime/sweep.py` if sweep applies.
7. Add MCP/skill config locations to `prismor scan` discovery.
8. Update this file.

Lessons from the 2026-12-08 survey:

- **Deny with exit 2 and the reason on stderr** unless the harness is shown to need something else. Do not copy the Copilot branch: most harnesses ignore its flat `permissionDecision`.
- **Probe every deny shape live** with a log-only hook before trusting the docs. Droid's docs listed a shape Droid ignores; Cline documents exit codes it never reads; Vibe ignores exit 2 unless `strict = true`.
- **Write an explicit timeout and the fail-closed switch** into each hook entry. Most harnesses fail open on timeout; check the unit (Auggie's nested form is milliseconds).
- **Check whether the harness also loads another agent's hook files** (`.claude/settings.json`, `.github/hooks/`, `.cursor/hooks.json`). If it does, Prismor already fires there under the wrong `--agent` label, and a native install doubles every check.
- **Map the harness's own tool names**, even when it copies Claude's event names. Matchers that accept Claude aliases often still send native names in the payload.

---

## Sources (verified 2026-04-21)

Internal code is authoritative for the five supported agents.

**Hooks-capable roadmap agents:**

- Codex — [Hooks](https://developers.openai.com/codex/hooks) · [Advanced config](https://developers.openai.com/codex/config-advanced) · [Issue #16732 — `apply_patch` not hooked](https://github.com/openai/codex/issues/16732)
- Gemini CLI — [Hooks reference](https://geminicli.com/docs/hooks/reference/) · [Overview](https://geminicli.com/docs/hooks/) · [Google Developers Blog launch](https://developers.googleblog.com/tailor-gemini-cli-to-your-workflow-with-hooks/)
- OpenCode — [Plugins](https://opencode.ai/docs/plugins/)
- Kiro — [CLI hooks](https://kiro.dev/docs/cli/hooks/)
- GitHub Copilot CLI — [Hooks configuration](https://docs.github.com/en/copilot/reference/hooks-configuration) · [Allow/deny tools](https://docs.github.com/en/copilot/how-tos/copilot-cli/allowing-tools)
- VS Code Copilot Chat — [Agent hooks](https://code.visualstudio.com/docs/copilot/customization/hooks)

**Rules-only / sweep-only:**

- [Antigravity — lifecycle hooks](https://antigravity.google/docs/hooks/)
- [Aider — options](https://aider.chat/docs/config/options.html)
- [Trae — rules docs](https://docs.trae.ai/ide/rules?_lang=en)

**Harness survey, 2026-12-08** (versions and evidence levels are in each section above):

- Factory Droid — [Hooks reference](https://docs.factory.com/reference/hooks-reference)
- Letta Code — [letta-ai/letta-code](https://github.com/letta-ai/letta-code) `src/hooks/`
- Kilo CLI — [Kilo-Org/kilocode](https://github.com/Kilo-Org/kilocode) `packages/plugin`, `packages/opencode`
- Kimi Code CLI — [MoonshotAI/kimi-code](https://github.com/MoonshotAI/kimi-code) `docs/en/customization/hooks.md`
- Pi — [badlogic/pi-mono](https://github.com/badlogic/pi-mono) `packages/coding-agent/docs/extensions.md` · [pi-yaml-hooks](https://www.npmjs.com/package/pi-yaml-hooks)
- Cline — [cline/cline](https://github.com/cline/cline) `sdk/packages/core/src/hooks/` · [SDK plugins](https://docs.cline.bot/sdk/plugins)
- Mistral Vibe — [mistralai/mistral-vibe](https://github.com/mistralai/mistral-vibe)
- Amazon Q Developer CLI — [aws/amazon-q-developer-cli](https://github.com/aws/amazon-q-developer-cli) `docs/hooks.md`
- Amp — [Plugin API](https://ampcode.com/docs/plugin-api) · [Plugins](https://ampcode.com/docs/customize/plugins)
- Auggie — [Hooks](https://docs.augmentcode.com/cli/hooks)
- Devin CLI — [Hooks overview](https://docs.devin.ai/cli/extensibility/hooks/overview.md) · [Lifecycle hooks](https://docs.devin.ai/cli/extensibility/hooks/lifecycle-hooks.md)
- Junie CLI — [Hooks](https://junie.jetbrains.com/docs/junie-cli-hooks.html)
- Trae — [Hook configuration reference](https://docs.trae.ai/ide/hook-configuration-reference)
- Qoder CLI — [Hooks](https://docs.qoder.com/cli/hooks)
- VS Code — [microsoft/vscode](https://github.com/microsoft/vscode) `extensions/copilot/src/extension/chat/vscode-node/chatHookService.ts` · [Agent hooks](https://code.visualstudio.com/docs/copilot/customization/hooks)
- Copilot cloud agent — [Hooks reference](https://docs.github.com/en/copilot/reference/hooks-reference)
- Claude Code — [Hooks reference](https://code.claude.com/docs/en/hooks)
- Warp — [warpdotdev/warp](https://github.com/warpdotdev/warp) `crates/ai/src/hooks/`
- Zed — [Tool permissions](https://github.com/zed-industries/zed/blob/main/docs/src/ai/tool-permissions.md)
- Roo Code, Aider, Codebuff, Forge — source at the commits named in their sections.

**Multiplexers:**

- Herdr — [herdr.dev](https://herdr.dev/) · pass-through behavior and cloaking scrub verified live against a real Claude Code session run entirely through Herdr's socket API (`herdr` `0.7.5`, `prismor` `1.32.1`), 2026-07-30. Not from docs alone — see the Herdr section above for the test setup.
