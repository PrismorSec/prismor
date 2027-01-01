# Agent coverage

Local hooks cover the coding agents on your machine, such as Claude Code, Codex CLI, Gemini CLI, Cursor and GitHub Copilot. These pages cover agents that run somewhere else or can't be hooked directly. Each one is judged by the same policy.

## [Hosted Agent VMs](cloud-agents.md)

Governs agents that run on a machine you never log into (Claude Code on the web, Cursor cloud agents, Copilot coding agent, OpenHands Cloud, Codex cloud, Replicas). The platform's setup script installs the binary, and `install-hooks --portable` writes a hook config that is safe to commit.

## [LLM Proxy](llm-proxy.md)

Governs an agent Prismor cannot hook through the one thing every agent has: its model traffic. Point it at `prismor proxy` with `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, or the Google Gen AI SDK's `HttpOptions(base_url=...)`, and nothing else about the agent changes. Every tool call the model proposes (Anthropic `tool_use`, OpenAI `tool_calls`, Gemini `functionCall`) is reshaped into the same event a `Bash` hook produces and judged by the same rule, with streamed calls held until they can be judged.

## [Framework Agents](frameworks-overview.md)

Guards production agents (OpenAI Agents SDK, LangChain/LangGraph in Python and JS, CrewAI, browser-use, Pydantic AI, AutoGen Core, Agno, Semantic Kernel, Google ADK, BeeAI, Claude Agent SDK, Vercel AI SDK, Mastra) with one call. Wrap each request in `use_subject("user:alice")` and a multi-tenant agent gets per-user attribution, per-user IAM profiles and per-user suspension.

## [Claude Inference Hooks](inference-hook.md)

Makes Prismor the AI security server behind Claude Enterprise. Anthropic sends every governed prompt from claude.ai, Claude Code and Cowork to `prismor inference-hook serve`, which runs your policy on the transcript and answers allow or deny before the model runs: signed requests (Standard Webhooks), fail-closed, shadow mode, nothing to install on user devices. `prismor inference-hook test` sends signed sample frames to check the wiring.

## [Microsoft Copilot Studio](copilot-studio.md)

Makes Prismor an external threat detection provider for Copilot Studio agents. Before each tool a generative-orchestration agent runs, Copilot Studio sends the planned call and the outputs of earlier tools to the eval-server, which answers block or allow within the one-second window. Entra ID token auth, fail-closed on timeout.

## [Amazon Bedrock AgentCore](agentcore.md)

Refuses blocked tool calls in AgentCore before they run, as a Gateway REQUEST interceptor (every MCP tool call through the gateway) or a harness `beforeToolCall` hook (every tool a managed harness runs, shell and file tools included). One Lambda in your account, checked by your hosted evaluator or your org's signed policy; fail-closed.

## [OpenClaw](openclaw.md)

The OpenClaw plugin that screens every tool call, with project or global setup.

## [Hermes](hermes.md)

The Hermes policy plugin, secret cloaking (decloak at execution, output scrubbing, paste guard) and how Hermes enables plugins.
