# Prompt injection & memory poisoning

Malicious text in a file, issue, web page or tool result can redirect an agent mid-task: that is prompt injection. Text planted in the instruction files an agent loads at startup, such as `CLAUDE.md` or `AGENTS.md`, does the same on every future session: that is memory and context poisoning, [ASI06 in the OWASP Top 10 for Agentic Applications](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/).

## [Semantic Guard](semantic-guard.md)

A hybrid layer on top of the regex rules, on by default. A heuristic pre-screen runs in under a millisecond, and once you configure a judge, inputs go to an LLM that confirms reworded attacks the regex only half-saw and clears benign text. The judge can run on a login you already have (the Claude Code or Codex CLI) or on any API model.

## [Memory Integrity](memory-integrity.md)

Records a SHA-256 baseline of each instruction file the first time Prismor sees it, then flags later changes and asks git how they happened (an edit made outside any agent session is accepted as yours); an agent editing its own instruction file in the same session is rated HIGH. A content scan flags embedded run or fetch directives and hidden bidirectional Unicode. On agents whose hooks accept context, a changed file also triggers a notice telling the agent to treat it as untrusted until a human runs `prismor memory approve`. Findings warn; they never block.

## [Scoped Agent](scoped-agent.md)

Synthesizes minimal, task-specific rules per session, so an injected pivot off-task gets blocked.

Tool results are another way in: the [MCP Gateway](mcp-gateway.md) injection-scans each MCP response before the model sees it.
