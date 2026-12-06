# Prompt injection & memory poisoning

Malicious text in a file, issue, web page or tool result can redirect an agent mid-task: that is prompt injection. Text planted in the instruction files an agent loads at startup, such as `CLAUDE.md` or `AGENTS.md`, does the same on every future session: that is memory and context poisoning, [ASI06 in the OWASP Top 10 for Agentic Applications](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/).

## [Semantic Guard](semantic-guard.md)

An opt-in hybrid layer on top of the regex rules. A heuristic pre-screen settles clear-cut cases in under a millisecond, and uncertain inputs go to an LLM judge that confirms reworded attacks the regex only half-saw and clears benign text. The judge can run on a login you already have (the Claude Code or Codex CLI) or on any API model.

## [Memory Integrity](memory-integrity.md)

Records a SHA-256 baseline of each instruction file the first time Prismor sees it, then flags any change and asks git how it happened; an agent editing its own instruction file in the same session is rated HIGH. A content scan flags embedded run or fetch directives and hidden bidirectional Unicode. In Claude Code, a changed file also triggers a notice telling the agent to treat it as untrusted until a human runs `prismor memory approve`. Findings warn; they never block.

## [Scoped Agent](scoped-agent.md)

Synthesizes minimal, task-specific rules per session, so an injected pivot off-task gets blocked.

Tool results are another way in: the [MCP Gateway](mcp-gateway.md) injection-scans each MCP response before the model sees it.
