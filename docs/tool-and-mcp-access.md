# Tool & MCP access

Which tools an agent may call, which MCP servers it may connect to, and what a tool's result means for what the agent may do next.

## [Tool Tags](tool-tags.md)

Classify tools by capability (read, write, network, exec), so a rule can say "nothing that reads private data may also reach the network" instead of naming every tool one by one. MCP tools self-declare via `_meta`, and `prismor tags` lists, tests and lints the rule expressions.

## [Tool Contracts](tool-contracts.md)

Add what tags cannot say: what a tool's result does to the session (reading the private `acme/billing` repo narrows who may see it) and what a call requires of it (a public issue needs an unrestricted audience), by argument, with a label that only ever narrows and follows files between agents.

## [MCP Guardrails](prismor-runtime.md#custom-guardrails-for-mcp-tools)

Block a specific MCP server or tool, or require human approval before the agent calls it, with a policy rule you write yourself.

## [Allowed MCP Servers](mcp-allowlist.md)

Refuse every MCP server you have not listed, matched on its URL, package or exact command, so a server cannot get in by calling itself `github`.

## [MCP Gateway](mcp-gateway.md)

A single MCP connector that fronts every other MCP server you use. Each `tools/call` is policy-evaluated before it is forwarded and each response is injection-scanned before the model sees it, so a poisoned tool result never becomes context. `prismor mcp-gateway install` moves an existing `.mcp.json` behind it.

## [MCP Memory](shadow-discovery.md)

Shows what your MCP servers cost. Every agent session starts its own copy of each server in your user-level config, so `prismor discover mcp` lists running copies, their memory, and how many sessions used each one this week. `--prune` removes the ones nobody uses from the user-level config, `--stop` ends their running copies, and the gateway's `--idle-timeout` stops the ones you keep between calls. On one Mac this ended 373 copies and freed 21 GB of swap.
