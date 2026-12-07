# Supply chain & extensions

An agent installs packages to get a task done, and loads skills, plugins and MCP servers that someone else wrote. These pages cover screening what gets installed and keeping an inventory of what each agent runs.

## [Supply Chain](supply-chain.md)

Install-time enforcement for packages, with IOC matching and risk scoring.

## [Skill Scanner](skill-scanner.md)

Risk-scans the MCP servers and skills installed for every supported agent.

## [Extension Ledger](extensions.md)

One inventory of every skill, plugin, hook command and MCP server: where it came from, who installed it (an agent session, or something outside Prismor's view), what it can do (run code, declare hooks, reach the network, pull instructions from a remote host) and which sessions used it. `prismor extensions list` exits non-zero when anything is new or changed, and `prismor extensions approve <id>` accepts an entry after review.
