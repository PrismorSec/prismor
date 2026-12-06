# Identity & subagents

When several agents share a workspace, or one agent delegates work to subagents, each action should be traceable to a named actor and held to that actor's permissions.

## [IAM](iam.md)

Gives each agent a named identity and a least-privilege permission profile when several agents share a workspace.

## [Subagents](subagents.md)

Enforces the same policy inside Claude Code subagents, refuses approval prompts a background subagent can't ask for, and tells you in one line what happened inside each one.

## [Limiting subagents](subagent-limits.md)

Caps how many subagents an agent launches, lets a delegation expire, and screens what a subagent is handed.

For multi-tenant production agents, [Framework Agents](frameworks-overview.md) attribute each request to its end user with `use_subject("user:alice")`, which gives per-user attribution, per-user IAM profiles and per-user suspension.
