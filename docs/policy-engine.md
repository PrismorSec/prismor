# Policy engine

Every tool call an agent makes goes through one policy engine before it runs. Each rule either observes (logs the call and the finding) or enforces (blocks it), and every decision lands in the session logs. Out of the box everything observes; nothing blocks until you choose what should.

## [Prismor runtime](prismor-runtime.md)

The policy engine itself: how rules match a tool call, session logs, the security audit, and the CLI reference for working with policy.

## [Governance modes](modes.md)

`prismor setup` asks you to pick one posture (`dev-safe`, `trusted-workspace`, `regulated-airgap` or `guarded`) instead of configuring each policy axis by hand. Each mode compiles into `.prismor/policy.yaml` and states the risk it leaves uncovered.

## [Prompt Guardrails](prompt-guardrails.md)

Plain-language rules added to the agent's context, such as "never push to main". They are set per agent in the console and tuned per session; a running session picks up an edit on its next prompt.

## [Layered Policy & Exemptions](policy-layers-and-exemptions.md)

Per-rule observe/enforce, the non-overridable floor, and admin-granted, time-boxed exemptions across org, project and repo layers.

## [Choosing what blocks & the unlock window](cli-reference.md#choosing-what-blocks)

An enforce setup starts with nothing blocking and you pick the set. `prismor allow` makes narrow exceptions, and `prismor unlock` opens a password-gated, time-boxed window in which an agent may edit policy, never the self-protection rules that guard Prismor itself.

## [Learning](learning.md)

Mines session history to propose new rules, flag false positives and detect evasion.
