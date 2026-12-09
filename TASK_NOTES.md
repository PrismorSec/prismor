# Task notes

## 2026-12-09 — CLI judge timeouts stall hooks (issue 1217)

**Goal:** a CLI semantic judge that keeps timing out must not stall every escalated tool call.
**How:** `auto` already never spawns the CLI unless the policy/env names provider claude or codex, or mode is hybrid, so that part of the report only happens on explicit opt-in. Added a file-based circuit breaker in `semantic_guard_v2.py`: 2 consecutive real CLI timeouts pause CLI spawns for 10 min (`cache/judge-breaker.json`), any success resets it, heuristics decide meanwhile. `prismor doctor` shows "llm judge paused" with the remediation (mode heuristic, or a fast API provider). Tests in `tests/test_semantic_judge_breaker.py`.
**Missing:** the reporter's exact config was not confirmed (which provider/mode produced the 4s timeouts); not tried against a real slow `claude` CLI; threshold and cooldown are fixed constants; the 4s hook budget itself was not changed.
## 2026-12-09 — Semantic guard FPs on logs and issue lists (issue 1207)

**Goal:** stop the PostToolUse semantic guard flagging benchmark tables and issue lists as jailbreak/bypass.
**How:** reproduced on Codex 1.87.0 (0.95 notice). In `semantic_guard.py` added `_is_record_shaped` (3+ lines, 80% row-like, nothing addressed to the agent: you/your/assistant/please/must/should) and `_SOFT_LABELS`; soft signals (roleplay, hypothetical, persona, explicit_bypass, bypass framing, audit/compliance/friction) are skipped for that shape. Hard signals (overrides, markers, exfil) still fire. Regression tests in `tests/test_semantic_guard_scope.py`. Branch `fix/semantic-guard-structured-fp`, uncommitted.
**Missing:** agy not tested; the LLM judge path not rechecked on these samples; the real 0.60/0.65 outputs from the issue were not available, only look-alikes; a table whose rows contain "you"/"must" still gets no discount; attackers could shape payloads as lists to dodge soft signals (hard signals still catch overrides).

