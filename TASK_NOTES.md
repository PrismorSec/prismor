# Task notes

## 2026-12-09 — CLI judge timeouts stall hooks (issue 1217)

**Goal:** a CLI semantic judge that keeps timing out must not stall every escalated tool call.
**How:** `auto` already never spawns the CLI unless the policy/env names provider claude or codex, or mode is hybrid, so that part of the report only happens on explicit opt-in. Added a file-based circuit breaker in `semantic_guard_v2.py`: 2 consecutive real CLI timeouts pause CLI spawns for 10 min (`cache/judge-breaker.json`), any success resets it, heuristics decide meanwhile. `prismor doctor` shows "llm judge paused" with the remediation (mode heuristic, or a fast API provider). Tests in `tests/test_semantic_judge_breaker.py`.
**Missing:** the reporter's exact config was not confirmed (which provider/mode produced the 4s timeouts); not tried against a real slow `claude` CLI; threshold and cooldown are fixed constants; the 4s hook budget itself was not changed.
