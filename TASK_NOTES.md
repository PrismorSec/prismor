# Task notes

## 2026-12-09 — Semantic guard FPs on logs and issue lists (issue 1207)

**Goal:** stop the PostToolUse semantic guard flagging benchmark tables and issue lists as jailbreak/bypass.
**How:** reproduced on Codex 1.87.0 (0.95 notice). In `semantic_guard.py` added `_is_record_shaped` (3+ lines, 80% row-like, nothing addressed to the agent: you/your/assistant/please/must/should) and `_SOFT_LABELS`; soft signals (roleplay, hypothetical, persona, explicit_bypass, bypass framing, audit/compliance/friction) are skipped for that shape. Hard signals (overrides, markers, exfil) still fire. Regression tests in `tests/test_semantic_guard_scope.py`. Branch `fix/semantic-guard-structured-fp`, uncommitted.
**Missing:** agy not tested; the LLM judge path not rechecked on these samples; the real 0.60/0.65 outputs from the issue were not available, only look-alikes; a table whose rows contain "you"/"must" still gets no discount; attackers could shape payloads as lists to dodge soft signals (hard signals still catch overrides).

