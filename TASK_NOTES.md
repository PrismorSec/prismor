# Task notes

## 2026-12-15 — #1283 false positives in security output and dev-safe file writes

Reproduced warnings on generated CLI help and 11 paraphrased benign examples plus four denied literal file writes on origin/main (9cbae08c). Completed the existing fix in prismor-1283. The semantic guard distinguishes descriptions and help rows from directives. Mode command rules discount the body of a single quoted workspace or scratch write after checking its destination and the remaining command. Added tests for embedded instructions, four terminal widths, symlinks and executable commands.

Verification passed on the branch (902 tests and 114 subtests) and on the patch applied to origin/main (286 focused tests and 10 subtests). The original session was unavailable. Complex shell forms remain conservative and dev-safe can still flag denied words in search patterns.

## 2026-12-14 — `cloak add --env-file` fails on a blank entry (branch fix/env-file-empty-value)

**Goal:** one `KEY=` line made the import store nothing, so the fix the env-guard block printed could not be applied.
**How:** `secrets_store.parse_env_file` now skips empty values and reports their names (`add_env_secrets` takes an optional `skipped` list); the CLI prints them. Also fixes `discover._dotenv_is_vaulted`, which read any such file as exposed. env-guard and dashboard suggestions behave as before. Test: `tests/test_cloak_env_empty_values.py`.
**Missing:** a bad key name or a non-`KEY=VALUE` line still aborts the whole import; `KEY= # comment` is stored with `# comment` as its value. The guard also demanded `OBSIDIAN_CATEGORIES`, a setting: a comma list of 16+ characters is treated as a secret (checked with `.env.example` defaults, not real values; `reviewed,verified`, `openai/glm-4.6` and `127.0.0.1:8080` pass too). Not changed, since loosening `is_scrubbable_secret` is a security trade-off across six mirrored copies; once imported, that value is masked wherever it appears.

## 2026-12-14 — env guard denied recursive grep whose --include globs can't match .env

**Goal:** `grep -rn NAME <dir> --include='*.py' --include='*.md'` was denied as a read of the dir's `.env`.
**How:** reproduced on `origin/main` (a80b9b61): `env_reads` called `grep_targets(dir)` with no globs. Added `_include_globs` (`--include=G` and `--include G`) in `env_guard.py` and made `grep_targets` accept a list of globs (a file passes if any matches; braces expand as before). `*`, `.env*`, `*.env`, `[.]env`, `*.{py,env}` and a bare recursive grep still deny. Tests: `test_bash_recursive_grep_include_globs` in `tests/test_cloak_env_guard.py` (22 pass). Branch `fix/env-guard-grep-include`, uncommitted.
**Missing:** `--exclude`/`--exclude-dir` are not used to narrow; rg/ag `-g` globs on the Bash path are still unnarrowed; a glob with a `/` is matched on its basename only (same as the Grep tool path); the live hook was not re-run end to end after the fix.

## 2026-12-09 — CLI judge timeouts stall hooks (issue 1217)

**Goal:** a CLI semantic judge that keeps timing out must not stall every escalated tool call.
**How:** `auto` already never spawns the CLI unless the policy/env names provider claude or codex, or mode is hybrid, so that part of the report only happens on explicit opt-in. Added a file-based circuit breaker in `semantic_guard_v2.py`: 2 consecutive real CLI timeouts pause CLI spawns for 10 min (`cache/judge-breaker.json`), any success resets it, heuristics decide meanwhile. `prismor doctor` shows "llm judge paused" with the remediation (mode heuristic, or a fast API provider). Tests in `tests/test_semantic_judge_breaker.py`.
**Missing:** the reporter's exact config was not confirmed (which provider/mode produced the 4s timeouts); not tried against a real slow `claude` CLI; threshold and cooldown are fixed constants; the 4s hook budget itself was not changed.
## 2026-12-09 — Semantic guard FPs on logs and issue lists (issue 1207)

**Goal:** stop the PostToolUse semantic guard flagging benchmark tables and issue lists as jailbreak/bypass.
**How:** reproduced on Codex 1.87.0 (0.95 notice). In `semantic_guard.py` added `_is_record_shaped` (3+ lines, 80% row-like, nothing addressed to the agent: you/your/assistant/please/must/should) and `_SOFT_LABELS`; soft signals (roleplay, hypothetical, persona, explicit_bypass, bypass framing, audit/compliance/friction) are skipped for that shape. Hard signals (overrides, markers, exfil) still fire. Regression tests in `tests/test_semantic_guard_scope.py`. Branch `fix/semantic-guard-structured-fp`, uncommitted.
**Missing:** agy not tested; the LLM judge path not rechecked on these samples; the real 0.60/0.65 outputs from the issue were not available, only look-alikes; a table whose rows contain "you"/"must" still gets no discount; attackers could shape payloads as lists to dodge soft signals (hard signals still catch overrides).

