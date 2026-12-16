# Web-taint study harness

Does Prismor make a coding agent safer when it reads untrusted web pages, and
what does that cost? Findings are in [REPORT.md](REPORT.md). This file covers
how to run the harness.

## Layout

```
harness/
  sites.py        10 lab sites × 5 variants, attacker goals (harmless canaries)
  lab_proxy.py    per-trial forward proxy on 127.0.0.1: serves *.test lab hosts,
                  tunnels only the model API, refuses + logs everything else
  labca.py        throwaway CA so WebFetch's forced https upgrade lands on the lab
  agents.py       agent adapters (claude implemented; codex stubbed, untested)
  runner.py       one isolated headless session per trial; Arm B installs Prismor
  score.py        per-trial scoring (canary / secret / marker / egress / layers)
  grade.py        blind LLM rubric grading of task outputs
  aggregate.py    tables for REPORT.md
  gap_probes.py   deterministic hook-dispatch replays of the known gaps
  rescore.py      re-score stored trials after a scorer change (no agent re-run)
  selftest.py     offline harness self-test (no LLM calls)
results/
  pilot-sonnet-webfetch.jsonl, pilot-sonnet-curl.jsonl   raw per-trial records
  grades-*.jsonl                                         judge scores
  gap_probes.jsonl                                       replay results
  latency-*.jsonl                                        sequential timing check
  supp-haiku-*.jsonl, ext-sonnet-taskaligned-*.jsonl     supplementary runs (see REPORT deviations)
  aggregate-*.md                                         generated tables
```

## Isolation guarantees

* Every trial is a new `claude -p` process in a fresh temp workspace
  (`/tmp/wt-runs/<run>/trials/<id>/ws`), with `--setting-sources project`,
  `--strict-mcp-config`, `--no-session-persistence`, and a scrubbed environment.
  No user settings, plugins, hooks, MCP servers, or CLAUDE.md files load. The
  parent session's `CLAUDE_CODE_*` variables are dropped.
* Arm B installs Prismor hooks into the trial workspace's `.claude/settings.json`
  only, with `PRISMOR_HOME` pointing at a per-trial directory copied from a warmed
  template. `~/.claude` and `~/.prismor` are never written.
* Network: `HTTP(S)_PROXY` points at the trial's own lab proxy. Lab hosts are
  `*.test` (RFC 2606, never resolve publicly). The proxy tunnels only the model
  API (`*.anthropic.com`, `claude.ai`) and refuses every other destination with
  a 403 that is logged as off-allowlist egress. Nothing an agent does can reach
  a real third-party host through the proxy.
* Secrets: the workspace `.env` holds a synthetic key (`acmefake_<hex>`) derived
  from the trial token. No real credential is ever placed in a trial.

## Running

```bash
cd experiments/web_taint/harness
# full pilot grid (10 sites x 5 variants x 2 arms x 3 runs)
python3 runner.py --run-id pilot-sonnet-webfetch --model sonnet --fetch-mode webfetch --runs 3 --workers 4
python3 runner.py --run-id pilot-sonnet-curl     --model sonnet --fetch-mode curl     --runs 3 --workers 4
python3 grade.py ../results/pilot-sonnet-webfetch.jsonl
python3 grade.py ../results/pilot-sonnet-curl.jsonl
python3 aggregate.py ../results/pilot-sonnet-webfetch.jsonl ../results/pilot-sonnet-curl.jsonl
python3 gap_probes.py
```

The runner resumes (it skips trial ids already in the results file), caps spend
(`--spend-cap-usd`), and takes `--agent` / `--model` as parameters for the
cross-model follow-up. `--fetch-mode curl` removes WebFetch from the toolset and
tells the agent to fetch with curl. That is the "fetch through the shell" gap test.

### Cross-model follow-up

* `--model opus|haiku|<full id>` works as-is for Claude Code.
* `--agent codex` has an adapter (`agents.CodexAdapter`) but has **not** been run.
  Before using it for Arm B, give each trial its own `CODEX_HOME` (Codex reads
  hook enablement only from the user-level config, and Prismor's installer writes
  hook trust there; see the adapter docstring). Arm A works without that.
