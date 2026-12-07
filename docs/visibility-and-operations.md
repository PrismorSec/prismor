# Visibility & operations

What your agents did, which agents are running without Prismor, and how to keep Prismor healthy or step it back during an incident.

## [Dashboard](dashboard.md)

The terminal and local web dashboards plus session forensics, with `prismor tokens` breaking down where a session's context and token spend went. `prismor dashboard` opens it at `http://127.0.0.1:7070`, and `prismor traces` browses the same sessions in the terminal. Everything comes from local workspace databases, with no cloud.

## [Host Discovery](attestation-bundle.md#host-discovery)

Sweeps the machine with `prismor discover` and flags any AI agent running without Prismor hooks (shadow AI). The [shadow-agent discovery](shadow-discovery.md) page covers `prismor discover` in full.

## [Transcript Ingest](transcript-ingest.md)

Reconstructs what your agents did before Prismor was installed. `prismor analyze-history` replays on-disk session transcripts through the live policy engine, so the dashboard has data on day one and you can see exactly what flipping a rule to enforce would have blocked; `--coverage` shows sessions that ran unmonitored.

## [Health and Recovery](cli-reference.md)

`prismor doctor` health-checks every subsystem (hooks, policy signature, enrollment, telemetry sink, chain state), and `prismor pause` / `pause --indefinite` suspends enforcement only, for a human during an incident, while observe-mode logging keeps running.

## [Dev Insights](dev-insights.md)

`prismor rca`, `blame`, `friction` and `session --changes` answer where an agent run went wrong, who wrote a line, and what agents keep tripping over.

## [Pause and Login](pause-and-login.md)

`prismor pause` stops blocking without going dark; `prismor login` connects the hosted judge.
