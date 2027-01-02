# Audit & compliance

Evidence an auditor can check without trusting Prismor, the framework coverage it maps to, and how findings reach the tools your security team already runs.

## [Signed Audit Trail](audit-trail.md)

Hash-chains and Ed25519-signs every agent action locally, so `prismor trail verify` proves the history hasn't been edited, deleted or rewritten.

## [Signed Telemetry Receipts](telemetry-receipts.md)

The wire schema for the records a device reports: canonical bytes, the two integrity layers, and a dependency-free reference verifier, so a SIEM or an auditor can check a receipt without Prismor.

## [Attestation Bundle](attestation-bundle.md)

Packages posture, agent inventory, host discovery, framework-control coverage (OWASP LLM/Agentic, NIST AI RMF, EU AI Act, ISO/IEC 42001, SOC 2) and the trail anchor into one Ed25519-signed file an auditor re-verifies with `prismor attest verify`.

## [Agentic AI Architecture Review](agentic-architecture-review.md)

A design-time checklist for multi-agent and tool-using systems (permission scope, memory integrity, inter-agent trust, human-oversight placement), each item mapped to a real control ID and, where one exists, the Prismor rule that backs it.

## [Live Telemetry](live-telemetry.md)

The optional enterprise control-plane link: device enrollment, signed remote policy, and telemetry streamed to a self-hosted org dashboard.

## [Telemetry Sinks](telemetry-sinks.md)

Forward every finding to what you already run: an OpenTelemetry collector (OTLP/HTTP logs), Splunk HEC, Microsoft Sentinel, Datadog, Elasticsearch/OpenSearch, an S3 bucket, syslog, a webhook, or a local file in JSON, CEF or OCSF. Findings are dispatched before the blocking decision and can never stall a tool call.
