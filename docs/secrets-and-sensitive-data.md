# Secrets & sensitive data

Agents read `.env` files and credential stores as part of ordinary work, and a value that enters the agent's context can leave in its next command. These pages cover keeping real secret values out of the context, stopping secrets and personal data on their way out, and catching an agent that goes looking for credentials.

## [Sweep and Cloak](sweep-and-cloak.md)

[![Assay: masks registered secrets, whole secrets only](https://img.shields.io/endpoint?url=https://assay.chalkbadger.com/badges/ASSAY-2026-0003.json)](https://assay.chalkbadger.com/assays/ASSAY-2026-0003/)

Secret prevention at tool boundaries. Real values stay in Prismor's vault and the agent works with placeholders, which are filled in only when a command runs and scrubbed back out of its output. The page covers practical setup, best practices, the threat model, and cleanup for secrets that already leaked.

## [Secret leak guards](secret-leak-guards.md)

Stop a vaulted `.env` leaving through a pipe, file or script, raw values in Write, Edit or MCP calls, token-store reads, and builds, pushes or uploads that would ship a secret.

## [Data Boundary](data-boundary.md)

Decides what may be sent where. Real emails, phone numbers, SSNs, cards, IBANs and secrets are screened against the destination's trust tier, so an agent following a third-party setup guide can't ship your data to a service you never approved.

## [Canary](canary.md)

Plants honeytoken credential files that raise a CRITICAL finding the moment an agent reads one, catching reconnaissance.

## [PII detection](pii.md)

An optional Presidio pass for names, places and NHS numbers the regex rules don't see. It is off by default (`pip install "prismor[pii]"`), so the hook path stays within the regex time budget.
