#!/usr/bin/env bash
# Prismor — cloaking Stop hook (opt-in).
#
# After each turn, checks what the turn added to this session's transcript for
# registered secrets and credential patterns, and tells the user when one got
# there despite the cloaking hooks. It never edits the transcript: redacting
# needs a passphrase, so the message gives the command to run.
#
# Stdin:  Claude Code Stop JSON payload (transcript_path is used)
# Stdout: empty, or {"systemMessage": ...}, which Claude Code shows to the user.
#         Names and rule ids only, never a value.
set -uo pipefail
export PRISMOR_NO_UPDATE_CHECK=1    # stdout must hold the JSON alone

SECRETS_DIR="${PRISMOR_SECRETS_DIR:-${PRISMOR_HOME:-$HOME/.prismor}/secrets}"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"   # holds the prismor package

# The interpreter `prismor cloak install` ran under, else the command on PATH.
# From $root, not the project: `-m` puts the current folder first on the import
# path, and a project could hold its own prismor/.
py="$(cat "$SECRETS_DIR/.meta/sweep-python" 2>/dev/null)"
if [[ -x "$py" ]]; then
  cd "$root" && "$py" -m prismor.runtime.cli sweep --stop-hook 2>/dev/null && exit 0
elif command -v prismor >/dev/null 2>&1; then
  prismor sweep --stop-hook 2>/dev/null && exit 0
fi
cat >/dev/null
printf '%s\n' '{"systemMessage":"Prismor: the transcript was not checked for secrets because Prismor could not start. Run: prismor cloak install --sweep-on-stop"}'
exit 0
