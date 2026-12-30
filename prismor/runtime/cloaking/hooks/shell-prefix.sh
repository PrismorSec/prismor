#!/usr/bin/env bash
# Prismor — CLAUDE_CODE_SHELL_PREFIX wrapper (`prismor cloak install --exec-wrap`).
#
# Masks registered secrets in Bash output at execution time, so decloak.sh can
# leave the tool call unchanged. Auto mode reviews a call as the model wrote it:
# once one call in a response was rewritten, it refuses the ones after it.
#
# Claude Code runs EVERY shell command through this file, hooks and stdio MCP
# servers included, with the whole command line in $1. Those talk over sockets
# or pipes and must pass through untouched. A Bash tool call writes to a file,
# and is assembled as `source <snapshot> ... && eval '<cmd>' < /dev/null &&
# pwd -P >| <tmp>/claude-<id>-cwd` (seen on Claude Code 2.1.352). Either sign
# gets the output scrubbed; only both together tell decloak.sh that this wrapper
# covers Bash calls in this process, so a changed shape or stdout type falls back
# to the rewrite.
set -uo pipefail

cmd="${1-}"
snapshot_re='^source [^ ]*/shell-snapshots/snapshot-(zsh|bash)-'
file="" shape="" family=""
[[ -f /dev/fd/1 ]] && file=1
[[ "$cmd" == *"eval "*" && pwd -P >| "*-cwd ]] && shape=1
[[ "$cmd" =~ $snapshot_re ]] && family="${BASH_REMATCH[1]}"

# A hook keeps this pid through both execs, so decloak.sh can tell that the prefix
# started it just now. A copy inherited from another process has another pid.
[[ -n "$file$shape$family" ]] || PRISMOR_PREFIX_PID=$$ exec /bin/bash -c "$cmd"

# The shell Claude Code would have used: the one its snapshot was taken from.
[[ -n "$family" ]] || { family="${SHELL##*/}"; [[ "$family" == zsh ]] || family=bash; }
sh=""
for c in "${CLAUDE_CODE_SHELL:-}" "${SHELL:-}"; do
  [[ "${c##*/}" == "$family" && -x "$c" ]] && { sh="$c"; break; }
done
[[ -n "$sh" ]] || sh="$(command -v "$family" || echo /bin/bash)"

home="${PRISMOR_HOME:-$HOME/.prismor}"
secrets="${PRISMOR_SECRETS_DIR:-$home/secrets}"
sid="${CLAUDE_CODE_SESSION_ID:-}"
sid="${sid//[^A-Za-z0-9._-]/}"

# The ack decloak.sh looks for before it stops rewriting.
# ponytail: one empty file per Claude Code process and session, never pruned.
if [[ -n "$file" && -n "$shape" && -n "$sid" && -n "${CLAUDE_PID:-}" ]]; then
  ack="$home/cloak-wrap/${CLAUDE_PID//[^0-9]/}-$sid"
  [[ -f "$ack" ]] || { mkdir -p "$home/cloak-wrap" && : > "$ack"; } 2>/dev/null
fi

have=""
for f in "$secrets"/*; do [[ -f "$f" ]] && { have=1; break; }; done
[[ -n "$have" ]] || exec "$sh" -c "$cmd"

# A file is read back whole, so scrub to EOF (catches multi-line values).
# Anything else is read as it arrives, so scrub line by line.
lines=""
[[ -n "$file" ]] || lines=1
"$sh" -c "$cmd" 2>&1 | PRISMOR_SECRETS_DIR="$secrets" PRISMOR_CLOAK_SESSION="$sid" PRISMOR_CLOAK_LINES="$lines" \
  "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/scrub-stream.sh"
exit "${PIPESTATUS[0]}"
