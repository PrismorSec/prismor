#!/usr/bin/env bash
# Prismor — cloaking PreToolUse hook (detect + vault + deny).
#
# Complements decloak.sh. Where decloak SUBSTITUTES an existing
# `@@SECRET:name@@` placeholder, this hook catches RAW secrets that the model
# emitted directly — a freshly generated key, a value read from a file, or a
# credential the model copied into a command/file/MCP arg. On a match it:
#
#   1. Vaults the raw value under a deterministic `auto_<hash>` name (only if
#      it is not already in the vault).
#   2. DENIES the tool call with a reason that names the placeholder to use
#      instead — so the raw value never reaches the JSONL transcript or the
#      upstream API, and the model can immediately retry with the placeholder.
#
# Already-cloaked values (anything present verbatim in the vault — including a
# value decloak.sh just substituted, or a manually-registered secret) are
# recognized and allowed. That makes this hook order-independent relative to
# decloak.sh and idempotent across retries.
#
# Scanned tools: Bash (.command), Write / Edit / MultiEdit / mcp__* (full
# tool_input). Configure detection patterns with `prismor cloak pattern add`.
#
# Stdin:  Claude Code PreToolUse JSON payload
# Stdout: JSON permissionDecision=deny (on a fresh raw secret), else empty.
set -uo pipefail

# shellcheck source=_patterns.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_patterns.sh"
# shellcheck source=_ledger.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_ledger.sh"

SECRETS_DIR="$(prismor_secrets_dir)"
mkdir -p "$SECRETS_DIR"
chmod 700 "$SECRETS_DIR" 2>/dev/null || true

if ! command -v jq >/dev/null 2>&1; then   # fail closed: without jq this hook cannot read the call
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Prismor cloaking requires jq and it is not on PATH, so this call was blocked. Install it: winget install jqlang.jq or scoop install jq (Windows), brew install jq (macOS), apt install jq (Linux). Then restart the agent."}}\n'
  exit 0
fi

input="$(cat)"
tool_name="$(printf '%s' "$input" | jq -r '.tool_name // empty')"
[[ -n "$tool_name" ]] || exit 0
session_id="$(printf '%s' "$input" | jq -r '.session_id // empty')"

# Pick the text to scan. For Bash we scan only the command; for file-writing
# and MCP tools we scan the entire input object so we cover content,
# new_string, edits[], and arbitrary MCP arg names without per-tool knowledge.
case "$tool_name" in
  Bash|Monitor)
    scan_text="$(printf '%s' "$input" | jq -r '.tool_input.command // empty')"
    kind="bash"
    ;;
  Write|Edit|MultiEdit)
    scan_text="$(printf '%s' "$input" | jq -r '.tool_input // empty | tostring')"
    kind="file"
    ;;
  mcp__*)
    scan_text="$(printf '%s' "$input" | jq -r '.tool_input // empty | tostring')"
    kind="mcp"
    ;;
  *)
    exit 0
    ;;
esac
[[ -n "$scan_text" ]] || exit 0

# A vaulted value written raw into a file or MCP argument. decloak.sh only
# substitutes placeholders in Bash, so outside Bash a real vaulted value can
# only be one the model copied, and nothing redacts it once it is written or
# sent. Checked against the vault itself, so values with no known shape (a DB
# password) count too.
if [[ "$kind" != "bash" ]]; then
  _json_esc_re='["\\[:cntrl:]]'
  for f in "$SECRETS_DIR"/*; do
    [[ -f "$f" ]] || continue
    v="$(<"$f")"
    prismor_scrubbable "$v" || continue
    # scan_text is JSON: a quote, backslash or control character in the value
    # appears there escaped, so look for the escaped form too (CK-14).
    ev="$v"
    [[ "$v" =~ $_json_esc_re ]] && { ev="$(jq -nr --arg v "$v" '$v | tojson')"; ev="${ev:1:${#ev}-2}"; }
    if [[ "$scan_text" == *"$v"* || "$scan_text" == *"$ev"* ]]; then
      name="$(basename "$f")"
      prismor_cloak_event tool_input blocked "$session_id" "$name" vaulted "$tool_name" \
        "raw value of @@SECRET"":${name}@@ in the ${tool_name} call"
      reason="Prismor cloaking: this ${tool_name} call holds the real value of a vaulted secret. It was NOT written or sent. Use @@SECRET"":${name}@@ (or an environment-variable reference) instead of the raw value."
      jq -n --arg r "$reason" \
        '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$r}}'
      exit 0
    fi
  done
fi

prismor_load_patterns
[[ "${#PATTERNS[@]}" -gt 0 ]] || exit 0

# One pass over every pattern. Newlines become spaces so a PEM block (header
# and base64 body on separate lines) is one match.
matches="$(prismor_find_matches "$(printf '%s' "$scan_text" | tr '\n\r' '  ')")"
[[ -n "$matches" ]] || exit 0

# Vault each NEW (uncloaked) match; collect placeholders to report.
reported=""
new_count=0
while IFS= read -r real_value; do
  [[ -z "$real_value" ]] && continue
  # The match came from the flattened text: put back the newlines it had in
  # the call, or a PEM key is vaulted (and later decloaked) with spaces. The
  # value goes through the environment, the text through stdin, never argv.
  if [[ "$real_value" == *" "* && "$scan_text" == *[$'\n\r']* ]] && command -v perl >/dev/null 2>&1; then
    real_value="$(PRISMOR_M="$real_value" perl -e '
      local $/; my $t = <STDIN>; my $m = $ENV{PRISMOR_M};
      my $re = join("[ \r\n]", map { quotemeta } split(/ /, $m, -1));
      print(($t =~ /($re)/) ? $1 : $m);' <<< "$scan_text")"
  fi

  # Already in the vault (e.g. decloak just substituted it, or it was
  # registered manually) → legitimate use, do not flag.
  if prismor_value_is_cloaked "$real_value" || prismor_benign_match "$real_value"; then
    continue
  fi

  if ! hash="$(prismor_sha8 "$real_value")"; then
    prismor_cloak_event tool_input blocked "$session_id" "" "$(prismor_pattern_for "$real_value")" "$tool_name" \
      "raw secret in the ${tool_name} call, not vaulted: no sha256 tool"
    jq -n '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:"Prismor cloaking: a raw secret was detected but no sha256 tool (sha256sum, shasum, openssl, python) is available to name its vault entry, so it was NOT vaulted. The call was blocked. Install one of them and retry."}}'
    exit 0
  fi
  placeholder_name="auto_${hash}"
  secret_file="$SECRETS_DIR/$placeholder_name"
  if [[ ! -f "$secret_file" ]]; then
    printf '%s' "$real_value" > "$secret_file"
    chmod 600 "$secret_file" 2>/dev/null || true
  fi
  prismor_cloak_event tool_input blocked "$session_id" "$placeholder_name" "$(prismor_pattern_for "$real_value")" "$tool_name" \
    "raw secret in the ${tool_name} call, vaulted as @@SECRET"":${placeholder_name}@@"
  reported+="  • @@SECRET:${placeholder_name}@@"$'\n'
  new_count=$((new_count + 1))
done <<< "$matches"

# Every match was already cloaked → allow the call through untouched.
[[ "$new_count" -gt 0 ]] || exit 0

case "$kind" in
  bash) usage="Re-issue this command using the placeholder(s) below — decloak.sh resolves them to the real value at execution time and scrubs the value back out of the captured output." ;;
  file) usage="Do NOT write the literal secret to a file. Use the placeholder(s) below (or an environment-variable reference) in the file content instead." ;;
  mcp)  usage="Re-issue this tool call using the placeholder(s) below instead of the raw value." ;;
esac

reason="Prismor cloaking: detected and vaulted ${new_count} raw secret(s) in this ${tool_name} call.

The raw value was NOT executed, written, or sent to the model/API. It is now
stored under ${SECRETS_DIR} and addressable as:
${reported%$'\n'}

${usage}"

jq -n --arg r "$reason" \
  '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$r}}'
