#!/usr/bin/env bash
# Prismor — cloaking PreToolUse hook (Claude Code, Bash matcher).
#
# Two jobs, both aimed at keeping a real secret out of the model's context,
# the JSONL transcript, and any upstream API request:
#
#   1. DECLOAK — substitute each `@@SECRET:name@@` placeholder in the command
#      with the real value from $PRISMOR_SECRETS_DIR/<name> so the command
#      actually works when it runs locally.
#
#   2. SCRUB — wrap the command so its combined stdout/stderr is piped through
#      `scrub-stream.sh`, which masks every registered secret value back to its
#      placeholder before Claude Code records the output. This happens for
#      EVERY Bash command, not only ones that used a placeholder — so a secret
#      a command reads out of a file (`grep KEY .env`, `source .env; echo $KEY`,
#      `cat config`, an HTTP response body, ...) is masked too. That closes the
#      leak path where the raw value enters context without ever passing
#      through an `@@SECRET@@` placeholder.
#
# The scrubber reads the vault itself at runtime, so no secret value is ever
# embedded in the wrapped command string (which Claude Code records verbatim).
#
# Stdin:  Claude Code PreToolUse JSON payload.
# Stdout: JSON with hookSpecificOutput.updatedInput (command rewritten), or
#         permissionDecision=deny (a referenced secret is not registered).
#         Empty stdout = no-op (no secrets registered and no placeholder).
set -uo pipefail

_HOOK_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SECRETS_DIR="${PRISMOR_SECRETS_DIR:-${PRISMOR_HOME:-$HOME/.prismor}/secrets}"
SCRUBBER="$_HOOK_DIR/scrub-stream.sh"
RESOLVER="$_HOOK_DIR/decloak-exec.sh"

# Require jq — hook scripts are shell-only for speed. Fail closed if missing.
if ! command -v jq >/dev/null 2>&1; then
  printf '{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"Prismor cloaking requires jq. Install it: winget install jqlang.jq or scoop install jq (Windows), brew install jq (macOS), apt install jq (Linux)"}}\n'
  exit 0
fi

input="$(cat)"
tool_name="$(printf '%s' "$input" | jq -r '.tool_name // empty')"
[[ "$tool_name" == "Bash" || "$tool_name" == "Monitor" ]] || exit 0

cmd="$(printf '%s' "$input" | jq -r '.tool_input.command // empty')"
[[ -n "$cmd" ]] || exit 0

# ── 1. Decloak: validate every placeholder in the command ────────────────
# Resolution itself happens in decloak-exec.sh, in the child process. Doing it
# here would put the real value into the command string that Claude Code
# records verbatim in ~/.claude/projects/*.jsonl.
# The command without the bodies of quoted-delimiter heredocs that cat, tee or
# Python reads: a doc or an edit script, where a name nobody registered is an
# example. A misread `<<` can only leave such a name as the literal text it is.
outside_docs() {
  printf '%s\n' "$cmd" | awk '
    end != "" { t = $0; if (dash) sub(/^\t+/, "", t); if (t != end) next; end = "" }
    { print }
    match($0, /<<-?[ \t]*[\047"\\][A-Za-z_][A-Za-z0-9_]*/) {
      before = substr($0, 1, RSTART - 1); word = substr($0, RSTART, RLENGTH); after = substr($0, RSTART + RLENGTH)
      if (before !~ /(^|[ \t;&|(\/])(cat|tee|python[0-9.]*)([ \t][^;&|]*)?$/ || after ~ /[|]|<</) next
      dash = (word ~ /^<<-/); sub(/^<<-?[ \t]*[\047"\\]/, "", word); end = word
    }'
}
placeholders="$(printf '%s' "$cmd" | grep -oE '@@SECRET:[a-zA-Z0-9_-]+@@' | sort -u || true)"
literal="" known="" outside=""
if [[ -n "$placeholders" ]]; then
  while IFS= read -r placeholder; do
    [[ -z "$placeholder" ]] && continue
    name="${placeholder#@@SECRET:}"
    name="${name%@@}"
    secret_file="$SECRETS_DIR/$name"
    if [[ ! -f "$secret_file" && ! -f "$SECRETS_DIR/.meta/mint/$name" ]]; then  # no value, no mint recipe
      [[ -n "$outside" ]] || outside="$(outside_docs)"
      if [[ "$outside" != *"$placeholder"* ]]; then
        literal="$literal${literal:+, }$name"
        continue
      fi
      # Fail closed: deny rather than leaving a dangling placeholder that would
      # confuse the downstream command. The escaped form (backslash before the
      # colon) is deliberately NOT matched by the grep above, so it reaches the
      # shell verbatim and is how you write the literal syntax (docs, commit
      # messages, tests) without triggering resolution.
      jq -n --arg reason "Prismor cloaking: secret '$name' not registered. Run: prismor cloak add $name (list registered names: prismor cloak list). To write the literal placeholder syntax instead of resolving it, escape the colon: @@SECRET\:$name@@" \
        '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$reason}}'
      exit 0
    fi
    known="$known${known:+$'\n'}$placeholder"
  done <<< "$placeholders"
  placeholders="$known"
fi

# The LLM proxy's wrapper (proxy_placeholders.py) around one quoted word fills
# its placeholders itself. Filled here, a value would land in the text its inner
# `bash -c` parses. The word must be exactly one: nothing may follow it.
proxy_re="^prismor cloak run -- bash -c '([^']|'\"'\"')*' prismor-proxy\$"
[[ -n "$placeholders" && "$cmd" =~ $proxy_re ]] && placeholders=""

session_id="$(printf '%s' "$input" | jq -r '.session_id // empty' | tr -cd 'A-Za-z0-9._-')"
if [[ -n "$placeholders" ]]; then
  # shellcheck source=_ledger.sh
  source "$_HOOK_DIR/_ledger.sh"
  while IFS= read -r placeholder; do
    name="${placeholder#@@SECRET:}"
    prismor_cloak_event command used "$session_id" "${name%@@}" "" Bash
  done <<< "$placeholders"
fi

# ── 1b. Prismor sandbox ─────────────────────────────────────────────────────
# Claude Code runs PreToolUse hooks in parallel and keeps whichever rewrite
# finishes last, so hook-dispatch cannot also rewrite this call. When
# `prismor sandbox` is on for this project, hook-dispatch records its runner in
# sandbox/active.tsv and this hook does the wrap instead. The runner goes
# INSIDE the scrub wrapper below: placeholders resolve and output is scrubbed
# outside the sandbox, where the vault is readable. The command rides a quoted
# heredoc on fd 3. decloak-exec.sh recognises this exact shape: placeholders
# become variable references and the values reach the runner's environment,
# so neither argv nor the script the inner shell parses holds a secret. Keep
# the shape in step with sandbox.wrap_command. A bare `cd` is left alone.
sandboxed=0
sbx_index="${PRISMOR_HOME:-$HOME/.prismor}/sandbox/active.tsv"
if [[ -n "${CLAUDE_PROJECT_DIR:-}" && -f "$sbx_index" ]]; then
  sbx_runner=""
  while IFS=$'\t' read -r sbx_key sbx_cmd; do
    [[ "$sbx_key" == "$CLAUDE_PROJECT_DIR" ]] && { sbx_runner="$sbx_cmd"; break; }
  done < "$sbx_index"
  pure_cd=""
  case "$cmd" in
    *[\;\&\|\<\>\`\$\(\)\{\}\\\'\"\*\?$'\n']*) ;;
    cd|"cd "*) pure_cd=1 ;;
  esac
  if [[ -n "$sbx_runner" && -z "$pure_cd" ]]; then
    sbx_delim="__PRISMOR_SANDBOX_$(printf '%04x%04x' "$RANDOM" "$RANDOM")__"
    while [[ "$cmd" == *"$sbx_delim"* ]]; do
      sbx_delim="__PRISMOR_SANDBOX_$(printf '%04x%04x' "$RANDOM" "$RANDOM")__"
    done
    cmd="$sbx_runner 3<<'$sbx_delim'"$'\n'"$cmd"$'\n'"$sbx_delim"
    sandboxed=1
  fi
fi

# ── 2. Decide whether to wrap the command for output scrubbing ──────────────
# Scrub whenever there is at least one registered secret to protect, OR a
# placeholder substitution injected a real value into the command. If the
# vault is empty and no substitution happened, stay a no-op (preserves the
# original behavior for users who have not registered any secret).
have_secrets=0
shopt -s nullglob
for _f in "$SECRETS_DIR"/*; do
  [[ -f "$_f" ]] && { have_secrets=1; break; }
done

if [[ "$have_secrets" -eq 0 && -z "$placeholders" ]]; then
  [[ "$sandboxed" -eq 1 ]] || exit 0
  new_input="$(printf '%s' "$input" | jq --arg c "$cmd" '.tool_input | .command = $c')"
  jq -n --argjson ni "$new_input" '{hookSpecificOutput:{hookEventName:"PreToolUse",updatedInput:$ni}}'
  exit 0
fi

# With `prismor cloak install --exec-wrap`, shell-prefix.sh scrubs Bash output
# as the command runs, so the call goes through unchanged: auto mode refuses the
# later calls of a response once one was rewritten. Only once the wrapper has
# proved itself in this Claude Code process (the prefix is ours and it left its
# ack after scrubbing a Bash call), or, for the first calls, when an earlier
# process proved the same setup. Placeholders, the sandbox and Monitor still
# need the rewrite.
#
# The remembered proof: one file per Claude Code version, way of starting it,
# project, Prismor install and content of the settings files. In a hook, AI_AGENT
# is claude-code_<version>_harness; a value inherited from an outer Claude's Bash
# call ends in _agent.
settings_files() {
  local d user="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
  settings=("$user/remote-settings.json" {"$user","$CLAUDE_PROJECT_DIR/.claude"}/settings{,.local}.json)
  for d in "/Library/Application Support/ClaudeCode" /etc/claude-code; do
    settings+=("$d"/managed-settings{.json,.d} "$d"/managed-settings.d/*)
  done
}
proof_path() {
  [[ "${AI_AGENT:-}" =~ ^claude-code_([0-9]+(-[0-9]+)+)_harness$ && -n "${CLAUDE_PROJECT_DIR:-}" ]] || return 1
  local version="${BASH_REMATCH[1]}" start="${CLAUDE_CODE_ENTRYPOINT:-}" key
  settings_files
  # A missing file only leaves its line out; the sums name their files.
  key="$({ printf '%s\n' "$CLAUDE_PROJECT_DIR" "$_HOOK_DIR"; cksum "${settings[@]}" 2>/dev/null || :; } | cksum)" || return 1
  proof="$_ph/cloak-wrap/proof-$version-${start//[^A-Za-z0-9_-]/}-${key%% *}"
}
# Good only while nothing that decides masking changed since it was earned.
proof_current() {
  local f
  [[ -f "$proof" ]] || return 1
  for f in "$_ph/shell-prefix.sh" "$_HOOK_DIR"/{shell-prefix,scrub-stream,decloak}.sh "$_HOOK_DIR/../encoded.py" \
           "${settings[@]}"; do
    [[ "$proof" -nt "$f" ]] || return 1  # also true when there is no such file
  done
}
if [[ "$tool_name" == Bash && -z "$placeholders" && "$sandboxed" -eq 0 ]]; then
  _ph="${PRISMOR_HOME:-$HOME/.prismor}"
  _sid="${CLAUDE_CODE_SESSION_ID:-}"
  _sid="${_sid//[^A-Za-z0-9._-]/}"
  _pid="${CLAUDE_PID:-}"
  _pid="${_pid//[^0-9]/}"
  if [[ "${CLAUDE_CODE_SHELL_PREFIX:-}" == "$_ph/shell-prefix.sh" && -n "$_sid" && -n "$_pid" ]]; then
    _ack="$_ph/cloak-wrap/$_pid-$_sid"
    if [[ -f "$_ack" ]]; then
      # Remember it, once per process, dated when it was earned.
      if [[ ! -s "$_ack" ]] && proof_path; then
        { [[ "$proof" -nt "$_ack" ]] || { : > "$proof" && touch -r "$_ack" "$proof"; }; echo 1 > "$_ack"; } 2>/dev/null
      fi
      exit 0
    fi
    # No Bash call has run here yet. PRISMOR_PREFIX_PID says the prefix started
    # this very hook, so this process uses it and the wrapper works. The
    # remembered proof says Bash calls go the same way in this setup.
    if [[ "${PRISMOR_PREFIX_PID:-}" == "$$" ]] && proof_path && proof_current; then
      # Trusted a minute or two ago and still no ack: Bash calls do not reach
      # the wrapper after all. Drop the proof for every process.
      if [[ -n "$(find "$_ack.tried" -mmin +1 2>/dev/null)" ]]; then
        rm -f "$proof"
      elif [[ -f "$_ack.tried" ]] || { : > "$_ack.tried"; } 2>/dev/null; then
        exit 0
      fi
    fi
  fi
fi

# Quote one word for the wrapper. Only ever call it as $(q ...): the locale
# change stays in that subshell. Under a UTF-8 locale, macOS bash 3.2's
# printf %q writes a multibyte character's lead byte raw and the rest as
# octal (`—` -> raw 0xE2 then \200\224). jq then turns the lone byte into
# U+FFFD, which mangles the command and stops unwrap_decloak from matching, so
# prismor-vault-access judged the wrapper's vault path. In the C locale every
# non-ASCII byte is octal-escaped and the word round-trips exactly.
q() { LC_ALL=C; printf '%q' "$1"; }

# Wrap: run the command in a brace group, merge stderr into stdout, pipe
# through the scrubber, and re-raise the command's own exit status (not sed's)
# so callers that branch on exit codes still behave correctly. Only the
# scrubber path, the resolver path and the secrets-dir path are embedded —
# never a secret value, in either branch.
if [[ -n "$placeholders" ]]; then
  # Placeholders present: hand the command over unresolved and let the child
  # resolve it, so the recorded string holds placeholders and not secrets.
  runner="PRISMOR_SECRETS_DIR=$(q "$SECRETS_DIR") PRISMOR_CLOAK_CMD=$(q "$cmd") bash $(q "$RESOLVER")"
else
  # The command text rides in ONE %q-quoted word and runs through `eval`, so
  # nothing in it is parsed as the wrapper's own syntax: `true\n}\ncat f` used
  # to close a `{ $cmd }` group and run outside the scrub pipe. eval keeps the
  # tool shell's functions and aliases (a `bash -c` would lose them). The
  # appended newline absorbs a trailing backslash continuation; a comment-only
  # command evals to status 0; eval returns the command's own status.
  runner="{ __prismor_cmd=$(q "$cmd"); eval \"\$__prismor_cmd\"\$'\\n'; }"
fi
# Monitor hands each output line to the model as it arrives, so its scrub
# works line by line; the default slurps to EOF to catch multi-line values.
lines=""
[[ "$tool_name" == "Monitor" ]] && lines=" PRISMOR_CLOAK_LINES=1"
wrapped="$runner 2>&1 | PRISMOR_SECRETS_DIR=$(q "$SECRETS_DIR") PRISMOR_CLOAK_SESSION=$(q "$session_id")$lines $(q "$SCRUBBER"); exit \${PIPESTATUS[0]}"

new_input="$(printf '%s' "$input" | jq --arg c "$wrapped" '.tool_input | .command = $c')"
jq -n --argjson ni "$new_input" --arg names "$literal" \
  '{hookSpecificOutput:({hookEventName:"PreToolUse",updatedInput:$ni} + if $names == "" then {} else
    {additionalContext:("Prismor cloaking: no secret is registered as " + $names + ", so that placeholder stayed as written in the heredoc. If you meant a real secret, register it with prismor cloak add.")} end)}'
