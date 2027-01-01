#!/usr/bin/env bash
# Prismor — shared cloaking helpers, sourced by the hook scripts.
#
# Provides:
#   prismor_load_patterns       Populate the global PATTERNS array from the
#                               built-in pattern file plus the user's custom
#                               pattern file (if any).
#   prismor_value_is_cloaked    Return 0 if a value already exists verbatim in
#                               the secrets vault (so legitimately decloaked
#                               values are never re-flagged).
#
# Pure bash, no external deps beyond coreutils. Sourced — does not run on its
# own. Callers must have `set -uo pipefail` already in effect.

# Resolve this file's directory so we can find builtin_patterns.txt regardless
# of the caller's CWD.
_PRISMOR_HOOKS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_PRISMOR_BUILTIN_PATTERNS="$_PRISMOR_HOOKS_DIR/../builtin_patterns.txt"

# Where custom (org-specific) patterns live. Overridable for testing.
prismor_custom_patterns_file() {
  if [[ -n "${PRISMOR_CLOAK_PATTERNS:-}" ]]; then
    printf '%s' "$PRISMOR_CLOAK_PATTERNS"
  else
    printf '%s' "${PRISMOR_HOME:-$HOME/.prismor}/cloak_patterns.txt"
  fi
}

# Patterns pushed by the org's signed policy; written by the Python runtime on
# policy refresh (cloaking/patterns.py: write_org_patterns). Deliberately not
# env-overridable - it only ever comes from a verified policy.
prismor_org_patterns_file() {
  printf '%s' "${PRISMOR_HOME:-$HOME/.prismor}/cloak_patterns.org.txt"
}

prismor_secrets_dir() {
  if [[ -n "${PRISMOR_SECRETS_DIR:-}" ]]; then
    printf '%s' "$PRISMOR_SECRETS_DIR"
  else
    printf '%s' "${PRISMOR_HOME:-$HOME/.prismor}/secrets"
  fi
}

# Populate the global `PATTERNS` array. Built-ins first (most specific),
# then user patterns, then org-pushed patterns appended. Comment (`#`) and blank lines are skipped.
prismor_load_patterns() {
  PATTERNS=()
  local file line
  for file in "$_PRISMOR_BUILTIN_PATTERNS" "$(prismor_custom_patterns_file)" "$(prismor_org_patterns_file)"; do
    [[ -f "$file" ]] || continue
    while IFS= read -r line || [[ -n "$line" ]]; do
      # Strip nothing — patterns may contain leading spaces only if intended;
      # but skip blank and comment lines.
      [[ -z "${line//[[:space:]]/}" ]] && continue
      [[ "${line#"${line%%[![:space:]]*}"}" == \#* ]] && continue
      PATTERNS+=("$line")
    done < "$file"
  done
}

# prismor_value_is_cloaked <value>
# Returns 0 if any file in the secrets vault contains exactly <value>.
# Used so that a value decloak.sh just substituted in (placeholder -> real),
# or any manually-registered secret, is recognized as already-cloaked and is
# NOT treated as a fresh leak.
prismor_value_is_cloaked() {
  local value="$1" dir f
  dir="$(prismor_secrets_dir)"
  [[ -d "$dir" ]] || return 1
  for f in "$dir"/*; do
    [[ -f "$f" ]] || continue
    if [[ "$(<"$f")" == "$value" ]]; then
      return 0
    fi
  done
  return 1
}

# prismor_scrubbable <value>
# Returns 0 if a raw secret value is distinctive enough to match by substring
# without false positives. Mirrors is_scrubbable_secret() in ../runtime.py:
# eligible if >= 16 chars, or >= 8 chars AND carrying a digit, a symbol, or
# mixed case. A short single-case word (e.g. a 4-char value) collides with
# ordinary source/prose and is skipped so it never wrongly blocks a read.
prismor_scrubbable() {
  local v="$1" n=${#1}
  (( n >= 8 )) || return 1
  [[ "$v" =~ ^[A-Za-z][A-Za-z0-9+.-]*://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]] && return 1  # bare origin (#930)
  local path_re='^((~|\.\.?)/[A-Za-z0-9._/ -]*|/(Users|home|root|tmp|var|etc|opt|usr|private|mnt|Volumes|srv|Library|Applications|nix|snap)(/[A-Za-z0-9._ -]*)*|[A-Za-z]:[\\/][A-Za-z0-9._\\/ -]*)$'
  [[ "$v" =~ $path_re ]] && return 1  # filesystem path is config
  local word_re='^((us|eu|ap|sa|ca|me|af|il|mx|cn)(-gov|-iso[a-z]?)?-(north|south|east|west|central|northeast|northwest|southeast|southwest)-[0-9]|(test|live|dev|prod|sandbox|staging|production|development|preview|local)([_-](mode|env|environment))?)$'
  [[ "$v" =~ $word_re ]] && return 1  # cloud region or deployment name is config
  (( n >= 16 )) && return 0
  [[ "$v" == *[[:digit:]]* ]] && return 0
  [[ "$v" == *[![:alnum:]]* ]] && return 0
  [[ "$v" == *[[:lower:]]* && "$v" == *[[:upper:]]* ]] && return 0
  return 1
}

# prismor_drop_chance <text> — <text> without the key shapes that random base64
# spells by chance. AIza and 1//0 have no - or _ in them, so one in ten 4 MB
# screenshots held a "Google key". Only a match with 200 base64 characters
# running straight into it goes: a real key has a quote, = or space before it.
# ponytail: base64 wrapped at 76 columns has shorter runs and is still scanned.
prismor_drop_chance() {
  if [[ ${#1} -gt 200 && ( "$1" == *AIza* || "$1" == *1//0* ) ]] && command -v perl >/dev/null 2>&1; then
    printf '%s' "$1" | LC_ALL=C perl -0777 -pe \
      's{(?:AIza(?<=[A-Za-z0-9+/]{200}AIza)|1//0(?<=[A-Za-z0-9+/]{200}1//0))[A-Za-z0-9_-]{35}}{ }g'
  else
    printf '%s' "$1"
  fi
}

# prismor_find_matches <text>
# Unique pattern matches in <text>, one per line. One grep over every pattern:
# the old per-pattern loop forked grep ~90 times, 25+ s on Git Bash for Windows.
# If grep rejects the combined set (one bad custom pattern) fall back to
# per-pattern runs so the good patterns still work.
prismor_find_matches() {
  local text pat out rc args=()
  text="$(prismor_drop_chance "$1")"
  for pat in "${PATTERNS[@]}"; do args+=(-e "$pat"); done
  out="$(printf '%s' "$text" | LC_ALL=C grep -oE "${args[@]}" 2>/dev/null)"; rc=$?
  # rc>=2: grep rejected the combined set. rc==0: something matched, and one
  # grep returns only non-overlapping matches, so a broad pattern can hide a
  # specific one inside it; rerun per pattern (slow path, only on a hit).
  if (( rc >= 2 )) || [[ -n "$out" ]]; then
    out="$(for pat in "${PATTERNS[@]}"; do printf '%s' "$text" | LC_ALL=C grep -oE -e "$pat" 2>/dev/null || true; done)"
  fi
  printf '%s\n' "$out" | awk 'NF && !seen[$0]++'
}

# prismor_private_keys <text> <callback> — call <callback> with every private key
# in <text>, whole, BEGIN line to END line. grep sees one line at a time, so the
# pattern list alone would take out the first line and leave the rest. Mirrors
# private_key_blocks() in ../patterns.py.
prismor_private_keys() {
  local call="$2" item marker body best k keys=()
  local run=$'^([[:space:]>]|\\\\[nr]|(Proc-Type|DEK-Info|Version|Comment): [^\n]*\n|[A-Za-z0-9+/=]{16,})*' real='[A-Za-z0-9+/=]{40}'
  [[ "$1" == *"PRIVATE KEY"* ]] || return 0
  # awk cuts the text up: bash 3.2 (macOS) takes seconds to do it on 100 KB.
  # \036 ends an item; \035 splits one with no END line, whose end bash finds.
  # ponytail: 16 KB of a key with no END line, more than a 16384-bit RSA key has.
  while IFS= read -r -d $'\036' item; do
    if [[ "$item" == *$'\035'* ]]; then
      marker="${item%%$'\035'*}"; body="${item#*$'\035'}"
      [[ "$body" =~ $run ]]; body="${BASH_REMATCH[0]}"
      body="${body%"${body##*[![:space:]>]}"}"
      item="$marker$body"
    fi
    body="${item#*KEY}"
    [[ "$body" =~ $real ]] || continue
    for k in ${keys[@]+"${keys[@]}"}; do [[ "$k" == "$item" ]] && continue 2; done
    keys+=("$item")
  done < <(printf '%s' "$1" | LC_ALL=C tr -d '\035\036' | LC_ALL=C awk '
    BEGIN { RS = "\036" }
    { s = $0
      while (match(s, /-----BEGIN ([A-Z0-9]+ )*PRIVATE KEY( BLOCK)?-----/)) {
        mark = substr(s, RSTART, RLENGTH); s = substr(s, RSTART + RLENGTH)
        seg = s; if (i = index(s, "-----BEGIN ")) seg = substr(s, 1, i - 1)
        if (match(seg, /-----END [A-Z0-9 ]+-----/)) printf "%s%s\036", mark, substr(seg, 1, RSTART + RLENGTH - 1)
        else printf "%s\035%s\036", mark, substr(seg, 1, 16000)
      } }')
  # Longest first: a cut-off copy handled before the whole key would split it.
  while [[ ${#keys[@]} -gt 0 ]]; do
    best=""
    for k in "${!keys[@]}"; do [[ -z "$best" || ${#keys[k]} -gt ${#keys[best]} ]] && best=$k; done
    "$call" "${keys[best]}" "private key"
    unset "keys[$best]"
  done
  return 0
}

# prismor_replace <text> <value> <new> — <text> with every <value> replaced, set
# in $REPLY. bash 3.2 (macOS) takes seconds for this on 100 KB; awk does not. The
# x keeps newlines at the end. A value too big for the environment falls back.
prismor_replace() {
  REPLY="$(printf '%s' "$1" | LC_ALL=C PRISMOR_V="$2" PRISMOR_N="$3" awk '
    BEGIN { RS = "\036"; v = ENVIRON["PRISMOR_V"]; n = ENVIRON["PRISMOR_N"]; l = length(v) }
    { if (NR > 1) printf "\036"
      s = $0; while (i = index(s, v)) { printf "%s%s", substr(s, 1, i - 1), n; s = substr(s, i + l) }
      printf "%s", s }' 2>/dev/null && printf x)"
  if [[ "$REPLY" == *x ]]; then REPLY="${REPLY%x}"; else REPLY="${1//"$2"/$3}"; fi
}

# prismor_prompt_secrets <text> — values that only the name next to them marks
# as secret (prompt_patterns.txt), one per line. For prompts only. Mirrors
# prompt_secrets() in ../patterns.py.
prismor_prompt_secrets() {
  local pat hit v text
  # A value under one of these names is a hash or an id, not a key.
  local not_a_key='tokenizer|(hash|sha[0-9]+|md5|digest|checksum|commit|[_-]id)([^a-z0-9]|$)'
  local hex='^(sk-)?[a-fA-F0-9]{32,}$' solid='^[A-Za-z0-9]{24,}$' chars='^[A-Za-z0-9_+-][A-Za-z0-9_+/-]{19,}={0,2}$' code='@@|[$<({[]|://' symbol='[!@#%^&*+?]'
  # "my api key:" with the key on the next line, or in a code block below it.
  text="$(printf '%s\n' "$1" | LC_ALL=C tr '\r\t' '  ' | LC_ALL=C awk '
    { sub(/ +$/, "") }
    held && /^ *(```[a-z]*)?$/ { next }
    { if (held) sub(/^ +/, ""); printf "%s%s", (NR > 1 ? (held ? " " : "\n") : ""), $0; held = /:$/ }')"
  while IFS= read -r pat || [[ -n "$pat" ]]; do
    [[ -z "$pat" || "$pat" == \#* ]] && continue
    while IFS= read -r hit; do
      shopt -s nocasematch
      [[ "$hit" =~ $pat ]]; v="${BASH_REMATCH[${#BASH_REMATCH[@]}-1]:-}"
      [[ -z "$v" || "${hit%"$v"}" =~ $not_a_key ]] && v=""
      shopt -u nocasematch
      [[ -n "$v" ]] || continue
      while [[ "$v" == *[.!?:] ]]; do v="${v%?}"; done
      if [[ "$pat" == "(password"* ]]; then
        [[ "$v" =~ $code ]] && continue
        case "$(printf '%s' "$v" | tr 'A-Z' 'a-z')" in password*|passwd*|changeme*|example*|test*|your*|xxx*) continue ;; esac
        [[ "$v" == *[[:alpha:]]* && "$v" == *[0-9]* ]] || continue
        [[ "$v" =~ $symbol ]] || [[ "$v" == *[[:lower:]]* && "$v" == *[[:upper:]]* ]] || continue
      elif ! [[ "$v" =~ $hex || ( "$v" =~ $solid && "$v" == *[[:alpha:]]* && "$v" == *[0-9]*[0-9]*[0-9]*[0-9]*[0-9]* ) ]]; then
        [[ "$v" =~ $chars && "$v" == *[0-9]*[0-9]* && "$v" == *[[:lower:]]* && "$v" == *[[:upper:]]* ]] || continue
      fi
      printf '%s\n' "$v"
    done < <(printf '%s\n' "$text" | LC_ALL=C grep -oiE -e "$pat" 2>/dev/null)
  done < "$_PRISMOR_HOOKS_DIR/../prompt_patterns.txt" | awk 'NF && !seen[$0]++'
}

# prismor_value_lines <value> — the lines of a vaulted value worth searching a
# file for. A stored private key has a BEGIN and an END line that any other key
# or document has too, and a blank line would match every file.
prismor_value_lines() {
  printf '%s\n' "$1" | LC_ALL=C grep -vE '^[[:space:]]*(-----(BEGIN|END) [A-Z0-9 ]+-----|Proc-Type: .*)?[[:space:]]*$' | LC_ALL=C cut -b 1-1024
}

# prismor_sha8 <value> — first 8 hex of sha256. Git Bash has no shasum; try each
# tool, then python. Prints nothing and returns 1 if none works: the caller must
# fail loudly, never name a vault entry from an empty hash.
prismor_sha8() {
  local h=""
  if command -v sha256sum >/dev/null 2>&1; then h="$(printf '%s' "$1" | sha256sum | cut -c1-8)"
  elif command -v shasum >/dev/null 2>&1; then h="$(printf '%s' "$1" | shasum -a 256 | cut -c1-8)"
  elif command -v openssl >/dev/null 2>&1; then h="$(printf '%s' "$1" | openssl dgst -sha256 | sed 's/.*= *//' | cut -c1-8)"
  else
    local py; py="$(command -v python3 || command -v python || command -v py)"
    [[ -n "$py" ]] && h="$(printf '%s' "$1" | "$py" -I -c 'import sys,hashlib;print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest()[:8])' 2>/dev/null)"
  fi
  [[ "$h" =~ ^[0-9a-f]{8}$ ]] || return 1
  printf '%s' "$h"
}

# prismor_benign_match <value> — 0 for look-alikes of a secret that are really
# documentation: a DB URL whose password is a placeholder word or template, or
# too short to be a real credential (under 8 characters once %XX is decoded,
# as with the password p%40x). A registered value is checked before this.
prismor_benign_match() {
  local v="$1" pw dec
  if [[ "$v" =~ ^[A-Za-z][A-Za-z0-9+.-]*://[^:/@[:space:]]*:([^@/[:space:]]*)@ ]]; then
    pw="${BASH_REMATCH[1]}"
    dec="${pw//%[0-9A-Fa-f][0-9A-Fa-f]/x}"
    [[ "${#dec}" -lt 8 ]] && return 0
    pw="$(printf '%s' "$pw" | tr 'A-Z' 'a-z')"
    case "$pw" in
      password|pass|passwd|pwd|secret|changeme|change-me|example|test|admin|root|postgres|123456|xxx*|\**|your*|\<*|\$*|\{*|%*|...) return 0 ;;
    esac
  fi
  return 1
}
