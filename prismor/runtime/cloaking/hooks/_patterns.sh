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
