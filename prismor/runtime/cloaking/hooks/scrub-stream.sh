#!/usr/bin/env bash
# Prismor — cloaking output scrubber (stdin filter).
#
# Reads every registered secret from $PRISMOR_SECRETS_DIR and rewrites any
# occurrence of a real value on stdin to its `@@SECRET:name@@` placeholder,
# streaming the result to stdout. Used by decloak.sh to sanitize the combined
# stdout/stderr of *every* Bash command the model runs — so a secret that a
# command reads out of a file (grep, cat, source+echo, an HTTP response body,
# etc.) is masked before Claude Code records the output, even when the model
# never referenced an `@@SECRET@@` placeholder.
#
# Why a separate script instead of an inline `sed` in the wrapped command:
# the real secret values must NOT appear in the command string, or they would
# land in `tool_input.command` (and thus the transcript). This helper reads
# the vault itself at runtime, so only its path — never a secret — is embedded
# in the command Claude Code records.
#
# Stdin:  arbitrary command output.
# Stdout: same output with registered secret values replaced by placeholders.
# On any error (missing vault, no jq/sed) it passes stdin through unchanged:
# a scrub is best-effort defense-in-depth and must never swallow command
# output the agent depends on.
set -uo pipefail

SECRETS_DIR="${PRISMOR_SECRETS_DIR:-${PRISMOR_HOME:-$HOME/.prismor}/secrets}"

# No vault, or no secrets registered → nothing to scrub, pass through.
if [[ ! -d "$SECRETS_DIR" ]]; then
  exec cat
fi

# Line mode (Monitor): each line is an event the model reads as it arrives, so
# it is scrubbed and flushed then, not at EOF. Python holds the vault for the
# whole stream; a bash loop does ~25 lines/s on 3.2 with a few hundred secrets.
# Without python the bash loop at the end still scrubs, just slower.
if [[ "${PRISMOR_CLOAK_LINES:-}" == 1 ]]; then
  _py="$(cat "$SECRETS_DIR/.meta/python" 2>/dev/null)"; [[ -x "$_py" ]] || _py="$(command -v python3)"
  if [[ -n "$_py" ]]; then
    exec "$_py" -I "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/../encoded.py" --lines "$SECRETS_DIR"
  fi
fi

# Whether a raw secret value is distinctive enough to match by substring
# without false positives. Mirrors is_scrubbable_secret() in ../runtime.py:
# eligible if >= 16 chars, or >= 8 chars AND carrying a digit, a symbol, or
# mixed case. A short single-case word is skipped — masking it would corrupt
# ordinary output far more than it protects anything.
_prismor_scrubbable() {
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

# Read stdin (see the end), then replace every registered secret value with its placeholder
# using bash's literal substring substitution (${var//"needle"/repl}).
#
# We deliberately do NOT use sed here. sed treats the value as a regex, so a
# secret containing regex metacharacters ([ ] ( ) { } . * + ? ^ $ |) either
# made sed abort with "unterminated substitute pattern" — dropping the whole
# command's output — or, worse, silently mangled the text. Quoting the needle
# in ${var//"$real"/...} forces a literal match, immune to any byte a secret
# key can contain, and it also spans newlines (sed only scrubs line-by-line).
#
# The `; printf x` / `%x` dance preserves trailing newlines that command
# substitution would otherwise strip.
# decloak.sh passes the session id so each scrub can be counted against it.
# shellcheck source=_ledger.sh
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/_ledger.sh" 2>/dev/null \
  || prismor_cloak_event() { :; }

# Longest value first, like scrub_text() in ../runtime.py: when one secret is a
# prefix of another, replacing the short one first would leave the long one's
# tail in the output.
shopt -s nullglob
LC_COLLATE=C  # glob order must match encoded.py's sorted() for the cache header
# The vault is read while the command starts, so a credential minted for this
# command (../mint.py) may land after it: _refresh reads it again when a
# minted_* entry is there that was not seen.
_load() {
names=() reals=() all_names=""
# No forks per secret: this runs on every Bash command, and with a few hundred
# secrets on a loaded machine `$(cat)` + `$(basename)` alone cost seconds.
for secret_file in "$SECRETS_DIR"/*; do
  [[ -f "$secret_file" ]] || continue
  name="${secret_file##*/}"
  all_names+=" $name"
  real=""
  IFS= read -r -d '' real < "$secret_file" || true
  while [[ "$real" == *$'\n' ]]; do real="${real%$'\n'}"; done  # as $(cat) would
  _prismor_scrubbable "$real" || continue
  names+=("$name") reals+=("$real")
done
order=()
while read -r _ i; do order+=("$i"); done \
  < <(for i in ${reals[@]+"${!reals[@]}"}; do printf '%d %d\n' "${#reals[i]}" "$i"; done | sort -rn)

# Encoded forms (base64, base32, hex, URL, HTML, \u, reversed): otherwise
# `printf %s @@SECRET:X@@ | base64` prints the value in a form the loop above
# misses. encoded.py writes them to a 0600 cache inside the vault; it is
# rebuilt only when the set of names changed or a secret file is newer, so an
# unchanged vault costs no fork. No python3, or a failed rebuild: exact-match
# scrubbing still runs.
cache="$SECRETS_DIR/.meta/encoded"
vnames=() vvals=() needles="" forms_loaded=""
if (( ${#reals[@]} )); then
  stale=0
  if [[ ! -f "$cache" ]]; then
    stale=1
  else
    IFS= read -r header < "$cache" || header=""
    [[ "$header" == "#names2$all_names" ]] || stale=1
    for secret_file in "$SECRETS_DIR"/*; do
      [[ -f "$secret_file" && "$secret_file" -nt "$cache" ]] && { stale=1; break; }
    done
  fi
  if (( stale )); then
    _here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    _py="$(cat "$SECRETS_DIR/.meta/python" 2>/dev/null)"; [[ -x "$_py" ]] || _py=python3
    "$_py" -I "$_here/../encoded.py" "$SECRETS_DIR" >/dev/null 2>&1 || true
  fi
fi
}
# The forms and the needles, read only when _scrub needs them: 262 secrets have
# ~6,800 forms, and this loop alone took 0.6 s on every command.
_load_forms() {
  [[ -z "$forms_loaded" ]] || return 0
  forms_loaded=1
  (( ${#reals[@]} )) || return 0
  if [[ -f "$cache" ]]; then
    {
      IFS= read -r _header
      while IFS=$'\t' read -r name variant; do
        [[ -n "$variant" ]] && vnames+=("$name") vvals+=("$variant")
      done
    } < "$cache"
  fi
  # Needles for the whitespace pass below. One holding whitespace can't match
  # the flattened text, so it is left out (that also keeps one per line).
  # Only the first 1024 characters: macOS grep exits 2 ("out of memory") when
  # any one needle is over 5117 bytes, which drops the search for all of them.
  # A prefix can't miss a full match, and python does the exact replacement.
  needles="$(
    for real in "${reals[@]}" ${vvals[@]+"${vvals[@]}"}; do
      (( ${#real} >= 16 )) && [[ "$real" != *[[:space:]]* ]] && printf '%s\n' "${real:0:1024}"
    done
  )"
}
_load
_refresh() {
  local f
  for f in "$SECRETS_DIR"/minted_*; do
    [[ " $all_names " == *" ${f##*/} "* ]] || { _load; return; }
  done
}

# Scrub $data in place.
# ponytail: one bash substring test per secret, and per encoded form once the
# probe finds one, is slow on bash 3.2 (macOS). If a hit in a big output is too
# slow, have encoded.py do the replacing too.
_scrub() {
  local i real name _here _py
  # `${a[@]+...}`: bash 3.2 under `set -u` calls an empty array unbound.
  for i in ${order[@]+"${order[@]}"}; do
    real="${reals[i]}" name="${names[i]}"
    [[ "$data" == *"$real"* ]] || continue
    data="${data//"$real"/@@SECRET:${name}@@}"
    prismor_cloak_event output redacted "${PRISMOR_CLOAK_SESSION:-}" "$name" "" Bash
  done
  # Encoded and split forms. Python looks for all of them in one pass, and nearly
  # every output ends here. Only its "ran, none there" (10) skips the rest; no
  # python, or an error, means the loop and the checks below.
  (( ${#reals[@]} && ${#data} >= 8 )) || return 0
  if [[ "${PRISMOR_CLOAK_LINES:-}" != 1 ]]; then
    _here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    _py="$(cat "$SECRETS_DIR/.meta/python" 2>/dev/null)"; [[ -x "$_py" ]] || _py=python3
    printf '%s' "$data" | "$_py" -I "$_here/../encoded.py" --probe "$SECRETS_DIR" >/dev/null 2>&1
    [[ "${PIPESTATUS[1]}" == 10 ]] && return 0
  fi
  _load_forms
  for i in ${vvals[@]+"${!vvals[@]}"}; do
    real="${vvals[i]}" name="${vnames[i]}"
    [[ "$data" == *"$real"* ]] || continue
    data="${data//"$real"/@@SECRET:${name}@@}"
    prismor_cloak_event output redacted "${PRISMOR_CLOAK_SESSION:-}" "$name" "" Bash
  done

  # Wrapped or spaced forms: `base64` breaks lines at 76 columns, `xxd -p` at 60,
  # `od -tx1` puts a space between bytes. Remove whitespace and look again; only
  # on a hit does python rewrite the text with whitespace allowed between
  # characters. If that cannot run, withhold the output rather than print it.
  # A final newline alone splits nothing, so it does not cost the two forks.
  [[ -n "$needles" && "${data%$'\n'}" == *[[:space:]]* ]] || return 0
  # One linear pass: `tr` + `grep -F` (Aho-Corasick). Bash 3.2 (macOS) runs
  # ${data//[[:space:]]/} and [[ == *x* ]] in quadratic time: 87 s for 20 KB
  # of output, hours for a big docker log. Needles reach grep through a pipe,
  # never a file or argv. Not `grep -q`: under pipefail its early exit SIGPIPEs
  # `tr` and a hit would read as a miss. LC_ALL=C: in a UTF-8 locale macOS `tr`
  # and `grep` stop at the first invalid byte. Only "both ran, no match" skips
  # python; an error from either counts as a hit.
  local scrubbed
  printf '%s' "$data" | LC_ALL=C tr -d '[:space:]' | LC_ALL=C grep -F -f <(printf '%s\n' "$needles") >/dev/null
  [[ "${PIPESTATUS[1]} ${PIPESTATUS[2]}" == "0 1" ]] && return 0
  _here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  _py="$(cat "$SECRETS_DIR/.meta/python" 2>/dev/null)"; [[ -x "$_py" ]] || _py=python3
  scrubbed="$(printf '%s' "$data" | "$_py" -I "$_here/../encoded.py" --wrapped "$SECRETS_DIR" && printf x)"
  if [[ "$scrubbed" == *x ]]; then
    scrubbed="${scrubbed%x}"
    [[ "$scrubbed" != "$data" ]] || return 0   # a prefix or error hit, nothing to mask
    data="$scrubbed"
    prismor_cloak_event output redacted "${PRISMOR_CLOAK_SESSION:-}" "" "" Bash
  else
    data="[prismor] output withheld: it holds a registered secret split across lines, and the scrubber could not run."$'\n'
  fi
}

# Line mode without python (see the top): the same scrub, one line at a time.
# A value split across lines is not matched in this mode.
if [[ "${PRISMOR_CLOAK_LINES:-}" == 1 ]]; then
  while IFS= read -r data || [[ -n "$data" ]]; do
    data+=$'\n'
    _refresh
    _scrub
    printf '%s' "$data"
  done
  exit 0
fi

# The `; printf x` / `%x` dance preserves trailing newlines that command
# substitution would otherwise strip.
data="$(cat; printf x)"
data="${data%x}"
_refresh
_scrub
printf '%s' "$data"
