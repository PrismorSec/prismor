#!/usr/bin/env bash
# Prismor — decloak resolver, run as the CHILD of a wrapped Bash tool call.
#
# Why this exists: the PreToolUse hook has to hand Claude Code a runnable
# command, and Claude Code records the command it is handed verbatim in the
# session transcript on disk. Substituting the real secret into that string
# therefore wrote the raw value into ~/.claude/projects/*.jsonl — the exact
# leak the cloaking layer exists to prevent (the value never reached the
# model, but it did reach the disk).
#
# So the hook now hands over the command with its placeholders INTACT, and
# this script does the substitution here, inside the child process, where
# nothing is recorded.
#
# In:  $PRISMOR_CLOAK_CMD   the command text, placeholders unresolved
#      $PRISMOR_SECRETS_DIR the vault
# Out: the command's own stdout/stderr and exit status.
set -uo pipefail

SECRETS_DIR="${PRISMOR_SECRETS_DIR:-${PRISMOR_HOME:-$HOME/.prismor}/secrets}"
cmd="${PRISMOR_CLOAK_CMD:-}"
[[ -n "$cmd" ]] || exit 0

# Secrets shared with only some agents (Vault page, secrets_store.set_agents):
# .meta/agents/<name> lists them, one per line. The caller is the agent kind
# from its env marker (same list as agent_env.caller_agents) or its
# PRISMOR_AGENT_ID. Not on the list, or unknown: refuse the whole command.
if [[ -d "$SECRETS_DIR/.meta/agents" && "$cmd" == *"@@SECRET:"* ]]; then
  _kind=""
  if [[ -n "${CLAUDECODE:-}" ]]; then _kind=claude
  elif [[ -n "${CODEX_THREAD_ID:-}${CODEX_SANDBOX:-}" ]]; then _kind=codex
  elif [[ -n "${CURSOR_AGENT:-}" ]]; then _kind=cursor
  elif [[ -n "${GEMINI_CLI:-}" ]]; then _kind=gemini
  elif [[ -n "${OPENCODE:-}" ]]; then _kind=opencode
  fi
  _rest="$cmd"
  while [[ "$_rest" =~ @@SECRET:([a-zA-Z0-9_-]+)@@ ]]; do
    _n="${BASH_REMATCH[1]}"; _rest="${_rest#*"${BASH_REMATCH[0]}"}"
    _acl="$SECRETS_DIR/.meta/agents/$_n"
    [[ -f "$_acl" ]] || continue
    if ! { [[ -n "$_kind" ]] && grep -qxF -- "$_kind" "$_acl"; } &&
       ! { [[ -n "${PRISMOR_AGENT_ID:-}" ]] && grep -qxF -- "$PRISMOR_AGENT_ID" "$_acl"; }; then
      echo "prismor cloak refused: secret '$_n' is not shared with ${_kind:-${PRISMOR_AGENT_ID:-this agent}} (Vault in the Prismor dashboard)" >&2
      exit 126
    fi
  done
fi

# Secrets bound to hosts (bindings.py) resolve only into a curl/wget/http/xh
# call to those hosts. Every shell path resolves here (Claude Code hook, MCP
# mirror, ACP proxy, Hermes), so this is the one gate. The interpreter is the
# one Prismor recorded when the binding was saved, inside the vault: a
# `python3` an agent planted on PATH could otherwise just exit 0. Anything
# missing fails closed.
if [[ -f "$SECRETS_DIR/.meta/hosts.json" && "$cmd" == *"@@SECRET:"* ]]; then
  _here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  _chk="$_here/bindings.py"; [[ -f "$_chk" ]] || _chk="$_here/../bindings.py"
  _py="$(cat "$SECRETS_DIR/.meta/python" 2>/dev/null)"
  if [[ ! -f "$_chk" || ! -x "$_py" ]]; then
    echo "prismor cloak refused: secrets are bound to hosts, but the binding check can't run (reinstall with prismor cloak install)" >&2
    exit 126
  fi
  PRISMOR_CLOAK_CMD="$cmd" "$_py" -I "$_chk" "$SECRETS_DIR" || exit 126
  # A `curl` function exported into the environment would run instead of curl.
  unset -f curl wget http https xh xhs 2>/dev/null
fi

# The secret value never enters the text that `eval` parses (#457). Each
# placeholder becomes a reference to a shell variable, written in the form
# that expands to exactly the value in the quoting context it sits in:
#   unquoted "${V}"   "double" ${V}   'single' '"${V}"'   $'ansi' '"${V}"$'
#   heredoc body ${V}   quoted heredoc: rewritten as an unquoted one whose
#   literal `\ $ backtick` are escaped, so the body still reads verbatim.
# There is no path that inlines a raw value into what `eval` parses, so a
# misread can only mis-expand a reference, never execute a secret's content.
# A heredoc body is data, though: a program that runs it as a script (`bash
# <<'EOF'`) gets the value as text. The Prismor sandbox's runner is that case,
# and is handled apart (below). A `#` comment is copied
# through untouched: a `<<` inside one must not start a heredoc.
# Placeholder grammar matches decloak.sh; an escaped colon is not matched, so
# the literal syntax can still be written.
# ponytail: a quote scanner, not a bash parser. Misreads (e.g. `<<` inside
# $((...))) can only mis-expand a reference, never execute a secret's content.
# Cost is linear in size but quadratic in quote count (~0.2s at 1k
# quotes); placeholder commands are small, so a real tokenizer can wait.

# Load secret $1 (once) into a NON-exported variable and set $var to its name;
# the escaping keeps names injective (`_` -> `__`, `-` -> `_D`). Not exported:
# only the words that reference it see the value, not every child process
# (`curl ... && npm i x` must not hand the token to a postinstall script). A
# value a caller passed in the environment (mirror.py) is un-exported too.
# Hermes vaults auto_* names under auto_vault/. decloak.sh already denied on a
# missing secret; if it vanished since, fail so the placeholder stays as-is
# rather than running with an empty credential silently substituted in.
load() {
  var="${1//_/__}"
  var="_PRISMOR_SECRET_${var//-/_D}"
  [[ " $loaded " == *" $var "* ]] && return 0
  if [[ -n "${!var+x}" ]]; then export -n "$var"; loaded+=" $var"; return 0; fi
  local f="$SECRETS_DIR/$1"
  [[ -f "$f" ]] || f="$SECRETS_DIR/auto_vault/$1"
  [[ -f "$f" ]] || return 1
  printf -v "$var" '%s' "$(cat "$f")"
  loaded+=" $var"
}
loaded=""

# Minted credentials (../mint.py): a placeholder with a recipe gets a fresh
# credential for this command alone. Here, not in the hook: the checks above
# have passed and nothing can refuse the command any more. The values land in
# vault entries of their own (so the output scrubber masks them) and only the
# entry names come back. No credential, no run.
mint_ids="" mint_names=()
if [[ -d "$SECRETS_DIR/.meta/mint" && "$cmd" == *"@@SECRET:"* ]]; then
  _rest="$cmd"
  while [[ "$_rest" =~ @@SECRET:([a-zA-Z0-9_-]+)@@ ]]; do
    _n="${BASH_REMATCH[1]}"; _rest="${_rest#*"${BASH_REMATCH[0]}"}"
    [[ -f "$SECRETS_DIR/.meta/mint/$_n" ]] && mint_names+=("$_n")
  done
fi
if (( ${#mint_names[@]} )); then
  _py="" _mint=""
  { IFS= read -r _py; IFS= read -r _mint; } 2>/dev/null < "$SECRETS_DIR/.meta/mint-run"
  if [[ ! -x "$_py" || ! -f "$_mint" ]]; then
    echo "prismor cloak refused: no credential could be minted, Prismor has moved since it was set up (add the secret again with --from-ref)" >&2
    exit 126
  fi
  # A timeout signals the whole process group. The mint ignores it and finishes:
  # a credential the provider made but nobody recorded could not be revoked.
  # PIPE: the same timeout kills the scrubber reading this output, and bash
  # reports the killed command into that pipe before it gets to the revoke.
  _stopped=""
  trap '_stopped=1' HUP INT TERM PIPE
  _issued="$(trap '' HUP INT TERM; exec "$_py" -I "$_mint" issue "$SECRETS_DIR" "${mint_names[@]}" </dev/null)" || exit 126
  while read -r _n _entry; do
    if [[ "$_n" == id ]] && [[ "$_entry" != minted_* ]]; then mint_ids+=" $_entry"; continue; fi
    var="${_n//_/__}"; var="_PRISMOR_SECRET_${var//-/_D}"
    printf -v "$var" '%s' "$(cat "$SECRETS_DIR/$_entry")"
    export -n "${var?}"
    [[ -n "${!var}" ]] || { echo "prismor cloak refused: the minted credential is missing" >&2; exit 126; }
    loaded+=" $var"
  done <<<"$_issued"
fi

# Placeholder line of a heredoc body. $2=1: the heredoc was quoted, so the
# literal text is escaped for the unquoted heredoc it is rewritten into.
# Appends to $out directly: a $(...) subshell would lose what load() sets.
hd_line() {
  local line="$1" esc="$2" lit m
  while [[ "$line" =~ $ph_re ]]; do
    m="${BASH_REMATCH[0]}"
    lit="${line%%"$m"*}"; line="${line#*"$m"}"
    [[ "$esc" == 1 ]] && lit="$(hd_esc "$lit")"
    if load "${BASH_REMATCH[1]}"; then out+="$lit\${$var}"; else out+="$lit$m"; fi
  done
  [[ "$esc" == 1 ]] && line="$(hd_esc "$line")"
  out+="$line"$'\n'
}
hd_esc() { local s="${1//\\/\\\\}"; s="${s//\$/\\\$}"; printf '%s' "${s//\`/\\\`}"; }

# Byte indexing: O(1) substrings instead of O(n) multibyte walks. Restored
# before eval so the command runs in the caller's locale.
had_lc="${LC_ALL+x}" saved_lc="${LC_ALL-}"
export LC_ALL=C

ph_re='@@SECRET:([a-zA-Z0-9_-]+)@@'
hd_re='^(-?)[[:space:]]*([^[:space:];|&<>()]+)'

# Prismor sandbox: `<runner> 3<<'__PRISMOR_SANDBOX_<hex>__'\n<cmd>\n<delim>`
# (sandbox.wrap_command, decloak.sh). The runner's inner shell PARSES the body
# as a script, so the generic quoted-heredoc rewrite below would paste each
# value into shell source: a quote breaks the command and `$(...)` runs. So
# the body gets the same placeholder-to-reference pass as a command, the
# outer heredoc stays quoted, and the values ride the runner's environment.
# A prelude un-exports them in the inner shell (`export -n` is bash-only;
# $SHELL may be zsh/sh/dash/ksh), so its children don't inherit them.
# ponytail: the inner shell's own /proc/<pid>/environ (Linux) and `ps eww`
# (macOS) still show the value to the same user, and whatever its startup
# files (~/.zshenv, $BASH_ENV) spawn before the prelude inherits it. Before
# this, Linux put it in the inner shell's argv.
sbx_head="" sbx_delim="" src="$cmd"
# Same shape as sandbox.runner / unwrap_command: one python word, one workspace word.
sbx_w="('[^']*'|[^[:space:]'])+"
sbx_re="^(${sbx_w} -m prismor\\.runtime\\.immunity_cli sandbox --workspace ${sbx_w} run) 3<<'(__PRISMOR_SANDBOX_[0-9a-f]{8}__)'"$'\n'
if [[ "$cmd" =~ $sbx_re && "${BASH_REMATCH[1]}" != *"@@SECRET:"* ]]; then
  body="${cmd:${#BASH_REMATCH[0]}}" d="${BASH_REMATCH[4]}"
  if [[ "$body" == *$'\n'"$d" ]]; then
    body="${body%$'\n'"$d"}"
    if [[ "$body" != *"$d"* ]]; then sbx_head="${BASH_REMATCH[1]}" sbx_delim="$d" src="$body"; fi
  fi
fi

out="" rest="$src" q="" hd="" hd_quoted="" hd_strip=""
while [[ -n "$rest" ]]; do
  # Copy the run of bytes that cannot change state, then handle one that can.
  case "$q" in
    "'") stop="[@']" ;;
    "\$'"|'"') stop="[@\\\\\"']" ;;
    *) stop="[@\\\\'\"<#"$'\n'"]" ;;
  esac
  pre="${rest%%$stop*}"
  out+="$pre"
  rest="${rest:${#pre}}"
  [[ -n "$rest" ]] || break
  c="${rest:0:1}"

  if [[ "$c" == "@" && "${rest:0:300}" =~ ^$ph_re ]]; then
    m="${BASH_REMATCH[0]}"
    if load "${BASH_REMATCH[1]}"; then
      case "$q" in
        "'")   out+="'\"\${$var}\"'" ;;
        "\$'") out+="'\"\${$var}\"\$'" ;;
        '"')   out+="\${$var}" ;;
        *)     out+="\"\${$var}\"" ;;
      esac
    else
      out+="$m"
    fi
    rest="${rest:${#m}}"
    continue
  fi

  case "$q" in
    "'") [[ "$c" == "'" ]] && q="" ;;
    "\$'"|'"')
      if [[ "$c" == "\\" ]]; then out+="${rest:0:2}"; rest="${rest:2}"; continue; fi
      [[ "$c" == "${q: -1}" ]] && q="" ;;
    *)
      case "$c" in
        "\\") out+="${rest:0:2}"; rest="${rest:2}"; continue ;;
        "'") if [[ "${out: -1}" == "\$" ]]; then q="\$'"; else q="'"; fi ;;
        '"') q='"' ;;
        "#")
          # A comment runs to the newline; nothing in it is code.
          if [[ -z "$out" || "${out: -1}" == [[:space:]\;\&\|\(\)] ]]; then
            pre="${rest%%$'\n'*}"; out+="$pre"; rest="${rest:${#pre}}"; continue
          fi ;;
        "<")
          if [[ "${rest:0:2}" == "<<" && "${rest:2:1}" != "<" && "${rest:2:300}" =~ $hd_re ]]; then
            m="${BASH_REMATCH[0]}" hd_strip="${BASH_REMATCH[1]}" hd="${BASH_REMATCH[2]}" hd_quoted=""
            if [[ "$hd" == *[\'\"\\]* ]]; then
              hd_quoted=1; hd="${hd//[\'\"\\]/}"
              # Unsure how bash reads this delimiter: don't treat it as a
              # heredoc at all (placeholders become plain references).
              if [[ ! "$hd" =~ ^[A-Za-z0-9_.-]+$ ]]; then hd=""; out+="<<"; rest="${rest:2}"; continue; fi
              # Rewrite as unquoted; hd_line escapes the body to match.
              out+="<<$hd_strip$hd"; rest="${rest:$((2 + ${#m}))}"; continue
            fi
            out+="<<"; rest="${rest:2}"; continue
          fi ;;
        $'\n')
          if [[ -n "$hd" ]]; then
            out+="$c"; rest="${rest:1}"
            # Heredoc body, line by line, up to and including the delimiter.
            # `read` over a here-string: slicing $rest per line is quadratic.
            used=0
            while IFS= read -r line; do
              used=$((used + ${#line} + 1))
              cmp="$line"; [[ -n "$hd_strip" ]] && cmp="${cmp#"${cmp%%[!$'\t']*}"}"
              if [[ "$cmp" == "$hd" ]]; then out+="$line"$'\n'; break; fi
              if [[ -n "$hd_quoted" ]]; then
                hd_line "$line" 1
              elif [[ "$line" =~ $ph_re ]]; then
                hd_line "$line" 0
              else
                out+="$line"$'\n'
              fi
            done <<<"$rest"
            rest="${rest:used}"
            hd=""
            continue
          fi ;;
      esac ;;
  esac
  out+="$c"
  rest="${rest:1}"
done

if [[ -n "$sbx_delim" ]]; then
  pre=""
  for v in $loaded; do
    pre+="__prismor_t=\$$v; unset $v; $v=\$__prismor_t; "
    export "$v"
  done
  [[ -n "$pre" ]] && pre+="unset __prismor_t"$'\n'
  out="$sbx_head 3<<'$sbx_delim'"$'\n'"$pre$out"$'\n'"$sbx_delim"
fi

if [[ -n "$had_lc" ]]; then export LC_ALL="$saved_lc"; else unset LC_ALL; fi

if [[ -z "$mint_ids" ]]; then
  eval "$out"
  exit
fi
# A subshell, so `exit` or `exec` in the command still comes back here to end
# the credential. A signal kills the command, not this shell; after a SIGKILL
# the credential dies at its own expiry.
status=143
if [[ -z "$_stopped" ]]; then
  ( eval "$out" )
  status=$?
fi
# shellcheck disable=SC2086
( trap '' HUP INT TERM; exec "$_py" -I "$_mint" revoke "$SECRETS_DIR" $mint_ids </dev/null )
exit "$status"
