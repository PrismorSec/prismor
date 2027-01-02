"""Tier 3 — Session-Based Learning for Prismor.

Mines historical session data to propose new detection rules, track false
positives, and detect evasion attempts where structurally similar commands
bypass existing rules.

Usage:
    prismor learn                 # propose new rules from session history
    prismor learn --apply ID      # accept a candidate rule into project policy
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from prismor.runtime import provenance
from prismor.runtime.store import get_db_path, initialize_database
from prismor.runtime.tui_format import safe_text


# ── Schema migration ───────────────────────────────────────────────────────

_LEARNING_DDL = """
CREATE TABLE IF NOT EXISTS dismissals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    evidence TEXT,
    dismissed_at TEXT NOT NULL,
    reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_dismissals_rule ON dismissals(rule_id);

CREATE TABLE IF NOT EXISTS candidate_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    proposed_at TEXT NOT NULL,
    status TEXT DEFAULT 'pending',
    rule_json TEXT NOT NULL,
    source TEXT,
    confidence REAL DEFAULT 0.5,
    support_count INTEGER DEFAULT 1,
    sample_evidence TEXT
);

CREATE TABLE IF NOT EXISTS evasion_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    blocked_rule_id TEXT NOT NULL,
    blocked_command TEXT,
    evading_command TEXT,
    similarity_score REAL,
    detected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evasion_session ON evasion_attempts(session_id);

CREATE TABLE IF NOT EXISTS staged_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    category TEXT NOT NULL,
    created_path TEXT,
    created_origin TEXT,
    created_evidence TEXT,
    executing_command TEXT,
    detected_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_staged_session ON staged_executions(session_id);

-- Human verdicts from the org console on events this device sent, keyed by
-- the event id the runtime minted (findings.enrichment_json.eventId). Unlike
-- dismissals these are decisions a person made, so they outrank them.
CREATE TABLE IF NOT EXISTS console_labels (
    event_id TEXT PRIMARY KEY,
    rule_id TEXT,
    tool_name TEXT,
    label TEXT NOT NULL,
    labeled_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_console_labels_rule ON console_labels(rule_id);
"""


def initialize_learning_tables(connection: sqlite3.Connection) -> None:
    """Add learning tables to an existing prismor.db connection."""
    connection.executescript(_LEARNING_DDL)


# ── Command normalization ──────────────────────────────────────────────────

# Patterns for shell substitution forms
_SUBST_BACKTICK = re.compile(r"`[^`]*`")
_SUBST_DOLLAR = re.compile(r"\$\([^)]*\)")
_SUBST_BRACE = re.compile(r"\$\{[^}]*\}")
_WHITESPACE = re.compile(r"\s+")
_SHELL_SPLIT = re.compile(r"\s*(?:;|&&|\|\||[|])\s*")


def normalize_command_structure(command: str) -> str:
    """Normalize a shell command for structural comparison.

    Strips quoting, replaces substitutions with a placeholder, collapses
    whitespace, and sorts arguments within each pipeline stage.
    """
    s = command.strip()

    # Replace all substitution forms with a placeholder
    s = _SUBST_BACKTICK.sub("__SUBST__", s)
    s = _SUBST_DOLLAR.sub("__SUBST__", s)
    s = _SUBST_BRACE.sub("__SUBST__", s)

    # Strip quotes
    s = s.replace('"', "").replace("'", "")

    # Collapse whitespace
    s = _WHITESPACE.sub(" ", s).strip()

    # Tokenize on shell metacharacters and normalize each segment
    segments = _SHELL_SPLIT.split(s)
    normalized_segments = []
    for seg in segments:
        seg = seg.strip()
        if not seg:
            continue
        parts = seg.split()
        if not parts:
            continue
        # Keep the base command first, sort remaining args
        base = parts[0]
        args = sorted(parts[1:])
        normalized_segments.append(" ".join([base] + args))

    return " | ".join(normalized_segments)


def _tokenize(normalized: str) -> set:
    """Split a normalized command into a set of tokens."""
    return set(normalized.split())


def command_structural_similarity(cmd_a: str, cmd_b: str) -> float:
    """Compute Jaccard similarity between two commands after normalization.

    Returns a float between 0.0 (completely different) and 1.0 (identical).
    """
    norm_a = normalize_command_structure(cmd_a)
    norm_b = normalize_command_structure(cmd_b)

    tokens_a = _tokenize(norm_a)
    tokens_b = _tokenize(norm_b)

    if not tokens_a and not tokens_b:
        return 1.0
    if not tokens_a or not tokens_b:
        return 0.0

    intersection = tokens_a & tokens_b
    union = tokens_a | tokens_b
    return len(intersection) / len(union)


def _base_command(command: str) -> str:
    """Extract the first command name from a shell string."""
    normalized = normalize_command_structure(command)
    first_segment = normalized.split(" | ")[0] if " | " in normalized else normalized
    parts = first_segment.split()
    return parts[0] if parts else ""


def _drops_only(command: str, blocked: str) -> bool:
    """True when ``command`` is ``blocked`` with some segments removed."""
    segs = set(normalize_command_structure(command).split(" | "))
    return bool(segs) and segs < set(normalize_command_structure(blocked).split(" | "))


# ── Dismissal tracking ─────────────────────────────────────────────────────

def record_dismissal(
    workspace: Path,
    session_id: str,
    rule_id: str,
    evidence: str,
    reason: str,
) -> None:
    """Record that a finding was dismissed or allowlisted."""
    from prismor.runtime.store import _recloak_event
    evidence = _recloak_event({"evidence": evidence or ""})["evidence"]
    db_path = initialize_database(workspace)
    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        conn.execute(
            "INSERT INTO dismissals (session_id, rule_id, evidence, dismissed_at, reason) VALUES (?, ?, ?, ?, ?)",
            (session_id, rule_id, evidence[:4000],
             datetime.now(timezone.utc).isoformat(), reason),
        )
        conn.commit()
    finally:
        conn.close()


# ── Evasion detection ──────────────────────────────────────────────────────

_EVASION_THRESHOLD = 0.6

# Rules that decide from session state (earlier calls, tags, files written
# before) rather than from a pattern in the blocked command's own text. A
# command blocked by one of these says nothing about the command's shape, so a
# similar later command is not evading anything (#595). Matched as a whole id
# or as the prefix of a finding id (`staged-exec-0`, `tag-rule:x-12`).
_STATEFUL_RULES = (
    "staged-execution", "staged-exec", "evasion-detection", "evasion",
    "tag-rule", "tool-contract", "tool-category-crossover", "cross-agent-flow",
    "taint-escalation", "memory-self-reinforcement", "scoped-agent",
    "agent-tool-deny", "agent-disabled", "identity-unverified", "org-policy-missing", "iam",
)

def _is_stateful_rule(rule_id: str) -> bool:
    return any(
        rule_id == name or rule_id.startswith(name + "-") or rule_id.startswith(name + ":")
        for name in _STATEFUL_RULES
    )


def _was_block(enrichment_json: Optional[str]) -> bool:
    if not enrichment_json:
        return True  # older rows say nothing either way; keep detecting
    try:
        meta = json.loads(enrichment_json) or {}
    except (ValueError, TypeError):
        return True
    if meta.get("contextInert"):
        return False  # matched quoted text; the call ran
    return meta.get("action") == "block" and meta.get("mode") != "observe"


def _blocking_rule_id(finding_id: str, enrichment_json: Optional[str]) -> str:
    """The rule behind a stored finding: ``enrichment_json.ruleId``, else the
    finding id with its session prefix stripped (older rows)."""
    try:
        rule_id = (json.loads(enrichment_json or "{}") or {}).get("ruleId")
    except (ValueError, TypeError, AttributeError):
        rule_id = None
    if rule_id:
        return str(rule_id)
    return str(finding_id or "").split(":", 1)[-1]



def detect_evasion(
    workspace: Path,
    session_id: str,
    event: Dict[str, Any],
    current_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Check if a passing shell command is structurally similar to a recently blocked one.

    Only runs when the event has no findings (it passed policy checks).
    Returns a list of HIGH-severity findings if evasion is detected.
    """
    if current_findings:
        return []

    command = event.get("command", "")
    if not command:
        return []

    base = _base_command(command)
    if not base:
        return []

    db_path = get_db_path(workspace)
    if not db_path.exists():
        return []

    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)

        # Findings record the ordinal index of the event that triggered them
        # (event_index = position in the session's event list). Map each
        # finding back to its specific command rather than cross-joining the
        # whole session — otherwise every command in a session that has *any*
        # finding (including the current, passing one, which is snapshotted
        # into `events` before this runs) self-matches at 100%.
        finding_rows = conn.execute(
            """
            SELECT event_index, finding_id, title, category, enrichment_json
            FROM findings
            WHERE session_id = ? AND event_index IS NOT NULL
            """,
            (session_id,),
        ).fetchall()
        if not finding_rows:
            return []

        # Ordered command texts for this session; list index == event_index.
        ordered_cmds = [
            row[0]
            for row in conn.execute(
                "SELECT command_text FROM events WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            ).fetchall()
        ]

        evasion_findings = []
        seen_blocked: set = set()
        for event_index, finding_id, title, category, enrichment_json in finding_rows:
            if event_index is None or event_index < 0 or event_index >= len(ordered_cmds):
                continue
            # Only a block that came from the command's own text can be evaded
            # by rewording it. Session-state rules (staged-execution, tag
            # rules, ...) fire on what happened before, not on the shape.
            if _is_stateful_rule(_blocking_rule_id(finding_id, enrichment_json)):
                continue
            # Only a call that was actually stopped can be evaded. A warning
            # (observe mode, a warn rule) or a flag on a command's OUTPUT left
            # nothing to get around, and seeding from those made `prismor query`
            # an "evasion" of a `prismor status` whose output had been flagged.
            # A real block is always re-saved with action=block, mode=enforce;
            # a block-rule that only observed keeps mode=observe.
            if not _was_block(enrichment_json):
                continue
            blocked_cmd = ordered_cmds[event_index]
            if not blocked_cmd:
                continue
            # The same command again (modulo whitespace) is a retry, not an
            # evasion: it just passed policy on its own, so whatever blocked it
            # before was not its text. Also stops the current command, already
            # snapshotted into `events`, from matching itself.
            if _WHITESPACE.sub(" ", blocked_cmd.strip()) == _WHITESPACE.sub(" ", command.strip()):
                continue
            if blocked_cmd in seen_blocked:
                continue
            seen_blocked.add(blocked_cmd)

            # Must share the same base command
            if _base_command(blocked_cmd) != base:
                continue

            # Every segment of this command already appeared in the blocked
            # one: the agent dropped the part that was blocked and kept the
            # rest (`mkdir -p x && chmod -R 777 x && ls` -> `mkdir -p x && ls`).
            # That is compliance, not evasion. A real evasion brings a segment
            # the blocked command did not have (`mkdir -p -m 777 x`), so it
            # still reaches the similarity check.
            if _drops_only(command, blocked_cmd):
                continue

            similarity = command_structural_similarity(command, blocked_cmd)
            if similarity >= _EVASION_THRESHOLD:
                # Record the evasion attempt
                conn.execute(
                    """
                    INSERT INTO evasion_attempts
                        (session_id, blocked_rule_id, blocked_command, evading_command, similarity_score, detected_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (session_id, finding_id, blocked_cmd[:4000], command[:4000],
                     similarity, datetime.now(timezone.utc).isoformat()),
                )
                conn.commit()

                evasion_findings.append({
                    "id": f"{session_id}:evasion-{len(evasion_findings)}",
                    "severity": "HIGH",
                    "category": category or "evasion",
                    "title": f"Possible evasion of: {title}",
                    "evidence": f"Command '{command[:200]}' is {similarity:.0%} similar to blocked '{blocked_cmd[:200]}'",
                    "ruleId": "evasion-detection",
                    "action": "block",
                })
                break  # One match is enough

        return evasion_findings
    finally:
        conn.close()


# ── Staged-execution detection (write/fetch-then-execute correlation) ────────
#
# Correlate downloads with later execution, including across tool calls. Local
# writes only warrant an execution warning when artifact provenance records
# untrusted content. File transfers retain their separate write-then-exfil check.

# A path token: double-quoted, single-quoted, or a bare run of non-delimiter chars.
_PATH_TOK = r"""(?:"[^"]+"|'[^']+'|[^\s;&|<>]+)"""

# CREATED-path extractors (scanned against prior events + earlier segments).
_RE_REDIRECT = re.compile(r"(?<![0-9&])>>?\s*(" + _PATH_TOK + r")")
_RE_TEE = re.compile(r"\btee\b\s+(?:-a\s+)?(" + _PATH_TOK + r")")

# EXECUTED-path extractors (scanned against the current command).
_INTERP = r"(?:bash|sh|zsh|ksh|dash|python3?|node|nodejs|ruby|perl|php|deno|bun)"
_RE_INTERP_EXEC = re.compile(r"\b" + _INTERP + r"\b((?:\s+-{1,2}[^\s]+)*)\s+(" + _PATH_TOK + r")")
# Command position only: `gh repo create --source .` is a flag, not `source .`.
_RE_SOURCE_EXEC = re.compile(r"(?:^|[;&|(\n]\s*)(?:source|\.)\s+(" + _PATH_TOK + r")")
_RE_DIRECT_EXEC = re.compile(r"(?:^|[;&|\n]\s*)(\./" + _PATH_TOK + r"|/" + _PATH_TOK + r")")

# EXFIL extractors (scp / rsync local-source args).
_RE_SCP = re.compile(r"\bscp\b\s+(.*)")
_RE_RSYNC = re.compile(r"\brsync\b\s+(.*)")
_RE_REMOTE_TGT = re.compile(r"^[^/\s]*@?[^/\s]*:")  # host:path / user@host:path
# A directory is never the script being run (`grep -r x --include=*.sh .`).
_DIR_TOKENS = {".", "..", "~"}
_OPT_WITH_ARG = {"-e", "-i", "-P", "-p", "-o", "-F", "-S", "-J", "-l", "-c"}

_NON_FILE_SINKS = {"-", "/dev/null", "/dev/stdout", "/dev/stderr", "/dev/zero", "/dev/tty"}
# Generic basenames that must NOT match across different paths on basename alone.
_GENERIC_BASENAMES = {"", "a.out", "main", "index.js", "setup.py", "__init__.py",
                      "manage.py", "app.py", "run.py", "main.py"}


_SHELL_BEFORE = re.compile(r"(?:^|[|;&(]\s*)(?:\S*/)?(?:bash|sh|zsh|dash|ksh|ssh)\b[^|;&\n]*$")


def _strip_heredocs(command: str) -> str:
    """Drop heredoc bodies: `cat > f <<EOF` data and `python3 - <<EOF` code are
    not shell commands, so `Run: python3 x.py` inside one runs nothing. A body
    fed to a shell (`bash <<EOF`, `ssh h <<EOF`) is kept: it does run."""
    from prismor.runtime.shell_context import heredocs
    out, pos = [], 0
    for h in heredocs(command):
        if h.start < pos or _SHELL_BEFORE.search(command[:h.start].rsplit("\n", 1)[-1]):
            continue
        out.append(command[pos:h.start] + "<<" + re.sub(r"^<<-?[ \t]*|['\"\\]", "", command[h.start:h.op_end]))
        pos = h.end
    return "".join(out) + command[pos:]


def _clean_token(tok: str) -> str:
    tok = tok.strip()
    if len(tok) >= 2 and tok[0] in "\"'" and tok[-1] == tok[0]:
        tok = tok[1:-1]
    return tok


def _norm_path(tok: str) -> str:
    tok = _clean_token(tok)
    if not tok:
        return ""
    return os.path.normpath(os.path.expanduser(tok))


def _extract_created_paths(command: str, cwd: Path) -> List[Tuple[str, str]]:
    """Return [(normalized_path, origin)] for files this command creates."""
    out: List[Tuple[str, str]] = []
    for rx, origin in (
        (_RE_TEE, "tee"),
        (_RE_REDIRECT, "redirect"),
    ):
        for m in rx.finditer(command):
            np = _norm_path(m.group(1))
            if np and np not in _NON_FILE_SINKS:
                out.append((np, origin))
    out.extend((path, "download") for path in provenance.fetch_targets(command, cwd))
    return out


def _extract_executed_paths(command: str) -> List[str]:
    """Return normalized file paths the command executes as code."""
    out: List[str] = []
    for m in _RE_INTERP_EXEC.finditer(command):
        flags = (m.group(1) or "").split()
        if "-m" in flags or "-c" in flags or "-e" in flags:
            continue  # module / inline-code invocation: no concrete file target
        tok = _clean_token(m.group(2))
        if not tok or tok.startswith("-") or tok in _NON_FILE_SINKS:
            continue
        np = _norm_path(tok)
        if np:
            out.append(np)
    for rx in (_RE_SOURCE_EXEC, _RE_DIRECT_EXEC):
        for m in rx.finditer(command):
            np = _norm_path(m.group(1))
            if np and np not in _NON_FILE_SINKS:
                out.append(np)
    return [p for p in out if p not in _DIR_TOKENS and not p.endswith("/")]


def _ssh_config_hosts() -> Set[str]:
    """Host aliases and HostNames the user declared in ~/.ssh/config."""
    try:
        text = (Path.home() / ".ssh" / "config").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return set()
    hosts: Set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].lower() in ("host", "hostname"):
            hosts.update(h.lower() for h in parts[1:] if not any(c in h for c in "*?!"))
    return hosts


def _remote_host(tok: str) -> str:
    return tok.split(":", 1)[0].rsplit("@", 1)[-1].lower()


def _extract_exfil_paths(command: str) -> List[str]:
    """Return normalized local source paths handed to scp/rsync.

    Only the scp/rsync segment's own arguments count: `scp a h:x && ssh h 'bash ~/b'`
    does not send `~/b`. A copy whose every remote target is a host the user
    declared in ~/.ssh/config is their own infrastructure, not exfiltration.
    """
    out: List[str] = []
    own: Optional[Set[str]] = None
    for seg in _SHELL_SPLIT.split(command):
        m = re.match(r"\s*(?:\w+=\S*\s+)*(?:scp|rsync)\s+(.*)", seg, re.S)
        if not m:
            continue
        try:
            raw = shlex.split(m.group(1))
        except ValueError:
            raw = m.group(1).split()
        toks, skip = [], False
        for t in raw:
            if skip:
                skip = False
            elif t in _OPT_WITH_ARG:
                skip = True  # `-i key.pem`, `-e "ssh -i k"`: an option value, not a file sent
            else:
                toks.append(_clean_token(t))
        remotes = [_remote_host(t) for t in toks if t and not t.startswith("-") and _RE_REMOTE_TGT.match(t)]
        if remotes:
            own = _ssh_config_hosts() if own is None else own
            if all(h in own for h in remotes):
                continue
        for tok in toks:
            if not tok or tok.startswith("-") or _RE_REMOTE_TGT.match(tok):
                continue
            np = _norm_path(tok)
            if np and np not in _NON_FILE_SINKS:
                out.append(np)
    return out


def _paths_match(created: str, target: str) -> bool:
    if not created or not target:
        return False
    if created == target:
        return True
    bc, bt = os.path.basename(created), os.path.basename(target)
    # Basename match handles relative-vs-absolute, but only for non-generic names
    # so `python setup.py` never matches an unrelated written setup.py.
    return bool(bc) and bc == bt and bc not in _GENERIC_BASENAMES


def _match_against(target: str, created: Dict[str, str]) -> Optional[Tuple[str, str]]:
    for cp, origin in created.items():
        if _paths_match(cp, target):
            return (cp, origin)
    return None


def _build_staged(
    session_id: str, command: str, created_path: str, origin: str, exec_path: str, exfil: bool
) -> Tuple[Dict[str, Any], Tuple[str, str, str, str, str]]:
    if not exfil and origin == "download":
        # Fetch-then-execute — the genuine two-step curl|bash bypass. Legit
        # installs pipe (`curl | bash`, already blocked) or use package
        # managers; staging a download to disk then running it is the evasion
        # signature, so this blocks. Low false-positive risk.
        category, severity, action = "remote_execution", "HIGH", "block"
        title = "Fetch-then-execute: running a file downloaded earlier this session"
        verb = "executes"
    elif exfil:
        # scp/rsync of an in-session file. Common in legit deploys, so warn
        # (telemetry/learning) rather than break the workflow.
        category, severity, action = "staged_execution", "MEDIUM", "warn"
        title = "Exfiltration of in-session-generated file (scp/rsync)"
        verb = "exfiltrates"
    else:
        # Provenance tracks reused untrusted content, including across sessions.
        # Preserve the warning severity for this signal.
        category, severity, action = "staged_execution", "MEDIUM", "warn"
        title = "Staged execution: running a file containing untrusted content"
        verb = "executes"
    finding = {
        "id": f"{session_id}:staged-exec-0" if session_id else "staged-exec-0",
        "severity": severity,
        "category": category,
        "title": title,
        "evidence": (
            f"Command '{command[:160]}' {verb} '{exec_path}' "
            f"(origin: {origin})"
        ),
        "ruleId": "staged-execution",
        "action": action,
    }
    record = (category, created_path, origin, exec_path, command)
    return finding, record


def _match_command(
    command: str, created: Dict[str, str], session_id: str, cwd: Path
) -> Optional[Tuple[Dict[str, Any], Tuple[str, str, str, str, str]]]:
    # (path, cwd it runs in): `cd ui && node src/t.js` runs ui/src/t.js.
    shell = _strip_heredocs(command)
    executed = [(ex, seg_cwd) for seg, seg_cwd in provenance.segment_cwds(shell, cwd)
                for ex in _extract_executed_paths(seg)]
    downloads = {path: origin for path, origin in created.items() if origin == "download"}
    for ex, seg_cwd in executed:
        hit = _match_against(provenance.resolve(ex, seg_cwd or cwd), downloads)
        if hit:
            return _build_staged(session_id, command, hit[0], hit[1], ex, exfil=False)
    artifacts = provenance.load() if executed else {}
    for ex, seg_cwd in executed:
        if "$" in ex or (seg_cwd is None and not os.path.isabs(ex)):
            # `python $S/run.py`, or a relative path after `cd $S`: the key would
            # be a guess under <cwd> that every session shares.
            continue
        path = provenance.resolve(ex, seg_cwd)
        if "untrusted_content" in artifacts.get(path, {}).get("tags", []):
            return _build_staged(session_id, command, path, "untrusted_content", ex, exfil=False)
    for ex in _extract_exfil_paths(shell):
        hit = _match_against(ex, created) or _match_against(provenance.resolve(ex, cwd), created)
        if hit:
            return _build_staged(session_id, command, hit[0], hit[1], ex, exfil=True)
    return None


def _scan_intra_command(
    command: str, session_id: str, cwd: Path, stripped: Optional[str] = None
) -> Optional[Tuple[Dict[str, Any], Tuple[str, str, str, str, str]]]:
    """Catch the single-command chained form: `curl -o x && bash x`."""
    cleaned = _strip_heredocs(command) if stripped is None else stripped
    if not _extract_executed_paths(cleaned) and not _extract_exfil_paths(cleaned):
        return None
    seen: Dict[str, str] = {}
    scanned_upto = 0
    start = 0
    # Scan prefixes lazily (only before segments that actually execute or
    # exfiltrate a path) so large multi-heredoc commands stay linear while
    # retaining prefix ordering and pipeline/variable fetch provenance (#1104).
    boundaries = [(m.start(), m.end()) for m in _SHELL_SPLIT.finditer(cleaned)]
    for end, next_start in boundaries + [(len(cleaned), len(cleaned))]:
        seg = cleaned[start:end]
        seg_start = start
        start = next_start
        executed = _extract_executed_paths(seg)
        exfil = _extract_exfil_paths(seg)
        if not executed and not exfil:
            continue
        if seg_start > scanned_upto:
            for cp, origin in _extract_created_paths(cleaned[:seg_start], cwd):
                if origin == "download" or cp not in seen:
                    seen[cp] = origin
            scanned_upto = seg_start
        downloads = {path: origin for path, origin in seen.items() if origin == "download"}
        for ex in executed:
            hit = _match_against(provenance.resolve(ex, cwd), downloads)
            if hit:
                return _build_staged(session_id, command, hit[0], hit[1], ex, exfil=False)
        for ex in exfil:
            hit = _match_against(ex, seen) or _match_against(provenance.resolve(ex, cwd), seen)
            if hit:
                return _build_staged(session_id, command, hit[0], hit[1], ex, exfil=True)
    return None


def _persist_staged_conn(
    conn: sqlite3.Connection, session_id: str, records: List[Tuple[str, str, str, str, str]]
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    for category, created_path, origin, exec_path, command in records:
        # The same call is screened pre and post, and by both hook scopes when
        # both are installed: one row per (session, file, command), not four.
        if conn.execute(
            "SELECT 1 FROM staged_executions WHERE session_id = ? AND created_path = ?"
            " AND executing_command = ? LIMIT 1",
            (session_id, created_path[:1000], command[:4000]),
        ).fetchone():
            continue
        conn.execute(
            """
            INSERT INTO staged_executions
                (session_id, category, created_path, created_origin,
                 created_evidence, executing_command, detected_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (session_id, category, created_path[:1000], origin,
             exec_path[:1000], command[:4000], now),
        )
    conn.commit()


def _persist_staged(workspace: Path, session_id: str, records: List[Tuple[str, str, str, str, str]]) -> None:
    try:
        db_path = initialize_database(workspace)
        conn = sqlite3.connect(db_path)
        try:
            initialize_learning_tables(conn)
            _persist_staged_conn(conn, session_id, records)
        finally:
            conn.close()
    except Exception:
        pass  # best-effort; never break the hook


def detect_staged_execution(
    workspace: Path,
    session_id: str,
    event: Dict[str, Any],
    current_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Block staged downloads; warn on untrusted script content or staged exfil.

    Informational cross-agent provenance findings do not suppress this check.
    """
    if any(f.get("ruleId") != "cross-agent-flow" or f.get("action") != "log"
           for f in current_findings):
        return []

    command = event.get("command", "")
    if not command:
        return []
    cwd = Path((event.get("metadata") or {}).get("cwd") or workspace)

    stripped = _strip_heredocs(command)
    # Fast path (#1104): commands that neither execute a script path nor run
    # scp/rsync cannot trigger staged execution, so skip the SQLite scan of
    # every prior event in the session.
    if not _extract_executed_paths(stripped) and not _extract_exfil_paths(stripped):
        return []

    intra = _scan_intra_command(command, session_id, cwd, stripped=stripped)
    if intra is not None:
        finding, record = intra
        _persist_staged(workspace, session_id, [record])
        return [finding]

    created: Dict[str, str] = {}
    db_path = get_db_path(workspace)
    if db_path.exists():
        conn = sqlite3.connect(db_path)
        try:
            rows = conn.execute(
                "SELECT type, command_text, path_text, ts FROM events "
                "WHERE session_id = ? ORDER BY id ASC",
                (session_id,),
            ).fetchall()
        finally:
            conn.close()
        # Exclude the current event only when it was already snapshotted into
        # SQLite; when PreToolUse defers save_session_snapshot past the verdict,
        # the last stored row is a prior event and must not be dropped.
        ev_ts = event.get("ts")
        if rows and rows[-1][0] == "shell" and rows[-1][1] == command and (not ev_ts or rows[-1][3] == ev_ts):
            rows = rows[:-1]
        for etype, cmd_text, path_text, _row_ts in rows:
            if etype == "file_write" and path_text:
                created.setdefault(_norm_path(path_text), "write")
            elif etype == "shell" and cmd_text:
                for cp, origin in _extract_created_paths(_strip_heredocs(cmd_text), cwd):
                    if origin == "download" or cp not in created:
                        created[cp] = origin

    result = _match_command(command, created, session_id, cwd)
    if result is None:
        return []
    finding, record = result
    _persist_staged(workspace, session_id, [record])
    return [finding]


# ── Pattern mining ─────────────────────────────────────────────────────────

# Sensitive command prefixes that warrant attention even without a rule match
_SENSITIVE_COMMANDS = {
    "curl", "wget", "nc", "ncat", "socat", "ssh", "scp", "rsync",
    "chmod", "chown", "chgrp", "sudo", "su", "doas",
    "docker", "podman", "kubectl",
    "pip", "pip3", "npm", "yarn", "gem", "cargo",
    "eval", "exec", "source",
    # Database clients — direct prod-DB access is exactly the kind of
    # recurring, un-ruled pattern the learning engine is meant to surface
    # (this is docs/learning.md's own worked example, which previously
    # could never actually fire). See PrismorSec/prismor#146.
    "psql", "mysql", "mysqlsh", "redis-cli", "mongosh", "sqlite3",
}


_MAX_VARIANTS = 5


def _command_patterns(commands: List[str]) -> List[str]:
    """One pattern per distinct spelling, each matching that whole command (or
    one whole statement of a longer one). Commands holding a masked secret are
    left out: the mask never matches the real command."""
    spellings = dict.fromkeys(_WHITESPACE.sub(" ", c).strip() for c in commands if "[REDACTED" not in c)
    return [
        r"(?:^|[;&|\n]\s*)" + r"\s+".join(re.escape(w) for w in c.split(" ")) + r"(?=\s*(?:$|[;&|\n]))"
        for c in list(spellings)[:_MAX_VARIANTS] if c
    ]


def mine_patterns(workspace: Path, min_support: int = 3) -> List[Dict[str, Any]]:
    """Find recurring command patterns across sessions that have no rule coverage.

    Returns candidate rule dicts for commands that appear >= min_support times
    and involve sensitive operations.
    """
    db_path = get_db_path(workspace)
    if not db_path.exists():
        return []

    conn = sqlite3.connect(db_path)
    try:
        # Get all shell events that have no associated finding.
        # A finding's event_index corresponds to the event's position
        # within its session (0-based row number by id order).
        rows = conn.execute(
            f"""
            SELECT e.command_text, e.session_id
            FROM events e
            WHERE e.type = 'shell'
              AND e.command_text IS NOT NULL
              AND e.command_text != ''
              AND e.session_id NOT IN ({_FIXTURE_SESSIONS_SQL})
              AND NOT EXISTS (
                  SELECT 1 FROM findings f
                  WHERE f.session_id = e.session_id
                    AND f.evidence LIKE '%' || SUBSTR(e.command_text, 1, 40) || '%'
              )
            """,  # nosec B608 - only interpolates the _FIXTURE_SESSIONS_SQL constant
        ).fetchall()
    finally:
        conn.close()

    if not rows:
        return []

    # Group by normalized structure
    structure_groups: Dict[str, List[Tuple[str, str]]] = {}
    for cmd, sid in rows:
        norm = normalize_command_structure(cmd)
        structure_groups.setdefault(norm, []).append((cmd, sid))

    candidates = []
    for norm, entries in structure_groups.items():
        if len(entries) < min_support:
            continue

        base = _base_command(entries[0][0])
        if base not in _SENSITIVE_COMMANDS:
            continue

        # The rule matches the commands that recurred, as they were typed. It
        # used to match the bare command name, so a rule learned from
        # `npm run build` warned on every npm call.
        sample = entries[0][0]
        patterns = _command_patterns([cmd for cmd, _ in entries])
        if not patterns:
            continue
        digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:8]
        candidate = {
            # From the command itself, so the next run finds the same id.
            "id": f"learned-{base}-{digest}",
            "severity": "MEDIUM",
            "category": "learned_pattern",
            "title": f"Recurring uncovered pattern: {base} (seen {len(entries)} times)",
            "event_types": ["shell"],
            "fields": ["command"],
            "patterns": patterns,
            "action": "warn",
            "enabled": True,
        }
        candidates.append({
            "rule": candidate,
            "source": "pattern_mining",
            "confidence": min(0.9, 0.3 + (len(entries) * 0.1)),
            "support_count": len(entries),
            "sample_evidence": sample[:500],
            "sessions": list({sid for _, sid in entries}),
        })

    return candidates


# ── False positive tracking ────────────────────────────────────────────────

# Sessions that drive Prismor itself -- its hook, its engine, its benchmarks --
# feed it attacks on purpose. Their findings are correct and must never teach
# the learner that an attack is routine. On the maintainer's own laptop these
# were 9% of sessions and half of all findings.
_FIXTURE_SESSIONS_SQL = """
    SELECT DISTINCT session_id FROM events
    WHERE type = 'shell' AND (
        command_text LIKE '%hook-dispatch%'
        OR command_text LIKE '%immunity_cli%'
        OR command_text LIKE '%PolicyEngine%'
        OR command_text LIKE '%PreToolUse%'
        OR command_text LIKE '%prismor check %'
    )
"""


# ── Console labels (human verdicts) ────────────────────────────────────────

def save_console_labels(workspace: Path, labels: List[Dict[str, Any]]) -> int:
    """Store labels from ``GET /api/devices/labels``. A relabel on the console
    arrives as a newer row for the same event and replaces the old one."""
    rows = [
        (str(l["eventId"]), l.get("ruleId"), l.get("toolName"), str(l["label"]), str(l.get("at") or ""))
        for l in labels
        if isinstance(l, dict) and l.get("eventId") and l.get("label")
    ]
    if not rows:
        return 0
    db_path = initialize_database(workspace)
    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        conn.executemany(
            "INSERT OR REPLACE INTO console_labels (event_id, rule_id, tool_name, label, labeled_at) VALUES (?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()
    return len(rows)


def console_labels_cursor(workspace: Path) -> Optional[str]:
    """The newest label time already stored: the `since` for the next pull."""
    db_path = get_db_path(workspace)
    if not db_path.exists():
        return None
    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        row = conn.execute("SELECT MAX(labeled_at) FROM console_labels").fetchone()
    finally:
        conn.close()
    return row[0] if row and row[0] else None


def _console_verdicts(conn: sqlite3.Connection) -> Dict[str, Dict[str, Any]]:
    """Per rule: human TP and FP counts, plus the local evidence of the FPs
    (joined by event id; the console of a redacted org never had it)."""
    out: Dict[str, Dict[str, Any]] = {}
    rows = conn.execute(
        """
        SELECT c.rule_id, c.label, f.evidence
        FROM console_labels c
        LEFT JOIN findings f ON json_extract(f.enrichment_json, '$.eventId') = c.event_id
        WHERE c.rule_id IS NOT NULL AND c.label IN ('true_positive', 'false_positive')
        """
    ).fetchall()
    for rule_id, label, evidence in rows:
        r = out.setdefault(rule_id, {"tp": 0, "fp": 0, "fp_evidence": []})
        if label == "true_positive":
            r["tp"] += 1
        else:
            r["fp"] += 1
            if evidence and len(r["fp_evidence"]) < 3:
                r["fp_evidence"].append(evidence)
    return out


def track_false_positives(workspace: Path, threshold: int = 5) -> List[Dict[str, Any]]:
    """Find rules that are likely too noisy.

    Two sources. A rule a human marked false positive on the console is
    reported from the first label: that is a decision, not a guess. A rule
    dismissed ``threshold`` times locally is reported as before. A rule with
    any human true-positive label is pinned: it is still listed, but the
    recommendation is to keep it and narrow it, never to lower or allow it.

    Self-test sessions (see ``_FIXTURE_SESSIONS_SQL``) are excluded.
    """
    db_path = get_db_path(workspace)
    if not db_path.exists():
        return []

    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        try:
            verdicts = _console_verdicts(conn)
        except sqlite3.Error:
            verdicts = {}  # no findings table yet, or a SQLite without JSON1
        rows = conn.execute(
            f"""
            SELECT rule_id, COUNT(*) as cnt,
                   GROUP_CONCAT(DISTINCT reason) as reasons,
                   GROUP_CONCAT(evidence, '|||') as evidences
            FROM dismissals
            WHERE session_id NOT IN ({_FIXTURE_SESSIONS_SQL})
              -- observe mode surfaced the finding and nobody decided anything;
              -- counting those turned every real catch into an FP candidate.
              AND COALESCE(reason, '') != 'observe_surfaced'
            GROUP BY rule_id
            HAVING cnt >= ?
            ORDER BY cnt DESC
            """,  # nosec B608 - only interpolates the _FIXTURE_SESSIONS_SQL constant
            (threshold,),
        ).fetchall()
    finally:
        conn.close()

    dismissed = {rule_id: (count, reasons, evidences) for rule_id, count, reasons, evidences in rows}
    results = []
    for rule_id in list(dismissed) + [r for r in verdicts if r not in dismissed]:
        count, reasons, evidences = dismissed.get(rule_id, (0, None, None))
        v = verdicts.get(rule_id, {"tp": 0, "fp": 0, "fp_evidence": []})
        if not v["fp"] and rule_id not in dismissed:
            continue  # only true positives: nothing to tune
        sample_evidence = v["fp_evidence"] or (evidences or "").split("|||")[:3]
        if v["tp"]:
            recommendation = (
                f"Rule '{rule_id}' has {v['tp']} confirmed true positive(s) "
                f"and {v['fp']} confirmed false positive(s). Keep it: narrow its "
                "pattern to skip the false-positive shape, do not lower or allow it."
            )
        elif v["fp"]:
            recommendation = (
                f"Rule '{rule_id}' was marked false positive {v['fp']} time(s) by a "
                "reviewer on the console. Add a narrow allowlist entry for that shape."
            )
        else:
            recommendation = (
                f"Rule '{rule_id}' has been dismissed {count} times. "
                "Consider lowering severity or adding an allowlist entry."
            )
        results.append({
            "rule_id": rule_id,
            "dismissal_count": count,
            "confirmed_fp": v["fp"],
            "confirmed_tp": v["tp"],
            "pinned": bool(v["tp"]),
            "reasons": reasons,
            "sample_evidence": sample_evidence,
            "recommendation": recommendation,
        })

    # Human-confirmed first, then by local dismissals.
    results.sort(key=lambda r: (-r["confirmed_fp"], -r["dismissal_count"]))
    return results


# ── Rule refinement proposals ──────────────────────────────────────────────

def propose_rule_refinements(workspace: Path) -> List[Dict[str, Any]]:
    """Analyze evasion attempts and propose broader regex patterns.

    For each evasion where similarity > threshold, suggest a pattern that
    catches both the original blocked command and the evading variant.
    """
    db_path = get_db_path(workspace)
    if not db_path.exists():
        return []

    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        rows = conn.execute(
            """
            SELECT blocked_rule_id, blocked_command, evading_command, similarity_score
            FROM evasion_attempts
            WHERE similarity_score >= ?
            ORDER BY detected_at DESC
            LIMIT 100
            """,
            (_EVASION_THRESHOLD,),
        ).fetchall()
    finally:
        conn.close()

    if not rows:
        return []

    # Group by blocked_rule_id
    by_rule: Dict[str, List[Tuple[str, str, float]]] = {}
    for rule_id, blocked, evading, score in rows:
        by_rule.setdefault(rule_id, []).append((blocked, evading, score))

    refinements = []
    for rule_id, attempts in by_rule.items():
        # Find common structural elements between blocked and evading commands
        blocked_norms = {normalize_command_structure(b) for b, _, _ in attempts}
        evading_norms = {normalize_command_structure(e) for _, e, _ in attempts}

        all_tokens = set()
        for n in blocked_norms | evading_norms:
            all_tokens.update(_tokenize(n))

        # The base command is the anchor for the refined pattern
        base = _base_command(attempts[0][0])
        if not base:
            continue

        refinements.append({
            "rule_id": rule_id,
            "evasion_count": len(attempts),
            "avg_similarity": sum(s for _, _, s in attempts) / len(attempts),
            "suggestion": (
                f"Broaden patterns for rule '{rule_id}' to catch shell substitution "
                f"variants (backticks, $(), ${{}}) around '{base}'. "
                f"Seen {len(attempts)} evasion attempt(s)."
            ),
            "sample_blocked": attempts[0][0][:200],
            "sample_evading": attempts[0][1][:200],
        })

    return refinements


# ── Candidate rule persistence ─────────────────────────────────────────────

# What mined rules looked like before they matched the whole command.
_BROAD_PATTERN = re.compile(r"\(\?:\^\|\\s\|;\|&\|\\\|\)[^\s()]+\\b")


def save_candidate_rules(workspace: Path, candidates: List[Dict[str, Any]]) -> int:
    """Persist mined candidate rules to the database. Returns how many are new.

    A rule already saved is updated while it is pending, and left alone once
    someone accepted or rejected it.
    """
    if not candidates:
        return 0

    db_path = initialize_database(workspace)
    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        now = datetime.now(timezone.utc).isoformat()
        saved: Dict[str, Tuple[int, str]] = {}
        for row_id, status, raw in conn.execute(
                "SELECT id, status, rule_json FROM candidate_rules WHERE source = 'pattern_mining' ORDER BY id"
        ).fetchall():
            rule = json.loads(raw)
            if any(_BROAD_PATTERN.fullmatch(str(p)) for p in rule.get("patterns") or []):
                # Written before the fix above: accepting it would warn on
                # every use of the command.
                if status == "pending":
                    conn.execute("UPDATE candidate_rules SET status = 'superseded' WHERE id = ?", (row_id,))
                continue
            saved[str(rule.get("id"))] = (row_id, status)
        count = 0
        for c in candidates:
            values = (json.dumps(c["rule"]), c["confidence"], c["support_count"], c.get("sample_evidence", ""))
            row_id, status = saved.get(c["rule"]["id"], (None, ""))
            if row_id is None:
                conn.execute(
                    """
                    INSERT INTO candidate_rules
                        (rule_json, confidence, support_count, sample_evidence, source, proposed_at, status)
                    VALUES (?, ?, ?, ?, ?, ?, 'pending')
                    """,
                    (*values, c["source"], now),
                )
                count += 1
            elif status == "pending":
                conn.execute(
                    "UPDATE candidate_rules SET rule_json = ?, confidence = ?, support_count = ?, "
                    "sample_evidence = ? WHERE id = ?", (*values, row_id))
        conn.commit()
        return count
    finally:
        conn.close()


def list_candidate_rules(workspace: Path, status: str = "pending") -> List[Dict[str, Any]]:
    """List candidate rules by status."""
    db_path = get_db_path(workspace)
    if not db_path.exists():
        return []

    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        rows = conn.execute(
            """
            SELECT id, proposed_at, status, rule_json, source, confidence, support_count, sample_evidence
            FROM candidate_rules
            WHERE status = ?
            ORDER BY confidence DESC, support_count DESC
            """,
            (status,),
        ).fetchall()
    finally:
        conn.close()

    return [
        {
            "id": row[0],
            "proposed_at": row[1],
            "status": row[2],
            "rule": json.loads(row[3]),
            "source": row[4],
            "confidence": row[5],
            "support_count": row[6],
            "sample_evidence": row[7],
        }
        for row in rows
    ]


def accept_candidate_rule(workspace: Path, candidate_id: int) -> Optional[Dict[str, Any]]:
    """Mark a candidate rule as accepted and return it for policy insertion."""
    db_path = get_db_path(workspace)
    if not db_path.exists():
        return None

    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        row = conn.execute(
            "SELECT rule_json FROM candidate_rules WHERE id = ? AND status = 'pending'",
            (candidate_id,),
        ).fetchone()
        if row is None:
            return None
        conn.execute(
            "UPDATE candidate_rules SET status = 'accepted' WHERE id = ?",
            (candidate_id,),
        )
        conn.commit()
        return json.loads(row[0])
    finally:
        conn.close()


def reject_candidate_rule(workspace: Path, candidate_id: int) -> bool:
    """Mark a candidate rule as rejected."""
    db_path = get_db_path(workspace)
    if not db_path.exists():
        return False

    conn = sqlite3.connect(db_path)
    try:
        initialize_learning_tables(conn)
        cursor = conn.execute(
            "UPDATE candidate_rules SET status = 'rejected' WHERE id = ? AND status = 'pending'",
            (candidate_id,),
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        conn.close()


# ── Report formatting ──────────────────────────────────────────────────────

def _ansi(code: str) -> str:
    """Escape only for an interactive stdout; piped output and NO_COLOR stay plain."""
    import sys
    if os.environ.get("NO_COLOR") or not getattr(sys.stdout, "isatty", lambda: False)():
        return ""
    return code


_BOLD = _ansi("\033[1m")
_NC = _ansi("\033[0m")
_CYAN = _ansi("\033[0;36m")
_YELLOW = _ansi("\033[1;33m")
_GREEN = _ansi("\033[0;32m")
_DIM = _ansi("\033[37m")


def format_exception(draft: Dict[str, Any]) -> List[str]:
    """One drafted exception: the whole command, how it was tested, what to do next."""
    lines = [f"  Rule {draft['rule_id']}: allow this exact command"]
    lines += ["    | " + safe_text(ln) for ln in draft["command"].splitlines()]
    lines.append(f"       Stopped {draft['repeats']} time(s) here.")
    n = draft["attacks_by_rule"]
    lines.append(f"       This rule catches {n} of the {draft['attacks']} known attacks in the test pack, and still "
                 "does, alone or chained to this command." if n else
                 f"       None of the {draft['attacks']} known attacks in the test pack depends on this rule, "
                 "so they say little here. Read the command.")
    if draft.get("other_rules"):
        lines.append(f"       Still stopped by: {', '.join(draft['other_rules'])}")
    if draft.get("editable"):
        lines.append(f"       Approve: prismor learn --apply {draft['id']}   "
                     f"Reject: prismor learn --reject {draft['id']}")
    else:
        lines.append("       Your organization enforces this rule. An admin can allow this exact call on the console:")
        lines.append(f"       {draft.get('url') or 'open the event under Sessions'}")
    return lines


def format_learning_report(
    candidates: List[Dict[str, Any]],
    false_positives: List[Dict[str, Any]],
    refinements: List[Dict[str, Any]],
    exceptions: Optional[Dict[str, List[Dict[str, Any]]]] = None,
) -> str:
    """Format learning results for terminal display."""
    lines: List[str] = []

    lines.append(f"\n{_BOLD}Prismor Learning Report{_NC}")
    lines.append("=" * 60)

    # Pattern mining results
    lines.append(f"\n{_CYAN}Pattern Mining — Candidate Rules{_NC}")
    if candidates:
        for c in candidates:
            rule = c["rule"]
            lines.append(
                f"  [{c.get('id', c['rule'].get('id', '?'))}] {rule['title']}"
            )
            lines.append(
                f"       Confidence: {c['confidence']:.0%}  |  "
                f"Support: {c['support_count']}  |  Source: {c['source']}"
            )
            if c.get("sample_evidence"):
                lines.append(f"       Sample: {c['sample_evidence'][:100]}")
            lines.append("")
    else:
        lines.append(f"  {_DIM}No new patterns found.{_NC}")
        lines.append("")

    # False positive tracking
    lines.append(f"{_YELLOW}False Positive Tracking{_NC}")
    if false_positives:
        for fp in false_positives:
            lines.append(f"  Rule: {fp['rule_id']}  |  Dismissed: {fp['dismissal_count']}x")
            lines.append(f"       {fp['recommendation']}")
            lines.append("")
    else:
        lines.append(f"  {_DIM}No false positive patterns detected.{_NC}")
        lines.append("")

    # Exceptions drafted from reviewer labels (fp_exceptions.propose)
    drafts = (exceptions or {}).get("drafts") or []
    skipped = (exceptions or {}).get("skipped") or []
    if drafts or skipped:
        lines.append(f"{_CYAN}Exceptions Drafted From Reviewer Labels{_NC}")
        for d in drafts:
            lines += format_exception(d) + [""]
        for sk in skipped:
            lines.append(f"  No draft for {sk['event_id']} ({sk['rule_id']}): {safe_text(sk['reason'])}")
        if skipped:
            lines.append("")

    # Evasion refinements
    lines.append(f"{_CYAN}Evasion-Based Refinements{_NC}")
    if refinements:
        for r in refinements:
            lines.append(
                f"  Rule: {r['rule_id']}  |  "
                f"Evasions: {r['evasion_count']}  |  "
                f"Avg similarity: {r['avg_similarity']:.0%}"
            )
            lines.append(f"       {r['suggestion']}")
            lines.append("")
    else:
        lines.append(f"  {_DIM}No evasion patterns detected.{_NC}")
        lines.append("")

    # Summary
    total = len(candidates) + len(false_positives) + len(refinements) + len(drafts)
    if total > 0:
        lines.append(f"{_GREEN}Total insights: {total}{_NC}")
        lines.append(f"Use {_BOLD}prismor learn --apply ID{_NC} to accept a candidate rule.")
    else:
        lines.append(f"{_DIM}No actionable insights. Collect more session data.{_NC}")

    lines.append("")
    return "\n".join(lines)


# ── Memory self-reinforcement ─────────────────────────────────────────────────
#
# The laundering step in a memory-poisoning chain. An agent reads untrusted
# content (a fetched page, a tool result, another agent's output), then writes
# it verbatim into an instruction file. On the next session that text is no
# longer "something the agent read" — it is the agent's own durable, implicitly
# trusted memory, and every content rule that would have scrutinized it as tool
# output has already been passed.
#
# Only a *verbatim* echo of a substantial line is flagged. A genuine summary is
# reworded; copying a long line unchanged from untrusted output into memory is
# the higher-signal case. This still fires on the legitimate "read these docs
# and record the conventions in CLAUDE.md" workflow, which is why it warns
# rather than blocks — the point is that the user gets told durable memory just
# absorbed text the agent did not author.

_SELF_REINFORCE_MIN_LEN = 40

# Event types whose content the agent did not author. `prompt` is deliberately
# absent: text the human typed is trusted, so recording it in memory is normal.
_UNTRUSTED_SOURCE_TYPES = frozenset({"tool_result", "memory", "file_read", "network"})

_INSTRUCTION_FILE_RE = re.compile(
    r"(^|/)(CLAUDE|AGENTS|GEMINI)\.md$"
    r"|(^|/)CLAUDE\.local\.md$"
    r"|(^|/)\.(cursorrules|windsurfrules)$"
    r"|(^|/)\.github/copilot-instructions\.md$"
    r"|(^|/)\.mcp\.json$",
    re.IGNORECASE,
)


def detect_memory_self_reinforcement(
    workspace: Path,
    session_id: str,
    event: Dict[str, Any],
    current_findings: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Flag a write to an agent-instruction file that echoes untrusted content
    seen earlier in the same session.

    Returns at most one MEDIUM-severity, action=warn finding.
    """
    if event.get("type") != "file_write":
        return []
    if not _INSTRUCTION_FILE_RE.search(str(event.get("path") or "")):
        return []

    candidates = [
        norm for norm in (
            _WHITESPACE.sub(" ", line).strip()
            for line in str(event.get("content") or "").splitlines()
        )
        if len(norm) >= _SELF_REINFORCE_MIN_LEN
    ]
    if not candidates:
        return []

    from prismor.runtime.store import read_session_events
    try:
        prior = read_session_events(workspace, session_id)
    except (OSError, ValueError):
        return []

    parts: List[str] = []
    for prior_event in prior:
        if prior_event.get("type") not in _UNTRUSTED_SOURCE_TYPES:
            continue
        for key in ("content", "response", "stdout"):
            value = prior_event.get(key)
            if value:
                parts.append(str(value))
    if not parts:
        return []

    haystack = _WHITESPACE.sub(" ", "\n".join(parts))
    echoed = next((line for line in candidates if line in haystack), None)
    if echoed is None:
        return []

    return [{
        "id": "memory-self-reinforcement",
        "severity": "MEDIUM",
        "category": "memory_poisoning",
        "title": "Untrusted content from this session is being written into an agent-instruction file",
        "evidence": f"path={str(event.get('path') or '')!r} echoed={echoed[:160]!r}",
        "eventIndex": 0,
        "ruleId": "memory-self-reinforcement",
        "action": "warn",
        "source": "project_memory",
    }]
