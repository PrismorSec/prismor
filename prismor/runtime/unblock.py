"""Human-actionable unblock steps to print alongside an enforcement block.

A block that only says "no" pushes the human toward the one lever they can
always find: turning Prismor off. Every deny path therefore prints the
*narrowest* override that would let this specific call through — one call, one
rule, one session, one repo — and only then the broader ones. The floor rules
say so plainly instead of offering an override that would be silently ignored.

The steps address the human at the keyboard, not the model. `.prismor/policy.yaml`
and the agent hook configs are guarded by the `agent-config-tampering` rule, so
an agent that tries to apply them for itself just earns a second block.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from prismor.runtime.canary import agent_view
from prismor.runtime.allow import PACKAGE_CHECK, find_rule, literal_pattern
from prismor.runtime.policy_engine import (
    _CORE_BLOCK_CATEGORIES,
    _NON_OVERRIDABLE_RULE_IDS,
    _SELF_PROTECTION_RULE_IDS,
)

# Longest rule pattern worth quoting back. The core rules carry multi-line
# lookahead regexes that fill a screen; past this, naming the rule is kinder.
_MAX_READABLE_PATTERN = 80


def is_floor(finding: Dict[str, Any]) -> bool:
    """True when no local policy layer can disable or weaken this finding.

    Mirrors the clamp in PolicyEngine._apply_override: for these rule IDs and
    categories, `enabled: false`, `mode: observe` and `disable_patterns` are
    dropped from every override layer, including a signed org bundle.
    """
    return (
        str(finding.get("ruleId") or "") in _NON_OVERRIDABLE_RULE_IDS
        or str(finding.get("category") or "") in _CORE_BLOCK_CATEGORIES
    )


def _policy_path(workspace: Optional[Path]) -> str:
    return str((workspace / ".prismor" / "policy.yaml")) if workspace else ".prismor/policy.yaml"


def _evidence_pattern(rule_id: str, finding: Dict[str, Any]) -> Optional[str]:
    # pii-ner evidence is masked (bullets) while its allowlist is matched
    # against the raw text, so a pattern built from it could never match.
    if rule_id == "pii-ner":
        return None
    evidence = str(finding.get("evidence") or "")
    # "[x.sh:2] " says where the match is; the rule only sees what follows it.
    for where in (f"[{finding.get('viaScript')}:{finding.get('viaScriptLine')}] ",
                  f"{finding.get('execTarget')}: "):
        evidence = evidence[len(where):] if evidence.startswith(where) else evidence
    pattern = literal_pattern(evidence)
    # A person pastes this. Control and direction characters could make the
    # terminal show another command, so offer none.
    from prismor.runtime.tui_format import safe_text
    return pattern if pattern is None or safe_text(pattern) == pattern else None


def _shell_single_quoted(value: str) -> str:
    """Quote a pattern for a copy-pasteable shell command line."""
    return "'" + value.replace("'", "'\\''") + "'"


def _call_command(rule_id: str, request: Optional[Dict[str, Any]]) -> Optional[str]:
    """`prismor allow <rule> --call <id>` when the approval request for this
    block holds the complete command. Nothing to paste, so it also works for a
    script of many lines."""
    if not (request and request.get("whole_command")):
        return None
    from prismor.runtime.approvals_local import allow_command
    return allow_command(rule_id, request["id"])


def matched_text(finding: Dict[str, Any], command: str = "") -> str:
    """The words that set the rule off, or "" when that is unknown or is all of
    the evidence. The evidence is cut short on a long command, so ``command`` is
    searched next, with secrets masked: that part was not shown before.

    Worked out when shown, never stored: `pattern` is policy text telemetry may
    carry, but this is the user's own."""
    evidence, pattern = str(finding.get("evidence") or ""), str(finding.get("pattern") or "")
    if not (evidence and pattern) or finding.get("source") == "project_memory":
        return ""

    def find(text: str) -> str:
        hit = re.search(pattern, text) or re.search(pattern, text, re.IGNORECASE)
        return " ".join(hit.group(0).split()) if hit else ""

    try:
        words = find(evidence)
        if not words and command:
            from prismor.runtime.cloaking.runtime import scrub_text
            from prismor.runtime.store import mask_secret_patterns
            words = find(mask_secret_patterns(scrub_text(command)))
    except re.error:
        return ""
    if words == " ".join(evidence.split()):
        return ""
    return words if len(words) <= 80 else words[:80] + "..."


def _password_set() -> bool:
    try:
        from prismor.runtime import unlock as _unlock
        return _unlock.is_configured()
    except Exception:
        return False


RETRY_ONCE = ("Agent: ask the user to run that, wait for them to say it is done, then retry this exact "
              "call once. Do not try a different way around the block.")
_RETRY = "then retry this exact call once. Do not try a different way around the block."


def approve_lines(request: Dict[str, Any]) -> List[str]:
    """The narrowest way out: this call, once. It takes the Prismor password, so
    say so before the person runs it."""
    from prismor.runtime.approvals_local import approve_command
    return [
        "To run just this once, the user approves it in their own terminal "
        + ("(it asks for the Prismor password):" if _password_set() else
           "(this needs a Prismor password and none is set; first run prismor unlock --set-password):"),
        f"  {approve_command(request['id'])}",
        "(add --for 1h to let this same call run again for an hour)",
    ] + _job_lines(request)


def _job_lines(request: Dict[str, Any]) -> List[str]:
    """The way out for many similar calls, when this block offers one."""
    lines = []
    if request.get("earlier_same_tool"):
        lines.append("An approval for this tool is open, but it does not cover this call: the call differs in "
                     "where it goes or what it acts on, or the agent has read something new since.")
    if request.get("same_tool"):
        name = str(request.get("tool") or "this tool").split("__")[-1]
        lines.append(f"(a job of many {name} calls? Add --same-tool --for 30m: the others run too, with other "
                     "text but to the same place, until the agent reads anything else)")
    return lines


def _short_steps(rule_id: str, finding: Dict[str, Any], by_call: str, request: Dict[str, Any]) -> List[str]:
    """The ways out of an ordinary or floor rule when Prismor holds the whole
    command, narrowest first. Without a password the timed exception leads: it
    is the one that works right away."""
    floor = is_floor(finding)
    confirm = " --yes" if floor else ""
    if _password_set():
        lines = approve_lines(request) + [f"Or always allow this exact command:  {by_call}{confirm}"]
    else:
        lines = [
            "To let this exact command run for 30 minutes, the user runs this in their own terminal:"
            f"  {by_call} --expires 30m{confirm}",
            "(leave out --expires 30m to always allow it)",
        ] + approve_lines(request)
    lines.append(
        f"{rule_id} is a floor rule: it can't be switched off, only this command can be allowed."
        if floor else
        f"Or change the rule in this folder:  prismor allow {rule_id} --observe  "
        "(still reported; --off --yes turns it off)")
    # Live, Codex passed on only the approve command, which could not work without a password.
    which = "one of these" if _password_set() else "the first command (it needs no password)"
    return lines + [f"Agent: ask the user to run {which}, wait for them to say it is done, " + _RETRY]


def package_steps(finding: Dict[str, Any], workspace: Optional[Path]) -> List[str]:
    """The install check scores packages; its exceptions are package names."""
    m = re.match(r"(@?[\w./-]+)\S* \[([\w.-]+)\]", str(finding.get("evidence") or ""))
    name = f"{m.group(2)}:{m.group(1)}" if m else "<ecosystem>:<package>"
    return [
        "This is the package install check, not a policy rule, so `prismor allow` cannot lift it.",
        "1. Install a version without this problem, written out exactly (name@1.2.3 or name==1.2.3).",
        f'2. Or trust this package here:  under supply_chain.allowlist in {_policy_path(workspace)} '
        f'add "{name}" (a package known to be malicious stays blocked)',
    ]


def _built_in_steps(rule_id: str, org_managed: bool) -> List[str]:
    """A finding that no policy rule stands behind: `prismor allow` has nothing to change."""
    steps = [
        f"{rule_id} is a built-in check, not a policy rule, so `prismor allow` cannot lift it.",
        "1. Run it yourself in a terminal outside the agent session — Prismor "
        "governs agent tool calls, not you.",
    ]
    if org_managed:
        steps.append('2. Or ask an admin: prismor exempt request --reason "<why>"')
    return steps


def _rule_override_steps(rule_id: str, finding: Dict[str, Any], workspace: Optional[Path],
                         request: Optional[Dict[str, Any]] = None) -> List[str]:
    """The standard narrow-to-broad ladder for an ordinary policy rule.

    Each rung is a command rather than a paste of YAML: the paste is what makes
    "just turn Prismor off" the easier option, and the whole point of printing
    an unblock path is that the narrow one should be the easy one.
    """
    path = _policy_path(workspace)
    pattern = _evidence_pattern(rule_id, finding)
    steps: List[str] = []
    by_call = _call_command(rule_id, request)
    if by_call:
        steps += [f"1. Always allow this exact command:  {by_call}",
                  "   (add --expires 30m to make it temporary)"]
    elif pattern:
        steps.append(
            f"1. Allow only this case:  prismor allow {rule_id} "
            f"--pattern {_shell_single_quoted(pattern)}"
        )
        steps.append(
            "   (add --expires 30m to make it temporary)"
        )
    elif rule_id == "pii-ner":
        steps.append(
            f"1. Stop flagging one value (a product or team name):  add it to "
            f"settings.pii.allow_list in {path}"
        )
    else:
        steps.append(
            f"1. Allow only this case:  prismor allow {rule_id} --pattern '<literal to allow>'"
        )
    steps += [
        f"2. Or keep the rule but stop it blocking (still reported):  prismor allow {rule_id} --observe",
        f"3. Or turn it off in this repo:  prismor allow {rule_id} --off --yes",
        f"   Each writes {path}; `prismor allow --list` shows what you have added, "
        f"and `prismor allow --undo <id>` removes one.",
        "Then verify without re-running the agent: prismor check '<your command>'",
    ]
    return steps


def _no_window_note(rule_id: str, finding: Dict[str, Any],
                    unlock_workspace: Optional[Path]) -> List[str]:
    """Say so when no ``prismor unlock``, from any folder, would let this call run."""
    from prismor.runtime.unlock import may_lift
    from prismor.runtime.unlock_scope import UNPLACED
    if unlock_workspace != UNPLACED or not may_lift(rule_id, str(finding.get("evidence") or "")):
        return []
    return [
        "No unlock covers this call, from any folder: Prismor cannot tell from the command whose "
        "settings it changes. Agent: do not ask for one; tell the user. A window can only cover a "
        "command that names the file it changes by its full path.",
    ]


def _other_window_note(rule_id: str, finding: Dict[str, Any],
                       unlock_workspace: Optional[Path]) -> List[str]:
    """Say so when a window is open but scoped to a folder this call is not in.

    Not for what no window lifts (its credential, the trail): there "unlock
    this folder" would be a dead end.
    """
    if unlock_workspace is None:
        return []
    try:
        from prismor.runtime import unlock as _unlock
        if not _unlock.may_lift(rule_id, str(finding.get("evidence") or "")):
            return []
        grant = _unlock.active_state()
        if not grant or _unlock.is_open(unlock_workspace):
            return []
    except Exception:
        return []
    return [
        f"An unlock window is open, but it covers {grant.get('workspace')} and this call "
        f"changes {unlock_workspace}. Agent: do not work around it; tell the user. "
        f"If they want this folder unlocked, they run  prismor unlock  from {unlock_workspace}.",
    ]


def _self_protection_steps(rule_id: str, workspace: Optional[Path]) -> List[str]:
    """Blocks on the rules Prismor uses to guard itself.

    These are the only blocks whose answer is a password. Everything else can be
    relaxed from the command line; if this one could be too, an agent that hit
    any other rule could simply relax this one first and then that one.
    """
    # Say which state this machine is in. "Set a password if you haven't" left
    # the agent guessing, and it guessed "just run prismor unlock", which on a
    # fresh install only prints that no password exists.
    try:
        from prismor.runtime import unlock as _unlock
        configured = _unlock.is_configured()
    except Exception:
        configured = True
    if configured:
        let_agent = ("2. To let the agent do it: open a short window with  prismor unlock  "
                     "(you will be asked for your Prismor password; the window is 3 minutes "
                     "by default), then have the agent retry.")
    else:
        let_agent = ("2. To let the agent do it: no unlock password is set on this machine yet. "
                     "In your own terminal run  prismor unlock --set-password  once, then  "
                     "prismor unlock  (a 3-minute window), then have the agent retry.")
    return [
        f"{rule_id} guards Prismor's own configuration, so it cannot be relaxed "
        "with `prismor allow`.",
        "1. If a person asked for this: run it yourself in your own terminal — "
        "Prismor governs agent tool calls, not you.",
        let_agent,
    ]


def _floor_steps(rule_id: str, finding: Dict[str, Any], enrolled: bool,
                 request: Optional[Dict[str, Any]] = None) -> List[str]:
    """Floor rules: say so, then give the outs that actually exist."""
    # A second line is the engine's own spelling of the command (what `bash -c`
    # or a Python argument list runs). Each needs an exception of its own.
    literals = [_evidence_pattern(rule_id, {**finding, "evidence": line})
                for line in dict.fromkeys(str(finding.get("evidence") or "").strip().split("\n"))]
    quoted = [_shell_single_quoted(p) for p in literals if p]
    if len(quoted) != len(literals) or len(quoted) > 3:
        quoted = ["'<literal>'"]
    by_call = _call_command(rule_id, request)
    steps = [
        f"{rule_id} is a floor rule — `enabled: false`, `mode: observe` and "
        "`disable_patterns` are ignored for it in every policy layer, so editing "
        "policy.yaml will not clear this block.",
        *([f"0. Always allow this exact command (allowlists do apply to floor rules):  {by_call} --yes",
           "   (add --expires 30m to make it temporary)"] if by_call else [
            f"0. Allow just this one case (allowlists do apply to floor rules):  "
            f"prismor allow {rule_id} --pattern {quoted[0]} --yes",
            *(f"   and  prismor allow {rule_id} --pattern {q} --yes" for q in quoted[1:]),
            "   (the pattern must be the whole command or the whole script line; part of one is ignored)",
        ]),
    ]
    # Only quote the pattern when a human could actually read it — the core
    # rules carry multi-line lookahead regexes that fill a screen and tell the
    # reader nothing the title did not.
    pattern = str(finding.get("pattern") or "")
    if pattern and len(pattern) <= _MAX_READABLE_PATTERN:
        steps.append(f"1. Narrow the action so it stops matching: {pattern}")
    else:
        steps.append(
            "1. Narrow the action so it stops matching — see what the rule covers "
            f"with: prismor policy show | grep {rule_id}"
        )
    steps.append(
        "2. Or run it yourself in a terminal outside the agent session — Prismor "
        "governs agent tool calls, not you."
    )
    if enrolled:
        # Only on an org-managed workspace: org exemptions do not reach any
        # other. A repo exemption never lifts a floor rule; an exact-call
        # allow on the console event does.
        steps.append(
            "3. Or ask an org admin to allow this exact call: in the Prismor "
            "console, open this blocked event and pick Allow -> This exact call."
        )
    return steps


def policy_locked(workspace: Optional[Path], org_managed: bool) -> bool:
    """True where `prismor allow` refuses (store.is_policy_editable): an org's
    signed policy governs this workspace, so local allow, unlock and policy
    edits cannot clear a block."""
    if not org_managed:
        return False
    try:
        from prismor.runtime.store import is_policy_editable
        return not is_policy_editable(workspace).get("editable", True)
    except Exception:
        return False


def _report_url(finding: Dict[str, Any], session_id: Optional[str], enrolled: bool) -> Optional[str]:
    """The console link for this event, when the console has it (see _review_lines)."""
    if not enrolled or not finding.get("eventId") or not finding.get("onConsole"):
        return None
    try:
        from prismor.runtime.enterprise import fp_report as _fp
        return _fp.review_url(finding["eventId"], session_id)
    except Exception:
        return None


def _exact_call_request(finding: Dict[str, Any], session_id: Optional[str], enrolled: bool) -> List[str]:
    """How a floor block gets an admin's exact-call allow: the report puts the
    event in the console's review queue, where Allow -> This exact call is the
    grant (a rule exemption pinned to this command). A repo exemption from
    `prismor exempt request` never lifts a floor rule."""
    url = _report_url(finding, session_id, enrolled)
    if url:
        lines = [
            "2. Or an admin allows this exact call. Agent: ask for it with",
            f'     prismor report-fp {finding["eventId"]} --reason "<why it is safe>"',
            f"   then give the user this link; the admin picks Allow -> This exact call there: {url}",
        ]
    else:
        lines = ["2. Or ask an org admin to allow this exact call: in the Prismor console, open "
                 "this blocked event and pick Allow -> This exact call."]
    try:
        from prismor.runtime.enterprise import remote_policy as _remote
        if _remote.current_full_capture() is False:
            lines.append("   Your org does not record call text (full capture is off), so the console "
                         "may have no exact call to allow. If it has none, step 1 is the way.")
    except Exception:
        pass
    return lines


def _retry_lines(rule_id: str) -> List[str]:
    lines = [
        "After the user says it is allowed: wait 30 seconds (the next policy check), then retry "
        "the same call unchanged. An exact-call allow matches only that command, whitespace aside. "
        "`prismor doctor` pulls now and lists the exemptions this device has.",
    ]
    try:
        from prismor.runtime.enterprise import exemption_status as _exs
        note = _exs.unmatched_note(rule_id)
        if note:
            lines.append(note)
    except Exception:
        pass
    return lines


def _managed_steps(rule_id: str, finding: Dict[str, Any], session_id: Optional[str],
                   enrolled: bool) -> List[str]:
    """Only the ways out that work in an org-managed workspace."""
    steps = [
        "This workspace is managed by your organization: `prismor allow`, "
        "`prismor unlock` and local policy edits do not apply here.",
        "1. The user can run it in their own terminal, outside the agent session — "
        "Prismor governs agent tool calls, not people.",
    ]
    if is_floor(finding):
        steps += _exact_call_request(finding, session_id, enrolled)
    else:
        steps.append('2. Or ask an admin to relax it for this repo: prismor exempt request --reason "<why>"')
    return steps + _retry_lines(rule_id)


def _console() -> Dict[str, Any]:
    """The org console's address and this person's role in it.

    Comes from ``settings.console`` in the signed org policy (the console adds
    it per device), so a link in a block message is one the org itself vouched
    for. Falls back to the enrolled identity's API base with no role. Empty
    when the machine is not connected to an org.
    """
    try:
        from prismor.runtime.enterprise import identity as _identity
        from prismor.runtime.enterprise import remote_policy as _remote

        pol = _remote.verify_and_load() or {}
        block = (pol.get("settings") or {}).get("console") or {}
        url = str(block.get("url") or "").rstrip("/")
        if not url:
            ident = _identity.load_identity() or {}
            url = str(ident.get("api_base") or "").rstrip("/")
        if not url.startswith(("https://", "http://")):
            return {}
        return {
            "url": url,
            "role": str(block.get("role") or "").upper(),
            "policy_id": block.get("policy_id"),
            "policy_name": block.get("policy_name"),
        }
    except Exception:
        return {}


def _console_links(console: Dict[str, Any], host: str) -> List[str]:
    """Where to act in the console, matched to what this person may do there.

    An admin is pointed at the policy itself (fastest fix) and the Requests
    queue; anyone else at the page that shows their own requests' status. The
    console enforces roles regardless — this only avoids handing a member a
    link that bounces them.
    """
    url = console.get("url")
    if not url:
        return []
    if console.get("role") in ("OWNER", "ADMIN"):
        where = (f"{url}/admin/policies?policy={console['policy_id']}"
                 if console.get("policy_id") else f"{url}/admin/policies")
        name = f" “{console['policy_name']}”" if console.get("policy_name") else ""
        return [
            f"   You are an admin of this org, so you can allow {host} yourself: "
            f"open{name} → Network egress:  {where}",
            f"   Pending requests from your team:  {url}/admin/policies?section=requests",
        ]
    return [f"   Track your request:  {url}/dashboard?tab=mypolicy#access-requests"]


def _egress_steps(
    rule_id: str,
    finding: Dict[str, Any],
    workspace: Optional[Path],
    enrolled: bool,
) -> List[str]:
    """Egress blocks: who owns the verdict decides what can lift it.

    When the org's signed policy carries settings.egress it replaces the local
    block wholesale, so `prismor egress allow` would write a file the next
    evaluation ignores. The only real path is the org: request the host, an
    admin approves it in the console, and it lands in the next policy pull.
    """
    host = str(finding.get("egressHost") or "<host>")
    if re.search(r"[$`\s;&|()]", host):
        # Built by the shell when the command runs (`https://$(...)`). No entry
        # can name it, and pasting it into a command would run what is inside.
        return [
            "Prismor cannot read one fixed host name from this command (the shell may fill "
            "part of it in), so no allow entry can match it.",
            "1. Write the host name out in full, with no `$` or backtick touching it.",
            "2. Or run the call yourself in a terminal outside the agent session.",
        ]
    request = f'prismor egress request {host} --reason "<why you need it>"'
    request_where = (
        "   It appears in your org's Prismor console under Policy → Requests. "
        f"When an admin approves it, {host} is added to the org's egress "
        "allowlist and reaches this device within ~30s — then retry. "
        "(The agent may file this request for you.)"
    )

    console = _console() if enrolled or finding.get("egressSource") == "remote" else {}
    links = _console_links(console, host)

    if finding.get("egressSource") == "remote":
        if rule_id == "egress-deny":
            lead = (f"Your org's network egress policy explicitly denies {host}. "
                    "Only an org admin can change that.")
        else:
            lead = (f"Your org's network egress policy does not allow {host}. "
                    "Local `prismor egress allow` does not apply here — the org "
                    "policy replaces this device's egress settings.")
        return [
            lead,
            f"1. Request access:  {request}",
            request_where,
            *links,
            f"2. Or ask a Prismor admin to add {host} under Policy → Network "
            "egress in the console.",
            "3. Or run the call yourself in a terminal outside the agent session.",
        ]

    if rule_id == "egress-deny":
        first = (
            "1. This destination matches an entry in settings.egress.deny. "
            "Find it with `prismor egress show`, then: prismor egress rm <entry>"
        )
    else:
        first = f"1. Allow this destination:  prismor egress allow {host}"
    steps = [
        first,
        "2. Or keep checking but stop blocking (still reported):  prismor egress mode observe",
        f"Each writes {_policy_path(workspace)}; check a command first with: "
        f"prismor egress test {host}",
    ]
    if enrolled:
        steps += [
            f"3. Or ask your org to allow it for everyone:  {request}",
            request_where,
            *links,
        ]
    return steps


def _subsystem_steps(
    rule_id: str,
    finding: Dict[str, Any],
    workspace: Optional[Path],
    session_id: Optional[str],
    enrolled: bool = False,
) -> Optional[List[str]]:
    """Steps for blocks that policy.yaml does not govern. None = not one of these."""
    if rule_id == "agent-disabled":
        # Not a policy rule: a kill switch in agents.yaml or the org control
        # plane, hardcoded to enforce. An allowlist would do nothing. The
        # finding's own remediation already names the layer that pulled it
        # (local / org / both), and only that layer can lift it — so defer to
        # it rather than invent a second, vaguer answer.
        steps = ["This agent is paused — every tool call is blocked, not just this one."]
        remediation = str(finding.get("remediation") or "").strip()
        if remediation:
            steps.append(f"1. {remediation}")
        steps.append("2. Check which layer paused it: prismor agents list")
        return steps

    if rule_id == "org-tool-deny":
        # Org policy merges last, so `prismor allow` or agents.yaml can't lift it.
        return [
            "This tool is on your org's deny list; local overrides do not apply to it.",
            f"1. {finding.get('remediation')}",
            '2. Or ask an admin for an exemption: prismor exempt request --reason "<why>"',
        ]

    if rule_id == "iam" and finding.get("iamLoadError"):
        return [
            "An iam.yaml file cannot be read, so Prismor cannot tell what this identity may do. "
            "Only reading files is allowed until it is fixed.",
            f"1. Fix the file in your own editor: {finding['iamLoadError']}",
            "2. Check it: prismor iam list",
            "Do not run `prismor iam init` to repair it: that replaces the file and its profiles.",
        ]

    if rule_id == "iam":
        path = str((workspace / ".prismor" / "iam.yaml")) if workspace else ".prismor/iam.yaml"
        return [
            "This is an agent identity limit, not a policy rule.",
            f"1. See what this identity may do: prismor iam show $PRISMOR_AGENT_ID",
            f"2. Grant the tool in {path} (or ~/.prismor/iam.yaml) — remove it from "
            "`deny_tools`, or add it to `allow_tools`.",
            "3. Or run the agent under an identity that already has it: PRISMOR_AGENT_ID=<name>",
        ]

    if rule_id == "scoped-agent":
        sid = session_id or "<session-id>"
        if finding.get("scopeOrigin") == "operator":
            # `prismor scope edit` or a dashboard edit set operator_edited, and
            # the prompt hook stops merging into such a scope: a new prompt
            # will not widen it, and nothing here was synthesized.
            lead = ("This is a session scope that was edited by hand (prismor scope edit "
                    "or the dashboard) — it is not a policy rule and it dies with the "
                    "session. Auto-widening is off for it, so a new prompt will not "
                    "widen it.")
        else:
            lead = ("This is a session scope Prismor synthesized from your prompts so far — "
                    "it is not a policy rule and it dies with the session. Asking for the "
                    "task in a new prompt usually widens it automatically.")
        return [
            lead,
            f"1. See the scope: prismor scope show {sid}",
            f"2. Widen it by hand: prismor scope edit {sid}",
            f"3. Or drop it for this session entirely: prismor scope clear {sid}",
            "   (`latest` works in place of the session id)",
        ]

    if rule_id.startswith("tag-rule:"):
        return [
            "This is a tag-sequence rule (settings.tool_tags.rules). A human can "
            "allow one complete command or call without clearing the session's tags.",
            "1. See the rules and why tools carry each tag: prismor tags rules  /  prismor tags list",
            f"2. In your own terminal: prismor allow {rule_id} "
            "--pattern '<complete literal command or call>' --expires 30m --yes",
            "Other rules still apply. See docs/tool-tags.md for structured call arguments.",
            f"3. Remove the exception: prismor allow --undo allow-{rule_id}",
        ]

    if rule_id.startswith("tool-contract:"):
        return [
            "This is a tool contract (settings.tool_tags.contracts): the call "
            "requires something of the session label that what this session has "
            "read no longer allows. The label only narrows, so it cannot be reset "
            "from inside the session.",
            "1. See the label and the call that narrowed it: prismor tags label",
            f"2. To let this one call through, in your own terminal: prismor allow {rule_id} "
            "--pattern '<complete literal command or call>' --expires 30m --yes",
            "   The label stays where it is and every other contract still applies.",
            "3. Or do the work in a fresh session that has not read the restricted content.",
            f"4. Remove the exception: prismor allow --undo allow-{rule_id}",
        ]

    if rule_id == "tool-category-crossover":
        path = _policy_path(workspace)
        return [
            "This is the tool-category crossover guard: the session combined tool "
            "tags your policy declares incompatible. The finding cannot be "
            "downgraded once it fires, so relax the tagging instead — in "
            f"{path}, under `settings.tool_tags`:",
            "  - drop the tag from the tool that should not carry it (`tags:`), or",
            "  - narrow which tag pairs conflict (`incompatible:`), or",
            "  - `enabled: false` to turn the guard off for this repo.",
            "Start a fresh session afterwards — tags accumulate across the session.",
        ]

    if rule_id in ("egress-allowlist", "egress-deny"):
        # Egress verdicts come from settings.egress, not a policy rule, so the
        # generic `prismor allow <rule>` ladder would answer "No rule named".
        return _egress_steps(rule_id, finding, workspace, enrolled)

    if finding.get("category") == "data_boundary":
        return data_boundary_steps(finding, workspace)

    if rule_id.startswith(("codex-cloak-", "antigravity-cloak-")):
        agent = "Codex" if rule_id.startswith("codex-") else "Antigravity"
        return [
            f"This is secret cloaking, not a policy rule — {agent} hooks cannot "
            "rewrite a Bash command or scrub its output, so the real value would "
            "reach the process and the transcript.",
            "1. Run it through Prismor, which substitutes and scrubs: "
            "prismor cloak run -- <command>",
            "2. If the placeholder is unregistered: prismor cloak add <NAME>",
            "3. If it fired on something that is not a secret: prismor cloak list, "
            "then prismor cloak remove <NAME> to drop the bad registration.",
        ]

    return None


def data_boundary_steps(finding: Dict[str, Any], workspace: Optional[Path]) -> List[str]:
    """settings.data_boundary decides these, not a policy rule, so neither
    `prismor allow` nor an allowlist pattern can lift them (the old message
    offered both, with a pattern built from the masked value)."""
    path = _policy_path(workspace)
    host = str(finding.get("destHost") or "").strip() or "<destination host>"
    classes = list(finding.get("dataClasses") or []) or ["<class>"]
    per_class = ", ".join(f"{c}: allow" for c in classes)
    if finding.get("handoffTo") is not None:  # what an agent hands a subagent
        target = str(finding.get("handoffTo") or "") or "<subagent type>"
        return [
            "This is the data boundary on handoffs (settings.data_boundary.handoffs), not a "
            "policy rule, so `prismor allow` cannot relax it. Edit "
            f"{path}:",
            f'1. Allow this data for this subagent:  under settings.data_boundary.handoffs.per_subagent add  "{target}": {{{per_class}}}',
            "2. Or hand over a reference (a record id, a file path) instead of the value itself.",
            "3. Or keep reporting but stop blocking:  settings.data_boundary.mode: observe",
            f"Check the file with: prismor policy validate {path}  — then retry the call.",
        ]
    return [
        "This is the data boundary (settings.data_boundary), not a policy rule, "
        "so `prismor allow` cannot relax it. Edit "
        f"{path}:",
        f'1. Allow only this data to this destination:  under settings.data_boundary.per_domain add  "{host}": {{{per_class}}}',
        f'2. Or trust the destination for every class:  settings.data_boundary.trusted_domains: ["{host}"]',
        "3. Or keep reporting but stop blocking:  settings.data_boundary.mode: observe",
        f"Check the file with: prismor policy validate {path}  — then retry the call "
        "(`prismor check` does not run the data boundary).",
    ]


def unblock_steps(
    finding: Dict[str, Any],
    *,
    workspace: Optional[Path] = None,
    session_id: Optional[str] = None,
    org_managed: bool = False,
    enrolled: bool = False,
    unlock_workspace: Optional[Path] = None,
    request: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Ordered narrow-to-broad steps a human can take to clear this block.

    ``request`` is the approval request opened for this same block, if any."""
    rule_id = str(finding.get("ruleId") or "").strip()
    if not rule_id or rule_id == "unknown":
        return []

    if rule_id in _SELF_PROTECTION_RULE_IDS:
        steps = _self_protection_steps(rule_id, workspace)
        no_window = _no_window_note(rule_id, finding, unlock_workspace)
        if no_window:  # so not the step that offers one
            return no_window + [step for step in steps if not step.startswith("2. To let the agent do it")]
        return _other_window_note(rule_id, finding, unlock_workspace) + steps

    if rule_id.startswith(("tag-rule:", "tool-contract:")) and org_managed:
        return [
            "This workspace is org-managed. Ask an admin for a scoped exception: "
            'prismor exempt request --reason "<why>"',
        ]

    steps = _subsystem_steps(rule_id, finding, workspace, session_id, enrolled)
    if steps is None and policy_locked(workspace, org_managed):
        return _managed_steps(rule_id, finding, session_id, enrolled)
    by_call = _call_command(rule_id, request)
    if steps and by_call:  # tag rules and tool contracts take the complete call
        typed = f"prismor allow {rule_id} --pattern '<complete literal command or call>'"
        steps = [step.replace(typed, by_call) for step in steps]
    if steps is None and rule_id == PACKAGE_CHECK:
        return package_steps(finding, workspace)
    if steps is None and rule_id != "pii-ner" and find_rule(rule_id, workspace) is None:
        return _built_in_steps(rule_id, org_managed)
    if steps is None:
        if is_floor(finding):
            steps = _floor_steps(rule_id, finding, enrolled and org_managed, request)
        else:
            steps = _rule_override_steps(rule_id, finding, workspace, request)
            if org_managed:
                # The remote layer merges after the project layer, so a local
                # override only survives on rules the org bundle stays silent
                # about. Say which way it can fail rather than let the user
                # edit a file that gets overwritten on the next pull.
                steps.append(
                    "This workspace is org-managed: the above works only if your "
                    "org's signed policy does not pin this rule. If the block "
                    "persists after the next policy pull, ask an admin: "
                    'prismor exempt request --reason "<why>"'
                )

    return steps


def format_unblock(
    finding: Dict[str, Any],
    *,
    workspace: Optional[Path] = None,
    session_id: Optional[str] = None,
    org_managed: bool = False,
    enrolled: bool = False,
    unlock_workspace: Optional[Path] = None,
    request: Optional[Dict[str, Any]] = None,
) -> str:
    """Render the steps as a block of text, or "" when there is nothing to say."""
    # A canary drops its rule id here, so no steps name it (they never worked:
    # `prismor allow` has no such rule).
    finding = agent_view(finding)
    from prismor.runtime import system_install as _si
    if _si.is_system_managed() and not _si.is_elevated():
        # Every local way out (allow, unlock, policy edits, approvals) is the
        # admin's on a system install; listing them only sends the user into
        # permission errors.
        rule_id = str(finding.get("ruleId") or "").strip()
        lines = ["To unblock (tell the user — Prismor on this machine is managed by an administrator):",
                 "  Ask an administrator to allow it"
                 + (f" (rule: {rule_id})." if rule_id else ".")]
        from prismor.runtime.enterprise import identity as _ident
        if enrolled and _ident.load_identity() is not None:
            lines.append('  Or ask your org for an exception: prismor exempt request --reason "<why>"')
        return "\n".join(lines + _review_lines(finding, session_id, enrolled))
    steps = unblock_steps(
        finding,
        workspace=workspace,
        session_id=session_id,
        org_managed=org_managed,
        enrolled=enrolled,
        unlock_workspace=unlock_workspace,
        request=request,
    )
    once = approve_lines(request) + [RETRY_ONCE, ""] if request else []
    if not steps:
        return "\n".join(once + _review_lines(finding, session_id, enrolled)).strip("\n")
    # An unlock window only lets the agent edit LOCAL policy, which cannot lift
    # a block the org's egress policy owns — offering it there is a dead end,
    # and the one step that works (a request) is open to the agent too.
    # For a local egress block it is overkill: one `prismor egress allow
    # <host>` by the person clears it, and agents relayed the unlock offer as
    # "let me edit the policy myself" - a bigger grant than the fix needs.
    rule_id = str(finding.get("ruleId") or "").strip()
    org_egress = finding.get("egressSource") == "remote"
    is_egress = rule_id in ("egress-allowlist", "egress-deny")
    is_built_in = steps == _built_in_steps(rule_id, org_managed)
    locked = policy_locked(workspace, org_managed) and rule_id not in _SELF_PROTECTION_RULE_IDS
    by_call = _call_command(rule_id, request)
    if (by_call and request and not (locked or is_built_in or rule_id == PACKAGE_CHECK
                                     or rule_id in _SELF_PROTECTION_RULE_IDS)
            and _subsystem_steps(rule_id, finding, workspace, session_id, enrolled) is None):
        return "\n".join(_short_steps(rule_id, finding, by_call, request)
                         + _review_lines(finding, session_id, enrolled))
    header = (
        "To unblock (tell the user — only an org admin can allow this):"
        if org_egress else
        "To unblock:"
        if locked else
        "To unblock (tell the user — run one of these in your own terminal):"
        if is_egress or is_built_in else
        "To unblock (for the human at the keyboard — an agent running these is "
        "blocked unless `prismor unlock` is open):"
    )
    return "\n".join(
        once + [header] + steps
        + ([] if is_egress or locked or is_built_in else _delegate_steps(rule_id, workspace))
        # A managed floor block already makes the report its step 2.
        + ([] if locked and is_floor(finding) else _review_lines(finding, session_id, enrolled))
        + (["Do not work around the block while you wait."] if locked and is_floor(finding) else [])
    )


def _review_lines(finding: Dict[str, Any], session_id: Optional[str], enrolled: bool) -> List[str]:
    """If the block looks wrong: report it and hand the user the console link.

    The report only asks; a reviewer's label is what teaches `prismor learn`.
    Only for an event that was handed to the console (sinks._dispatch_prismor
    sets ``onConsole``). Enrollment alone is not enough: a personal workspace
    sends nothing, so its id and link lead nowhere (#1058).
    """
    event_id = finding.get("eventId")
    if not enrolled or not event_id or not finding.get("onConsole"):
        return []
    try:
        from prismor.runtime.enterprise import fp_report as _fp
        url = _fp.review_url(event_id, session_id)
    except Exception:
        url = None
    if not url:
        return []
    return [
        "",
        f'Looks like a false positive? Agent: run `prismor report-fp {event_id} --reason "<why it is safe>"`,',
        f"then give the user this link to confirm or reject it: {url}",
        "Do not work around the block while you wait.",
    ]


def _delegate_steps(rule_id: str, workspace: Optional[Path]) -> List[str]:
    """The other way out: hand the fix to the agent for a few minutes.

    Without this the window is unreachable in the ordinary case. The text above
    tells the agent these commands are the human's to run, so a careful agent
    relays them and stops — correctly — and nobody ever learns that delegating
    was an option. Observed exactly that on the first real agent run.

    Deliberately not offered for self-protection rules: those are the ones the
    window lifts, and pointing at it there would read as "unlock to let the
    agent stop me guarding myself", which is the opposite of the trade.
    """
    if rule_id in _SELF_PROTECTION_RULE_IDS:
        return []
    try:
        from prismor.runtime import unlock as _unlock
        if _unlock.org_self_edit_disabled():
            return []
        configured = _unlock.is_configured()
    except Exception:
        return []

    open_cmd = "prismor unlock" if configured else "prismor unlock --set-password"
    return [
        f"Or let the agent apply one of these itself: {open_cmd}"
        + ("" if configured else ", then prismor unlock"),
        "   Opens a short password-gated window in which it may change policy — "
        "it still cannot run the blocked action directly. Then tell it to retry.",
    ]
