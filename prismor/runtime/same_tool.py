"""One approval for a job of many similar calls that a tag rule stops.

A tag rule such as ``untrusted_content then critical_action -> block`` marks the
session, so it stops every later call of a kind, on purpose: letting the second
one through would make a retry the way around it. An approval covers one exact
call. A job of 81 calendar events therefore needed 81 approvals, each with the
password, and nobody gives those.

``prismor approvals approve <id> --same-tool --for 30m`` lets a person, in their
own terminal, approve the job instead. This module decides which later calls are
part of that job. The text may differ; everything that says where it goes, or
what it acts on, may not:

  * the same agent, session, subagent, MCP tool and rule;
  * the same arguments, and the same recipient, id, address and switch in each.
    A missing one counts as different: the server would fill in its own default;
  * nothing else on the call for Prismor to report, no text copied from a page;
  * nothing has reached the agent from another tool or agent since the approved
    call was stopped. A read of any kind, a web page or a secret, ends it.

Anything unclear is "not part of the job", which only means asking again. The
engine asks per rule, so a second rule that matches still blocks.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

MAX_SECONDS = 2 * 3600  # longest `approve --same-tool --for`

# Tools where "the same tool" says nothing about what a call does, or where each
# call destroys or runs something. Compared word by word, camelCase split.
_NEVER_TOOL = frozenset("""
delete remove drop destroy purge wipe erase clear reset revoke kill
exec execute run eval evaluate shell terminal command bash script sql query code
deploy merge publish release transfer pay payment refund charge order buy sell trade
trash terminate truncate uninstall
""".split())
_NEVER_ARG = frozenset("""
command cmd commands script sql query code expression function js javascript
shell statement program eval html xml template header headers cookie token secret password
""".split())
# Arguments that name a place, a person or an object: always compared exactly.
_WHERE = frozenset("""
to cc bcc from recipient recipients attendee attendees guest guests invitee invitees member members
user users username email emails phone number channel channels chat room group team org organization
workspace account project repo repository owner branch issue thread parent list board space folder
calendar database table page document sheet url uri link href host hostname domain address endpoint
webhook target dest destination path file files filename bucket key
visibility public private share shared sharing notify notification notifications access role roles
permission permissions scope status state mode type amount price total quantity currency
id ids uid index row rows column assignee assignees participant participants reviewer reviewers
approver approvers
""".split())
_WHEN = re.compile(r"\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,6})?)?(?:Z|[+-]\d{2}:?\d{2})?)?")
_SMALL = re.compile(r"\d{1,4}")
_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")
# A word that can name a place: an address, a handle, a channel, a web page.
_ADDRESS = re.compile(r"[@#/\\]|(?:[^\W_][\w-]*\.)+[^\W\d_]{2,}|(?:\d{1,3}\.){3}\d")
_MAX_ARGS = 64_000
_PRIVATE = frozenset({"data.secret", "private_data"})

# Bring the agent nothing from outside, so they do not end an approval.
_TAG = re.compile(r"<[A-Za-z]")  # a task notification or a relayed message, not a person typing
_LOG_TAIL = 4_000_000            # session logs reach 150 MB and a hook has seconds
_SILENT_TOOLS = frozenset({"TodoWrite", "update_plan", "mcp__ccd_turn__update_plan"})


def _words(name: str) -> Set[str]:
    return {w.lower() for w in _WORD.findall(name)}


def _fixed(value: Any, path: str, where: bool, out: Set[str], named: Set[str]) -> None:
    """Collect what must be equal in every call (``out``), and the places named
    inside sentences, which the approved call must have named too (``named``)."""
    out.add(path)
    if isinstance(value, dict):
        for k, v in value.items():
            words = _words(str(k))
            if words & _NEVER_ARG:
                raise ValueError(k)
            # A colour id is a look, not a target: a calendar job varies it.
            _fixed(v, f"{path}.{k}", where or bool(words & _WHERE and not words & {"color", "colour"}), out, named)
    elif isinstance(value, (list, tuple)):
        for v in value:
            _fixed(v, f"{path}[]", where, out, named)
    elif isinstance(value, (int, float)) and not isinstance(value, bool) and not where and abs(value) < 10_000:
        out.add(f"{path} number")
    elif isinstance(value, str) and not where:
        text = value.strip()
        parts = text.split()
        if _WHEN.fullmatch(text):
            out.add(f"{path} date")
        elif _SMALL.fullmatch(text):
            out.add(f"{path} number")
        elif len(parts) < 2:  # one word: an id, a name, a setting
            out.add(f"{path}={text}")
        else:                 # a sentence: free, but not the places it names
            out.add(f"{path} sentence")
            named.update(f"{path}={p}" for p in parts if _ADDRESS.search(p))
    else:
        out.add(f"{path}={json.dumps(value, default=str)}")


def _texts(value: Any) -> List[str]:
    if isinstance(value, dict):
        value = list(value.values())
    if isinstance(value, (list, tuple)):
        return [t for v in value for t in _texts(v)]
    return [str(value)]


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _last_other_event(workspace: Path, session_id: str, tool: str) -> Optional[str]:
    """A fingerprint of the last thing that reached the agent from anywhere but
    ``tool`` or the person, "" when there is none, None when the log cannot say."""
    from prismor.runtime.policy_engine import is_user_prompt
    from prismor.runtime.store import session_log_path
    try:
        with open(session_log_path(workspace, session_id), "rb") as log:
            start = max(0, log.seek(0, 2) - _LOG_TAIL)
            log.seek(start)
            lines = log.read().decode("utf-8", "replace").split("\n")
        for line in reversed(lines[1:] if start else lines):
            if not line.strip():
                continue
            event = json.loads(line)
            name = str((event.get("metadata") or {}).get("tool_name") or "")
            if name == tool or name in _SILENT_TOOLS or event.get("type") == "assistant_response":
                continue
            if is_user_prompt(event) and not _TAG.search(str(event.get("prompt") or "")):
                continue
            return _hash(line)
        return None if start else ""
    except (OSError, ValueError, AttributeError):
        return None


def offer(event: Dict[str, Any], *, workspace: Path, session_id: str, agent: str, rule_id: str,
          rule_tags: Iterable[str], tags: Iterable[str], findings: List[Dict[str, Any]], index: int) -> Optional[Dict[str, Any]]:
    """What an approval for this job would cover, or None when this call cannot
    be part of one. ``key`` must be equal, and ``needs`` a subset, for a later
    call to be covered (:func:`prismor.runtime.approvals_local.same_tool_grant`)."""
    from prismor.runtime.contracts import call_args
    from prismor.runtime.trifecta import UNTRUSTED, GramStore, TagLedger

    tags = set(tags)
    meta = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
    tool = str(meta.get("tool_name") or "")
    if not tool.startswith("mcp__") or event.get("type") == "shell" or _words(tool) & _NEVER_TOOL:
        return None
    if tags & {UNTRUSTED, "browser_ui"}:  # its own answers bring in new pages
        return None
    # A rule about secrets or private data exists to stop their text going out,
    # and the text is what this approval leaves open.
    if _PRIVATE & set(rule_tags):
        return None
    # Anything else Prismor has to say about this call, in any mode: a rule set
    # to observe must not turn into a way through for the one set to block.
    if any(not f.get("contextInert") and str(f.get("severity") or "").upper() != "LOW" for f in findings):
        return None
    if any(f.get("category") in ("payload-too-large", "inspection_coverage", "policy-engine-error")
           for f in findings):
        return None
    args = call_args(event)
    try:
        if not args or len(json.dumps(args, default=str)) > _MAX_ARGS:
            return None
        fixed: Set[str] = set()
        named: Set[str] = set()
        _fixed(args, "", False, fixed, named)
    except (ValueError, TypeError, RecursionError):
        return None
    # The influence check skips titles and bodies, where an agent may quote a page
    # it read. Unattended, a call that carries any of the page's text is stopped.
    if GramStore(workspace, session_id).hits("\n".join(_texts(args)), before=index):
        return None
    last = _last_other_event(workspace, session_id, tool)
    if last is None:
        return None
    return {
        "key": _hash(json.dumps([agent, session_id, str(meta.get("subagent_id") or ""), tool,
                                 rule_id, sorted(tags), sorted(fixed), last])),
        "needs": sorted(_hash(n) for n in named),
        # Told to the person at the password prompt.
        "private": bool(_PRIVATE & set(TagLedger(workspace, session_id).seen)),
    }


def granted(job: Dict[str, Any], workspace: Path) -> Optional[Dict[str, Any]]:
    """The approval that covers ``job`` right now, or None. Never where the org
    or an administrator decides, as with every local approval."""
    from prismor.runtime import approvals_local, system_install
    from prismor.runtime.enterprise import workspace_scope
    rec = approvals_local.same_tool_grant(job)
    if rec is None or workspace_scope.is_managed(workspace) or system_install.is_system_managed():
        return None
    return rec
