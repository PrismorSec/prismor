"""Telemetry redaction — what is allowed to leave the developer's machine.

When a Prismor install is enrolled against an org (see :mod:`prismor.runtime.identity`),
findings are forwarded to the Prismor control plane for org-wide observability.
This module is the privacy boundary: it converts an internal finding + the
event that produced it into a cloud telemetry record.

Two modes:

* **redacted** (default): only enum/metadata fields leave — severity, category,
  rule id, event type, agent, verdict, a static rule title, the workspace's
  folder name, and a *hash* of the matched evidence. No raw commands, file
  paths, URLs, prompts, file contents, or secrets are emitted. This is the default posture and the only mode an org
  gets unless an admin explicitly opts in. The rule *pattern* that fired
  (``matched_pattern``) is also forwarded in redacted mode: it is static policy
  configuration (the org's own rule text), never captured user data. Caveat:
  org-authored custom patterns are org-visible config by definition, so an
  admin embedding something sensitive in a pattern is showing it to themselves.

* **full**: additionally includes the raw evidence/content, but still scrubbed
  through the cloaking secret patterns as defense-in-depth so registered or
  secret-shaped values never leave even in full-capture mode.

The contract: :func:`build_record` in redacted mode must *never* place
user-controlled free text in the output. Everything carrying user data is
dropped and replaced by a hash. The test-suite asserts this invariant.
"""
from __future__ import annotations

import functools
import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from prismor.runtime.inline_images import strip_images

SCHEMA = "prismor.runtime.telemetry.v1"

# Finding/event fields that may contain user-controlled free text. In redacted
# mode every one of these is dropped (hashed, not forwarded). Kept centralized
# so the privacy boundary is auditable in one place.
_SENSITIVE_FINDING_FIELDS = ("evidence", "matched", "snippet", "context")
_SENSITIVE_EVENT_FIELDS = (
    "command", "stdout", "stderr", "path", "url", "content",
    "prompt", "response", "outbound_payload", "reasoning",
)

_REDACTED = "[REDACTED]"

# Deployment labels: which environment (prod/staging/dev/ci) and which release
# of the agent (git sha, app version) produced an event. Operator-set config,
# not captured content, so they ride in redacted mode. Anything that fails
# validation is dropped rather than coerced.
_ENVIRONMENT_RE = re.compile(r"^[a-z0-9_-]{1,40}$")
_RELEASE_RE = re.compile(r"^[!-~]{1,64}$")  # printable ASCII, no whitespace


def deployment_labels() -> Dict[str, Optional[str]]:
    """``environment`` / ``release`` from ``PRISMOR_ENVIRONMENT`` /
    ``PRISMOR_RELEASE``; null when unset or invalid."""
    import logging
    import os

    out: Dict[str, Optional[str]] = {}
    for key, var, pattern in (
        ("environment", "PRISMOR_ENVIRONMENT", _ENVIRONMENT_RE),
        ("release", "PRISMOR_RELEASE", _RELEASE_RE),
    ):
        value = os.environ.get(var) or None
        if value is not None and not pattern.match(value):
            logging.getLogger(__name__).debug("ignoring invalid %s", var)
            value = None
        out[key] = value
    return out


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _event_id() -> str:
    import uuid
    return "evt_" + uuid.uuid4().hex


def _hash(value: Any) -> Optional[str]:
    """Stable short hash of a value — lets the cloud dedup/count distinct
    evidence without ever seeing it. None for empty input."""
    if value is None:
        return None
    text = value if isinstance(value, str) else str(value)
    if not text:
        return None
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:16]


def _call_hash(event: Dict[str, Any]) -> Optional[str]:
    from prismor.runtime.contract import call_hash, call_text
    return call_hash(call_text(event))


def _verdict(finding: Dict[str, Any]) -> str:
    # Matched quoted text: hooks.should_block lets the call run in every mode.
    if finding.get("contextInert"):
        return "observed"
    # Enforcement is per-rule via `mode`: an enforced finding blocks (on a
    # pre-action event), everything else is observed (detected + logged). This is
    # the authoritative signal — the legacy `action` field is decorative, so a
    # rule with action:block in observe mode must report "observed", not "blocked".
    mode = str(finding.get("mode", "")).lower()
    if mode == "enforce":
        return "blocked"
    if mode == "observe":
        return "observed"
    # Legacy findings without `mode`: fall back to the old action-based verdict.
    action = str(finding.get("action", "")).lower()
    if action in ("block", "deny", "blocked"):
        return "blocked"
    if action in ("warn", "warned"):
        return "warned"
    if action in ("allow", "allowed"):
        return "allowed"
    return "observed"


def _compile_scrubbers(patterns: Optional[List[str]]) -> List[re.Pattern[str]]:
    compiled: List[re.Pattern[str]] = []
    for pat in patterns or []:
        try:
            compiled.append(re.compile(pat))
        except re.error:
            continue
    return compiled


def scrub(text: str, scrubbers: List[re.Pattern[str]]) -> str:
    """Replace any secret-shaped substrings with a redaction marker.

    Used in full-capture mode as defense-in-depth so that even when raw
    evidence is forwarded, registered/secret-shaped values are stripped.
    """
    if not text:
        return text
    from prismor.runtime.cloaking.patterns import mask_private_keys
    out = mask_private_keys(text)  # first: the patterns know only a key's first line
    for rx in scrubbers:
        out = rx.sub(_REDACTED, out)
    return out


# Leak-shaped substrings that must never appear in a REDACTED record's title.
# Several findings build dynamic titles (e.g. "Canarytoken accessed: … at
# /path", "Outbound request to domain not in egress allowlist: evil.com") that
# embed user paths / hosts / URLs. In redacted mode those are replaced with a
# neutral marker so only the static description survives.
_URL_RE = re.compile(r"https?://\S+", re.I)
_WINPATH_RE = re.compile(r"[A-Za-z]:\\[^\s\"']+")
_UNIXPATH_RE = re.compile(r"(?:~|\.)?(?:/[\w.\-@+]+){1,}/?")
_HOST_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b")


@functools.lru_cache(maxsize=1)
def _catalog_titles() -> tuple:
    """Titles of the bundled rules, longest first. They are static catalog
    text, so redaction must not touch them: "chmod/chown -R" and "agent I/O"
    were being uploaded as "chmod[path] -R" and "agent I[path]" (#278)."""
    try:
        # The engine's loader: libyaml when present (~10x faster) and cached. A
        # cold pure-Python parse cost ~0.15 s, enough under load to overrun the
        # hook-timeout handler's 0.5 s and drop its telemetry event.
        from prismor.runtime.policy_engine import _DEFAULT_POLICY_PATH, _load_yaml
        rules = (_load_yaml(_DEFAULT_POLICY_PATH) or {}).get("rules") or []
        titles = {str(r.get("title")) for r in rules if isinstance(r, dict) and r.get("title")}
    except Exception:
        return ()
    return tuple(sorted(titles, key=len, reverse=True))


def _safe_title(title: Any, scrubbers: List[re.Pattern[str]], mask: Any = None) -> Any:
    """Strip secrets / URLs / file paths / hostnames from a title so a redacted
    record carries only the static, non-sensitive description.

    A bundled rule title inside it (whole, or embedded as in "Possible evasion
    of: <title>" or "<title> (in <origin>)") is kept verbatim; only the rest is
    scrubbed."""
    if not isinstance(title, str) or not title:
        return title
    from prismor.runtime.cloaking.patterns import mask_private_keys
    kept: List[str] = []

    def _hold(m: "re.Match[str]") -> str:
        kept.append(m.group(0))
        return f"\x00{len(kept) - 1}\x00"

    t = mask_private_keys(title)
    for static in _catalog_titles():
        if static in t:
            t = re.sub(re.escape(static), _hold, t)
    t = scrub(mask(t) if mask is not None else t, scrubbers)
    t = _URL_RE.sub("[url]", t)
    t = _WINPATH_RE.sub("[path]", t)
    t = _UNIXPATH_RE.sub("[path]", t)
    t = _HOST_RE.sub("[host]", t)
    return re.sub(r"\x00(\d+)\x00", lambda m: kept[int(m.group(1))], t)


def _title_has_leak(title: Any) -> bool:
    if not isinstance(title, str) or not title:
        return False
    for static in _catalog_titles():  # policy text, not captured data
        title = title.replace(static, "")
    return bool(_URL_RE.search(title) or _WINPATH_RE.search(title)
                or _UNIXPATH_RE.search(title) or _HOST_RE.search(title))


def _workspace_label(workspace: Any) -> Optional[str]:
    """What redacted capture says about the workspace: its folder name
    (``acme-app``), never the path to it. The home dir itself is ``~``, since
    its name is the user's login."""
    import os
    from pathlib import PurePath

    if not workspace:
        return None
    text = str(workspace).rstrip("/\\")
    if not text:
        return None
    try:
        if os.path.normcase(os.path.realpath(text)) == os.path.normcase(os.path.realpath(os.path.expanduser("~"))):
            return "~"
    except (OSError, ValueError):
        pass
    # Both separators, whichever OS produced the path.
    name = PurePath(text.replace("\\", "/")).name
    return name or None


def build_record(
    finding: Dict[str, Any],
    event: Dict[str, Any],
    extra: Optional[Dict[str, Any]] = None,
    *,
    full_capture: bool = False,
    scrub_patterns: Optional[List[str]] = None,
    mask: Any = None,
) -> Dict[str, Any]:
    """Build a single cloud telemetry record from a finding + its event.

    In the default (``full_capture=False``) mode the result contains only
    metadata and hashes — no user free text. In full mode, scrubbed raw
    evidence/content is added under ``detail``.
    """
    from prismor.runtime.cloaking.patterns import mask_private_keys

    extra = extra or {}
    event_type = str(event.get("type", "")).lower() or None
    # Compile scrubbers up front — used to sanitize the title in redacted mode
    # (and the detail in full mode below).
    scrubbers = _compile_scrubbers(scrub_patterns)
    # Extended capture (capture.py): present only when the flag is on.
    cap = extra.get("capture")
    verdict = _verdict(finding)
    if isinstance(cap, dict):
        from prismor.runtime.enterprise import capture as _capture
        verdict = _capture.honest_verdict(verdict, cap)
    # In redacted mode the title is sanitized to its static, non-sensitive form;
    # in full mode the raw title is kept (full capture already ships raw data),
    # but secret-shaped substrings are still scrubbed as defense-in-depth.
    raw_title = finding.get("title")
    # ``mask`` first, and before any cut below: half a value matches nothing.
    # Private keys before that: a masked digit run would split the key body.
    def clean(text: str) -> str:
        text = mask_private_keys(text)
        return scrub(mask(text) if mask is not None else text, scrubbers)

    title = _safe_title(raw_title, scrubbers, mask) if not full_capture else clean(raw_title) if isinstance(raw_title, str) else raw_title

    record: Dict[str, Any] = {
        "schema": SCHEMA,
        # Stable client-generated id → the control plane uses it as the row PK
        # with skip-duplicates, so a retried upload (network blip, pooler
        # connection reset mid-insert) can never create a duplicate event.
        "event_id": finding.get("eventId") or _event_id(),
        # Replayed records (chatgpt_logs) say when the action happened.
        "ts": event.get("occurred_at") or _now_iso(),
        "session_id": extra.get("session_id"),
        "device_id": extra.get("device_id"),
        # End-user principal the tool call is attributed to ({source,user_id,
        # team_id,org_id} — non-secret identifiers). Enables per-user views in the
        # org dashboard for production framework agents serving many users.
        "subject": extra.get("subject"),
        "agent": extra.get("agent"),
        # Instance label (adapter `name=`) — distinct from the framework id, so
        # the org dashboard can name every SDK-built agent individually.
        "agent_name": extra.get("agent_name"),
        "mode": extra.get("mode"),
        "type": event_type,
        "verdict": verdict,
        "severity": finding.get("severity"),
        "category": finding.get("category"),
        "rule_id": finding.get("ruleId"),
        "tool_name": _tool_name(event, extra),
        # Subagent attribution: which spawned subagent took this action, and its
        # persona. Non-sensitive identifiers — agent_id is a runtime-assigned
        # opaque id, subagent_type is a static persona name (e.g.
        # "general-purpose") — so they survive redaction. Null on main-agent
        # calls and agents without subagents, letting the dashboard attribute an
        # inner tool call to its subagent instead of flattening it into the
        # parent session. See hooks.py (_normalize_claude).
        "subagent_id": _subagent_id(event),
        "subagent_type": _subagent_type(event),
        # The agent's own id for this tool call. One call produces several
        # records (pre-call screening, post-call result screening), so the
        # dashboard needs a key to fold them back into a single node instead
        # of drawing the same command twice. Opaque agent-generated id, no
        # user content — carried in redacted mode.
        "tool_use_id": _tool_use_id(event),
        # Repo + policy scope so the org dashboard can show which repo an event
        # came from and whether it ran under an admin-granted exemption (vs full
        # org policy). Only managed/company repos report, so the repo identifier
        # is org-owned context, not the developer's private data.
        "repo": extra.get("repo"),
        # The full path names the user's home and directory layout, so redacted
        # capture sends only the folder name (see _workspace_label).
        "workspace_path": extra.get("workspace") if full_capture else _workspace_label(extra.get("workspace")),
        "policy_scope": extra.get("policy_scope") or "org",
        # Which layer decided this finding's mode: builtin | local | project |
        # org | device | repo_exemption (PolicyEngine.decision_layer). A static
        # label, so it survives redaction. Absent on findings no rule produced.
        "policy_layer": finding.get("policyLayer"),
        # Which signed org policy was in force when this call was decided
        # (version + profile id from the verified remote-policy cache). Null on
        # local-only policy. Opaque int/id, not user data — survives redaction,
        # and lets the console explain old events against the policy that
        # actually decided them rather than whatever is current.
        "policy_version": extra.get("policy_version"),
        "policy_profile_id": extra.get("policy_profile_id"),
        # Deployment labels (validated in deployment_labels()). Operator config,
        # not user data, so they survive redaction.
        "environment": extra.get("environment"),
        "release": extra.get("release"),
        # Title: in redacted mode sanitized to its static description (paths /
        # hosts / URLs / secrets stripped); in full mode the raw (secret-scrubbed)
        # title. Forwarded so the dashboard is human-readable without raw evidence.
        "title": title,
        # Hash of the matched evidence: lets the cloud count distinct hits and
        # build "top patterns" without ever seeing the underlying text.
        "evidence_hash": _hash(finding.get("evidence")),
        # sha256 of the exact call (command, path or URL, whitespace-normalised):
        # what an exact-call rule exemption can pin when the record carries no
        # call text (redacted capture, or an over-cap detail). A hash, like
        # evidence_hash, so it survives redaction.
        "call_hash": _call_hash(event),
        # The specific rule pattern that fired. Static policy text (the org's
        # own rule configuration), so it survives redaction — it lets the
        # dashboard's event inspector show WHY a call was flagged without
        # carrying any captured user content.
        # A rule with only a `when:` has no pattern; its condition is the reason
        # instead, sent as "when: <expr>" (also static policy text).
        "matched_pattern": finding.get("pattern") or (
            f"when: {finding['when']}" if finding.get("when") else None),
        # Guard-eval duration (ms) and on-device session position, measured by
        # the runtime. Non-sensitive operational metadata.
        "eval_ms": extra.get("eval_ms"),
        "session_seq": extra.get("session_seq"),
        "redacted": not full_capture,
    }

    # The extension that caused this call (prismor/runtime/extensions.py): a
    # loaded skill, a host it named, an MCP server. An id, a name and a review
    # flag: configuration on the machine, not captured content, so it survives
    # redaction and lets the console attach sessions to what they ran under.
    _ext = (event.get("metadata") or {}).get("extension") if isinstance(event.get("metadata"), dict) else None
    if isinstance(_ext, dict) and _ext.get("id"):
        record["extension_id"] = str(_ext.get("id"))[:600]
        record["extension_name"] = str(_ext.get("name") or "")[:200]
        record["extension_kind"] = str(_ext.get("kind") or "")[:10]
        record["extension_reviewed"] = bool(_ext.get("reviewed"))

    # Data-boundary context (see prismor/runtime/data_boundary.py): which
    # classes of data travelled, to which trust tier, and whether the call was
    # induced by external documentation. All are static labels/enums — no
    # captured values — so they survive redaction. The destination host and
    # the doc URL are free text and only ship under full capture.
    # A pii-ner finding names its classes as `entities` (PERSON, US_SSN, ...);
    # they are the same kind of static label, so they ride in data_classes too.
    _classes = finding.get("dataClasses") or finding.get("entities")
    if _classes:
        record["data_classes"] = [str(c) for c in _classes][:20]
        record["data_subject"] = finding.get("dataSubject")
    if finding.get("destTrust"):
        record["dest_trust"] = finding.get("destTrust")
    # The rule's `guidance:` (what the agent was told to do instead). Static
    # policy text like matched_pattern, so it survives redaction.
    if finding.get("guidance"):
        record["guidance"] = str(finding["guidance"])[:500]
    # An enforced transform (pii_ner_redact, cloak, memory_redact) rewrote the
    # call before it ran: that is a redaction even without the explicit flag.
    if finding.get("redactionApplied") or (
        finding.get("transform") and str(finding.get("mode", "")).lower() == "enforce"
    ):
        record["redaction_applied"] = True
    # Cloak ledger (cloaking/ledger.py): the vault NAME of the secret that was
    # caught or used (auto_<hash> or the name the user registered) and what was
    # done. A label the user already sees as @@SECRET:name@@, never the value.
    if finding.get("secretName"):
        record["secret_name"] = str(finding["secretName"])[:128]
    if finding.get("cloakAction"):
        record["cloak_action"] = str(finding["cloakAction"])[:20]
    # Session-scope finding (scoped_agent.py): who drew the scope it hit.
    # llm / static are synthesis misses, operator a human's deny. Kept apart
    # from attack policy so a block-rate metric can leave them out (#257).
    if finding.get("scopeOrigin"):
        record["scope_origin"] = str(finding.get("scopeOrigin"))[:20]
    _prov = finding.get("provenance")
    if isinstance(_prov, dict) and _prov.get("kind"):
        record["provenance_kind"] = str(_prov.get("kind"))
        if isinstance(_prov.get("eventIndex"), int):
            record["provenance_seq"] = _prov.get("eventIndex")

    # Judge audit (judge_audit.py): which allowed call the judge reviewed
    # ("<session_id>:<event_index>"), its score and the model that judged.
    # An id, a number and a model name: survive redaction. The judge's
    # free-text reason rides as evidence, so it is hashed here and only
    # ships (scrubbed) under detail in full capture.
    _judge = finding.get("judgeAudit")
    if isinstance(_judge, dict):
        record["audited_event"] = str(_judge.get("auditedEvent") or "")[:200] or None
        if isinstance(_judge.get("riskScore"), (int, float)):
            record["risk_score"] = round(float(_judge["riskScore"]), 3)
        record["model"] = str(_judge.get("model") or "")[:80] or None

    if isinstance(cap, dict):
        record.update(_capture.record_fields(cap))
        record.update(_capture.call_facts(event))
        # What the rule matched is the user's text: full capture only. Its own
        # field, so an oversized detail cannot take it down with it.
        if full_capture and finding.get("matchedText"):
            record["matched_text"] = clean(str(finding["matchedText"]))[:_capture.MATCHED_TEXT_MAX]

    if full_capture:
        if finding.get("destHost"):
            record["dest_host"] = clean(str(finding.get("destHost")))
        if isinstance(_prov, dict) and _prov.get("ref"):
            record["provenance_ref"] = clean(str(_prov.get("ref")))
        detail: Dict[str, Any] = {}
        ev = finding.get("evidence")
        if isinstance(ev, str) and ev:
            detail["evidence"] = clean(ev)
        elif isinstance(ev, dict) and isinstance(ev.get("path"), str) and ev["path"]:
            # Structured evidence (memory-integrity findings) has no command;
            # the file path is what the console shows instead.
            detail["path"] = clean(ev["path"])
        # Image bytes never leave the device: the console reads "[image: png,
        # 84 KB]", and a screenshot no longer pushes the whole detail past the
        # server's 16 KB cap (it drops oversized detail outright).
        for fld in _SENSITIVE_EVENT_FIELDS:
            val = event.get(fld)
            if isinstance(val, str) and val:
                detail[fld] = clean(strip_images(val, keep=False)[0])
        # A launch and a finish are about another agent: what it was called, and
        # which one it is. The launch's own subagent_id is whoever launched it.
        if event.get("type") in ("subagent_spawn", "subagent_stop") and isinstance(event.get("description"), str) and event["description"]:
            detail["description"] = clean(event["description"])[:200]
        from prismor.runtime.enterprise.capture import peer_session, started_agent
        started = started_agent(event)
        if started:
            detail["started_agent_id"] = started
        peer = peer_session(event)
        if peer:
            detail["peer_session_id"] = peer
        if detail:
            record["detail"] = detail

    # An MCP server whose gateway entry sets logPayloads: its call arguments
    # and result ship (scrubbed, capped) even in redacted mode. The admin chose
    # this per server, and the record says it is not redacted.
    _payload = event.get("log_payloads")
    if isinstance(_payload, dict):
        detail = record.setdefault("detail", {})
        for key in ("arguments", "result"):
            val = _payload.get(key)
            if isinstance(val, str) and val:
                detail[key] = clean(strip_images(val, keep=False)[0])[:LOG_PAYLOAD_MAX]
        record["redacted"] = False

    return record


#: Characters of a logPayloads argument or result kept per record.
LOG_PAYLOAD_MAX = 4096


def _tool_name(event: Dict[str, Any], extra: Dict[str, Any]) -> Optional[str]:
    meta = event.get("metadata")
    if isinstance(meta, dict) and meta.get("tool_name"):
        return str(meta["tool_name"])
    # Fall back to the normalized event type as a coarse tool name.
    return str(event.get("type")) if event.get("type") else None


# Field names different agents use for their per-tool-call id, in the raw hook
# payload we pass through untouched.
_TOOL_USE_ID_KEYS = ("tool_use_id", "toolUseId", "call_id", "callId", "tool_call_id", "toolCallId")


def _tool_use_id(event: Dict[str, Any]) -> Optional[str]:
    """The agent's id for the tool call this record is about, if it gave one.

    Set directly on metadata by the inference-hook path; for hook agents it
    lives in the raw payload (Claude's ``tool_use_id``, Codex's ``call_id``,
    ...). Both the pre- and post-call record for one call carry the same id.
    """
    meta = event.get("metadata")
    if not isinstance(meta, dict):
        return None
    sources = [meta]
    raw = meta.get("raw")
    if isinstance(raw, dict):
        sources.append(raw)
    for src in sources:
        for key in _TOOL_USE_ID_KEYS:
            val = src.get(key)
            if val:
                return str(val)[:120]
    return None


def _subagent_id(event: Dict[str, Any]) -> Optional[str]:
    """Opaque id of the subagent that took this action, if any. Set by the
    normalizer on tool calls made *inside* a spawned subagent."""
    meta = event.get("metadata")
    sid = meta.get("subagent_id") if isinstance(meta, dict) else None
    return str(sid) if sid else None


def _subagent_type(event: Dict[str, Any]) -> Optional[str]:
    """Persona of the subagent. On a spawn event it is the top-level
    ``subagent_type`` (the persona being launched); on an inner tool call it is
    ``metadata.subagent_type`` (the persona that took the action)."""
    top = event.get("subagent_type")
    if top:
        return str(top)
    meta = event.get("metadata")
    st = meta.get("subagent_type") if isinstance(meta, dict) else None
    return str(st) if st else None


def assert_redacted(record: Dict[str, Any]) -> None:
    """Raise AssertionError if a 'redacted' record carries any free-text detail.

    Defensive guard the sink can call before upload to fail closed if a future
    change ever leaks raw content through the redacted path.
    """
    if not record.get("redacted"):
        return
    if "detail" in record:
        raise AssertionError("redacted telemetry record must not contain 'detail'")
    if "matched_text" in record:
        raise AssertionError("redacted telemetry record must not contain 'matched_text'")
    # matched_pattern must be policy text, never the captured evidence itself.
    # The evidence is hashed away; if the pattern ever equals what the hash was
    # computed from, the redaction boundary has been miswired upstream.
    mp = record.get("matched_pattern")
    if isinstance(mp, str) and mp and record.get("evidence_hash"):
        if _hash(mp) == record.get("evidence_hash"):
            raise AssertionError(
                "redacted telemetry matched_pattern equals the hashed evidence"
            )
    # llm_usage context: item names are identifiers, never paths.
    ctx = record.get("context")
    for part in (ctx.get("parts") or []) if isinstance(ctx, dict) else []:
        for item in (part.get("items") or []) if isinstance(part, dict) else []:
            n = item.get("name") if isinstance(item, dict) else None
            if isinstance(n, str) and ("/" in n or "\\" in n):
                raise AssertionError("redacted telemetry context item name looks like a path")
    wp = record.get("workspace_path")
    if isinstance(wp, str) and ("/" in wp or "\\" in wp):
        raise AssertionError("redacted telemetry workspace_path must be a folder name, not a path")
    # The title is the one free-text field that survives into a redacted record;
    # guard that it carries no path / host / URL / secret leak. (repo is allowed —
    # it's org-owned managed-repo context, not the developer's private data.)
    if _title_has_leak(record.get("title")):
        raise AssertionError(
            "redacted telemetry title contains a path/host/URL leak: "
            f"{record.get('title')!r}"
        )
