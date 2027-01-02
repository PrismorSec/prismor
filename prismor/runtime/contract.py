"""The Prismor decision contract: one normalized event in, one Decision out.

Prismor screens agents at several places — coding-agent hooks, the MCP gateway,
the mirrored built-ins, in-process SDK adapters, the local evaluation server,
and the hosted inference-hook channel. Those are *enforcement points*: they
differ only in how they discover a tool call and how they render a refusal. The
*decision* is made in exactly one place (:func:`prismor.runtime.runtime.
evaluate_tool_call`, over :class:`prismor.runtime.policy_engine.PolicyEngine`),
so one policy governs every one of them.

This module is that boundary written down. It holds the event shape each
surface must produce, the verdict vocabulary the engine may return, the
:class:`Decision` every surface receives, and the registry of surfaces that
exist. It deliberately imports nothing from the rest of Prismor at runtime, so
it can be read — or vendored into a third-party proxy — on its own.

Why a module and not just documentation: the same ranking table was written out
three times (hooks, the gateway's result-withhold path, and by hand in the
callers that inspect ``blocking["action"]``). Three copies of a security
precedence rule is two too many.

Stability
---------
``CONTRACT_VERSION`` is bumped when a change would break an existing surface:
removing an event type, renaming a value field, adding a verdict that older
callers would fail open on. Additive changes (a new optional metadata key, a
new surface) do not bump it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

if TYPE_CHECKING:  # pragma: no cover - typing only, never imported at runtime
    from prismor.runtime.policy_engine import PolicyEngine
    from prismor.runtime.principal import Subject

CONTRACT_VERSION = "1"


# ── events ───────────────────────────────────────────────────────────────────

#: Event ``type`` → the field a surface must populate with the value the rules
#: match against.
#:
#: For the text-bearing types the engine folds ``prompt``/``response``/
#: ``content``/``stdout``/``stderr`` into one ``combined_text`` blob, so a
#: category rule fires whichever of them a surface used. Field-scoped rules
#: (``fields: [response]``) do NOT: they read the individual key. That makes
#: the choice of key a real compatibility surface rather than a style
#: preference, and the value below is the one the hook normalizers and the MCP
#: gateway already write — i.e. the one existing rules are written against.
#:
#: Kept as a literal rather than imported from the policy engine so this module
#: stays dependency-free and readable on its own; ``test_surface_conformance``
#: asserts it against the engine's ``_DEFAULT_FIELDS`` so the two cannot drift.
TYPE_FIELD: Dict[str, str] = {
    "shell": "command",
    "file_read": "path",
    "file_write": "path",
    "network": "url",
    "prompt": "prompt",
    "tool_result": "response",
    "memory": "content",
    "text": "content",
    "skill_manifest": "content",
    "subagent_spawn": "content",
    "ui_action": "control_label",
    # Runtime-generated accounting context; supplied metadata cannot trigger it.
    "rate_limit": "content",
    "mcp_repeat": "content",
    "mcp_tools": "content",
    "spend_budget": "content",
    "stream_spend_budget": "content",
    "model_policy": "content",
    "mcp_allowlist": "content",
}

EVENT_TYPES: Tuple[str, ...] = tuple(TYPE_FIELD)

#: Text fields the engine folds into ``combined_text``. A surface may populate
#: any of them on a text-bearing event; ``TYPE_FIELD`` names the preferred one.
COMBINED_FIELDS: Tuple[str, ...] = ("prompt", "response", "content", "stdout", "stderr")

#: Types whose matchable value is the folded text blob, where any
#: COMBINED_FIELDS key is accepted.
TEXT_TYPES: Tuple[str, ...] = (
    "prompt", "tool_result", "memory", "text", "skill_manifest", "subagent_spawn",
)

#: ``agent_event`` values that describe an action that has NOT happened yet.
#: Only these can be refused; a post-action event is a record, and the honest
#: response to one is to redact or alert, never to pretend it was stopped.
PRE_ACTION_EVENTS: Tuple[str, ...] = ("PreToolUse", "pre_tool_use", "pre", "prompt")


# ── verdicts ─────────────────────────────────────────────────────────────────

ALLOW = "allow"
BLOCK = "block"
STEP_UP = "step_up"
DEFER = "defer"
MODIFY = "modify"

#: Verdicts a rule may carry as its ``action``. ``warn``/``log`` are reporting
#: actions: they produce findings but never a blocking decision, so they are
#: not verdicts and are ranked as BLOCK if one ever reaches the decision path
#: on an enforce-mode finding (see VERDICT_RANK).
VERDICTS: Tuple[str, ...] = (BLOCK, STEP_UP, DEFER, MODIFY)

#: DENY-wins precedence. When several enforce-mode findings fire on one event
#: with different actions, the strongest wins — not whichever the engine
#: happened to surface first. Lower rank is stronger.
#:
#: An unknown or reporting action on an *enforce* finding ranks as BLOCK: the
#: policy author said "enforce", and the safe reading of "enforce + verdict we
#: don't understand" is stop, never proceed.
VERDICT_RANK: Dict[str, int] = {BLOCK: 0, STEP_UP: 1, DEFER: 2, MODIFY: 3}


def verdict_of(blocking: Optional[Dict[str, Any]]) -> str:
    """Verdict a blocking finding calls for. ``None`` → ``allow``."""
    if not blocking:
        return ALLOW
    action = str(blocking.get("action") or BLOCK).lower()
    return action if action in VERDICT_RANK else BLOCK


def strongest(findings: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Pick the finding whose verdict governs, by DENY-wins precedence.

    Callers filter for eligibility first (enforce mode, category, context) —
    this only decides which of the eligible ones is authoritative. ``min`` is
    stable, so ties keep the order the engine surfaced them in.
    """
    if not findings:
        return None
    return min(findings, key=lambda f: VERDICT_RANK.get(
        str(f.get("action") or BLOCK).lower(), 0))


# ── decision ─────────────────────────────────────────────────────────────────

@dataclass
class Decision:
    """Outcome of evaluating one tool call.

    ``blocking`` is the single source of truth for the verdict; ``verdict`` and
    ``transform`` derive from it rather than duplicating it, so a caller that
    mutates ``blocking`` (the hook path clears it when a deferred check
    adjudicates ALLOW) can never leave a stale verdict behind.
    """

    allow: bool
    findings: List[Dict[str, Any]] = field(default_factory=list)
    blocking: Optional[Dict[str, Any]] = None
    reason: Optional[str] = None
    subject: Optional["Subject"] = None
    # Engine kept so callers that need post-decision config (e.g. the Claude
    # sandbox rewrite path) don't have to re-instantiate it.
    engine: Optional["PolicyEngine"] = None
    # Opt-in decision trace (``explain=True``): which rules matched, from which
    # policy layer, what each `when` evaluated to, the policy version in force
    # and how the subject was established. Absent from the wire form unless
    # asked for, so the contract stays additive.
    explain: Optional[Dict[str, Any]] = None
    # Set on a ``step_up`` decision: re-runs the same evaluation (optionally
    # against a fresh ``resource``) so an approval granted minutes later is
    # checked against current policy and state before the tool runs.
    # In-process only; never on the wire.
    recheck: Optional[Callable[..., "Decision"]] = field(default=None, repr=False, compare=False)
    # Set on a ``step_up`` decision: what this call does (event + resource id,
    # see ``approvals.call_key``), so its approval is never reused for another
    # call of the same tool. In-process only; never on the wire.
    call_key: Optional[str] = field(default=None, repr=False, compare=False)
    # Called with (status, refusing Decision) when this call loses its
    # authority after the allow (inflight.py): sends the refusal to the
    # console like any block. In-process only; never on the wire.
    on_refused: Optional[Callable[[str, Any], None]] = field(default=None, repr=False, compare=False)
    # Called with (finding,) after a ``step_up`` verdict is explicitly approved
    # (and passes post-approval re-check) in enterprise/approvals.py. Used by
    # the denial breaker to reset counters on org-queue approval. In-process
    # only; never on the wire.
    on_approved: Optional[Callable[[Dict[str, Any]], None]] = field(default=None, repr=False, compare=False)
    # What telemetry said happened to this call (enterprise/capture.py). None
    # when extended capture is off. In-process only; never on the wire.
    capture: Optional[Dict[str, Any]] = field(default=None, repr=False, compare=False)

    # Distinct rules that independently deny this call, beyond the winning rule.
    additional_blocking_rules: List[str] = field(default_factory=list)

    @property
    def additional_block_reason(self) -> str:
        if self.verdict != BLOCK or not self.additional_blocking_rules:
            return ""
        return "Also blocked by: " + ", ".join(self.additional_blocking_rules) + "."

    @property
    def verdict(self) -> str:
        """``allow`` | ``block`` | ``step_up`` | ``defer`` | ``modify``.

        What the surface is being asked to DO, as opposed to ``allow``, which
        only says whether the call may proceed unchanged. A surface that cannot
        honor its verdict must fail closed to a refusal — never a silent allow.
        """
        return verdict_of(self.blocking)

    @property
    def transform(self) -> Optional[str]:
        """Named input transform for a ``modify`` verdict (e.g. ``pii_redact``)."""
        return (self.blocking or {}).get("transform") or None

    @property
    def rule_id(self) -> Optional[str]:
        """Rule that produced the verdict — the key every override is keyed on."""
        return (self.blocking or {}).get("ruleId") or None

    def as_dict(self) -> Dict[str, Any]:
        """Wire form, for surfaces that answer over HTTP rather than in-process."""
        return {
            "contract_version": CONTRACT_VERSION,
            "allow": self.allow,
            "verdict": self.verdict,
            "transform": self.transform,
            "rule_id": self.rule_id,
            "reason": self.reason,
            "findings": self.findings,
            "blocking": self.blocking,
            **({"additional_blocking_rules": self.additional_blocking_rules}
               if self.additional_blocking_rules else {}),
            "subject": self.subject.as_dict() if self.subject else None,
            **({"explain": self.explain} if self.explain is not None else {}),
        }


# ── surfaces ─────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Surface:
    """One enforcement point: where Prismor intercepts, and what it can do there.

    ``can_refuse`` — the surface can stop the call before it runs.
    ``can_rewrite`` — it can alter the tool input (``modify`` verdicts).
    ``can_redact``  — it sees the tool OUTPUT and can repair it. Hooks can only
    on agents that let one replace a result, and not for every tool there; the
    mirror covers the rest.
    """

    id: str
    title: str
    kind: str  # hook | gateway | adapter | service
    module: str
    normalizer: str
    can_refuse: bool
    can_rewrite: bool
    can_redact: bool
    notes: str = ""


#: Every enforcement point in the tree. `prismor doctor` and the docs render
#: from this, so a new surface is announced by adding it here rather than by
#: being remembered in three places.
SURFACES: Tuple[Surface, ...] = (
    Surface(
        id="hook",
        title="Coding-agent hooks",
        kind="hook",
        module="prismor.runtime.cli:hook-dispatch",
        normalizer="prismor.runtime.hooks:normalize_payload",
        can_refuse=True, can_rewrite=True, can_redact=True,
        notes="Widest coverage: the agent keeps its own tools and every call is "
              "screened. Rewriting input and redacting output both depend on the "
              "agent: hook_caps.py lists who takes a rewrite, and output is "
              "masked on Claude Code (not its file tools), OpenCode and Hermes.",
    ),
    Surface(
        id="mcp-gateway",
        title="MCP gateway",
        kind="gateway",
        module="prismor.runtime.mcp_gateway",
        normalizer="prismor.runtime.mcp_gateway:_build_call_event",
        can_refuse=True, can_rewrite=True, can_redact=True,
        notes="One connector in front of every MCP server. Evaluates the call "
              "pre-flight and the result post-flight, and can withhold a "
              "poisoned response.",
    ),
    Surface(
        id="mirror",
        title="Mirrored built-in tools",
        kind="gateway",
        module="prismor.runtime.mirror",
        normalizer="prismor.runtime.mirror:shape_call_event",
        can_refuse=True, can_rewrite=True, can_redact=True,
        notes="Look-alike Bash/Read/Write served over MCP so the tool runs "
              "inside Prismor. Shapes to native event types, so one rule covers "
              "a hooked and a mirrored call alike.",
    ),
    Surface(
        id="acp",
        title="ACP proxy",
        kind="gateway",
        module="prismor.runtime.acp_proxy",
        normalizer="prismor.runtime.acp_proxy:AcpProxy._event",
        can_refuse=True, can_rewrite=True, can_redact=True,
        notes="Stdio proxy between an Agent Client Protocol editor (Zed, "
              "JetBrains) and its agent. Screens the client-mediated calls "
              "(terminal/create, fs/*, session/request_permission) and redacts "
              "what the editor returns; tools the agent runs in-process never "
              "cross the pipe and still need its native hooks.",
    ),
    Surface(
        id="sdk-adapter",
        title="Framework SDK adapters",
        kind="adapter",
        module="adapters/*",
        normalizer="per-adapter (in-process tool wrapper)",
        can_refuse=True, can_rewrite=False, can_redact=True,
        notes="In-process interception for LangChain, CrewAI, OpenAI Agents and "
              "the rest. Refuses by raising; no host surface to rewrite through. "
              "Holds the tool's return value before the framework hands it to "
              "the model, so it redacts the result too — except where the "
              "framework's only hook is pre-action (the Claude Agent SDK "
              "PreToolUse hook, BeeAI's tool 'start' event).",
    ),
    Surface(
        id="eval-server",
        title="Evaluation server",
        kind="service",
        module="prismor.runtime.eval_server",
        normalizer="prismor.runtime.eval_server:_build_event",
        can_refuse=True, can_rewrite=True, can_redact=True,
        notes="Local HTTP policy decision point. The lane for non-Python "
              "callers, and the delegation target for an external proxy that "
              "wants Prismor's verdict for traffic it is already carrying.",
    ),
    Surface(
        id="llm-proxy",
        title="LLM proxy",
        kind="gateway",
        module="prismor.runtime.proxy",
        normalizer="prismor.runtime.proxy:Screen.tool_event",
        can_refuse=True, can_rewrite=True, can_redact=True,
        notes="Sits on the model traffic itself (ANTHROPIC_BASE_URL / "
              "OPENAI_BASE_URL / Gen AI base_url) and on A2A agent-to-agent "
              "JSON-RPC, so it governs agents with no hook support at all. "
              "Screens the outbound prompt (or A2A message) and every tool_use "
              "the model proposes, reshaped through the mirror's normalizer so "
              "one rule table covers a hooked, mirrored and proposed call alike.",
    ),
    Surface(
        id="inference-hook",
        title="Inference hook channel",
        kind="service",
        module="prismor.runtime.inference_hook",
        normalizer="prismor.runtime.inference_hook (reuses hooks._normalize_claude)",
        can_refuse=True, can_rewrite=False, can_redact=False,
        notes="Hosted webhook channel: replays a transcript turn as events over "
              "a shared taint store and reduces them to one turn verdict.",
    ),
)

def surface(surface_id: str) -> Optional[Surface]:
    """Look up a surface by id."""
    return next((s for s in SURFACES if s.id == surface_id), None)


# ── validation ───────────────────────────────────────────────────────────────

def unknown_type(etype: Any) -> Optional[str]:
    """The problem with an event type no rule is written for, or None."""
    if isinstance(etype, str) and etype in TYPE_FIELD:
        return None
    return (f"unknown type {etype!r} (known: {', '.join(EVENT_TYPES)}) — "
            "type-scoped rules will not match this event")


def validate_event(event: Any) -> List[str]:
    """Return human-readable problems with a normalized event; empty == valid.

    Advisory, and deliberately not called on the hot path: a malformed event
    should still be evaluated (fewer rules match, but the call is screened)
    rather than throwing and taking the agent down with it. This exists so
    tests and new surfaces can assert they produce what the engine expects,
    instead of discovering a mis-shaped event as a silently missing rule hit.
    """
    problems: List[str] = []
    if not isinstance(event, dict):
        return [f"event must be a dict, got {type(event).__name__}"]

    etype = event.get("type")
    if not etype:
        problems.append("missing 'type'")
    elif unknown_type(etype):
        problems.append(unknown_type(etype))
    elif etype in TEXT_TYPES:
        # Any folded text field satisfies a text-bearing event, because the
        # engine matches them as one blob. Naming the non-preferred one is
        # legal but costs field-scoped rules, so it is reported as a warning.
        present = [f for f in COMBINED_FIELDS if isinstance(event.get(f), str) and event[f]]
        if not present:
            problems.append(
                f"type {etype!r} requires one of {', '.join(COMBINED_FIELDS)} "
                f"(preferred: {TYPE_FIELD[etype]!r})")
        elif TYPE_FIELD[etype] not in present:
            problems.append(
                f"type {etype!r} uses {present[0]!r}; rules scoped to "
                f"{TYPE_FIELD[etype]!r} will not match this event")
    else:
        value_field = TYPE_FIELD[etype]
        if value_field not in event:
            problems.append(f"type {etype!r} requires a {value_field!r} field")
        elif not isinstance(event[value_field], str):
            problems.append(
                f"{value_field!r} must be a str, got {type(event[value_field]).__name__}")

    meta = event.get("metadata")
    if meta is not None and not isinstance(meta, dict):
        problems.append(f"'metadata' must be a dict, got {type(meta).__name__}")

    agent_event = event.get("agent_event")
    if agent_event is not None and not isinstance(agent_event, str):
        problems.append("'agent_event' must be a str")

    sid = event.get("session_id")
    if sid is not None and not isinstance(sid, str):
        problems.append("'session_id' must be a str")

    return problems


def _is_pre_action(agent_event: str) -> bool:
    """True for an agent hook event that fires before the action it describes."""
    lower = agent_event.lower()
    return (
        lower.startswith("pre")
        or lower.startswith("before")
        # OpenCode's plugin hook is `tool.execute.before`.
        or lower.endswith(".before")
        or agent_event in {"PreToolUse", "UserPromptSubmit", "PermissionRequest"}
    )


# Project-memory / agent-instruction files auto-loaded by the agent at session
# start. Their directives are trusted implicitly by the model, so Prismor treats
# them as an untrusted content source (issue #155). CLAUDE.md/AGENTS.md were the
# original two; every entry below is an equally auto-loaded instruction surface
# for *some* agent, so scanning only the first two left the rest unguarded (#153).
#
# Two shapes, handled differently by _discover_memory_files:
#   - bare basenames, looked up directly in each search directory
#   - globs, expanded relative to a search directory (rule/agent directories
#     hold many files, and the set is not known ahead of time)
_MEMORY_BASENAMES: Tuple[str, ...] = (
    "CLAUDE.md",
    "CLAUDE.local.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
)
_MEMORY_GLOBS: Tuple[str, ...] = (
    ".claude/rules/*.md",
    ".claude/agents/*.md",
    ".codex/agents/*.toml",
    ".cursor/rules/*.mdc",
    ".github/copilot-instructions.md",
    ".devin/rules/*.md",
    ".windsurf/rules/*.md",
    ".roo/rules/*.md",
    ".augment/rules/*.md",
)


def call_text(event: Dict[str, Any]) -> str:
    """The one string an exact-call decision is matched against: the command,
    path or URL, whitespace-normalised."""
    for key in ("command", "path", "url"):
        if event.get(key):
            return " ".join(str(event[key]).split())
    return ""


def call_hash(call: str) -> Optional[str]:
    """``sha256:<hex>`` of :func:`call_text`: an exact-call exemption pattern
    the console can pin when it has no call text (full capture off, or a call
    too long to upload). None for no call. Lives here, stdlib-only, because
    telemetry computes it on the screening path."""
    if not call:
        return None
    import hashlib
    return "sha256:" + hashlib.sha256(call.encode("utf-8", "replace")).hexdigest()
