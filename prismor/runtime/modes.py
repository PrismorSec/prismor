"""Prismor governance modes — named policy templates that compile to policy.yaml.

A mode is not a new enforcement path. It is a template that writes the
primitives the engine already reads, so `PolicyEngine.evaluate` never learns
that modes exist:

    modes.yaml  ──compile──▶  .prismor/policy.yaml   settings.default_mode,
                                                     .egress, .tool_tags,
                                                     .sandbox, rule overlays
                          ──▶  .prismor/agents.yaml   global_deny_tools,
                                                     global_ask_tools

That indirection is the point. Six policy axes hand-assembled per project is
how a security tool ends up configured wrong; four named postures with an
honest residual-risk statement each is something a developer can actually
choose between. `prismor mode explain <id>` prints the trade rather than
selling the mode — a mode that claims no downside is a mode nobody should
trust.

Two merge hazards this module exists to get right:

* ``settings.update()`` in ``_apply_override`` is a SHALLOW replace, so a mode
  that writes ``egress`` wholesale drops the default cloud-metadata deny list
  unless it carries it forward. modes.yaml anchors those entries into every
  mode that enables egress; ``_check_metadata_deny`` fails the compile if a
  hand-edit ever loses them.
* ``settings.mode`` is already an alias for ``default_mode``
  (policy_engine._load), so mode provenance is stamped as ``settings.mode_id``.
  Writing it as ``mode`` would set the global fallback to a mode name and
  resolve every rule to a nonsense posture.
"""
from __future__ import annotations

import copy
from datetime import date
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_MODES_PATH = Path(__file__).parent / "modes.yaml"

# Cloud-metadata hosts that must survive a mode's egress block. Compared by
# host only — the reason strings are prose and may be reworded.
_REQUIRED_DENY_HOSTS = frozenset({
    "169.254.169.254", "metadata.google.internal", "169.254.0.0/16",
})


class ModeError(ValueError):
    """A mode id that does not exist, or a mode that fails its own invariants."""


# ── Loading ─────────────────────────────────────────────────────────────────

def load_modes() -> Dict[str, Dict[str, Any]]:
    """Every mode defined in modes.yaml, keyed by id and in file order."""
    import yaml
    raw = yaml.safe_load(_MODES_PATH.read_text(encoding="utf-8")) or {}
    modes = raw.get("modes") or {}
    if not isinstance(modes, dict):
        raise ModeError("modes.yaml: `modes` must be a mapping of id -> mode")
    return {str(k): dict(v or {}) for k, v in modes.items()}


def get_mode(mode_id: str) -> Dict[str, Any]:
    """One mode by id, with its id folded in. Raises ModeError if unknown."""
    modes = load_modes()
    mode = modes.get(mode_id)
    if mode is None:
        raise ModeError(
            f"unknown mode '{mode_id}' — available: {', '.join(modes)}"
        )
    return {**mode, "id": mode_id}


# ── Rule selection ──────────────────────────────────────────────────────────

@lru_cache(maxsize=1)
def _floor_rule_ids() -> Tuple[Tuple[str, ...], int]:
    """(safety-floor rule ids, total rule count) from the default policy.

    Cached: this parses the whole 80-rule default policy, and `mode list` alone
    reaches it once per mode through `coverage`, with `compile_mode` adding two
    more per compile. The default policy does not change within a process.

    The floor is what `prismor setup` badges "recommended": core rule ids plus
    every rule whose category is a core block category. Self-protection rules
    are excluded because they always enforce regardless of selection — listing
    them would imply a mode could switch them off.
    """
    import yaml
    from prismor.runtime.policy_engine import (
        _DEFAULT_POLICY_PATH, _NON_OVERRIDABLE_RULE_IDS,
        _CORE_BLOCK_CATEGORIES, _SELF_PROTECTION_RULE_IDS,
    )
    data = yaml.safe_load(_DEFAULT_POLICY_PATH.read_text(encoding="utf-8")) or {}
    rules = data.get("rules") or []
    # A tuple, not a list: a cached mutable return is one caller away from
    # corrupting every later read of the floor.
    floor = tuple(
        r["id"] for r in rules
        if r.get("id") not in _SELF_PROTECTION_RULE_IDS
        and (r.get("id") in _NON_OVERRIDABLE_RULE_IDS
             or r.get("category") in _CORE_BLOCK_CATEGORIES)
    )
    return floor, len(rules)


def enforcing_rule_ids(mode: Dict[str, Any]) -> List[str]:
    """Rule ids this mode marks `mode: enforce`, in default-policy order.

    Empty for both `none` (nothing blocks) and `all` (default_mode carries it,
    so no per-rule overlay is needed) — see `coverage` for the honest count.
    """
    selector = str(mode.get("enforce_rules") or "none")
    floor, _ = _floor_rule_ids()
    if selector == "all":
        return []
    picked = list(floor) if selector == "floor" else []
    for rid in mode.get("enforce_extra") or []:
        if rid not in picked:
            picked.append(rid)
    return picked


@lru_cache(maxsize=1)
def _rule_categories() -> Dict[str, str]:
    """Default-policy rule id -> category, for `ask_categories`."""
    import yaml
    from prismor.runtime.policy_engine import _DEFAULT_POLICY_PATH
    data = yaml.safe_load(_DEFAULT_POLICY_PATH.read_text(encoding="utf-8")) or {}
    return {str(r["id"]): str(r.get("category") or "") for r in data.get("rules") or [] if r.get("id")}


def ask_rule_ids(mode: Dict[str, Any]) -> List[str]:
    """Rule ids this mode turns into a human approval (`action: step_up`).

    From `ask_rules` (ids) and `ask_categories` (every rule in the category).
    The safety floor and self-protection rules can never be softened to an ask:
    naming one in `ask_rules` fails the compile, and `ask_categories` skips them,
    so a category that happens to hold a floor rule cannot reach it.
    """
    from prismor.runtime.policy_engine import _SELF_PROTECTION_RULE_IDS
    floor = set(_floor_rule_ids()[0]) | set(_SELF_PROTECTION_RULE_IDS)
    cats = _rule_categories()
    out: List[str] = []
    for rid in mode.get("ask_rules") or []:
        if rid in floor:
            raise ModeError(f"mode {mode.get('id')}: ask_rules cannot soften floor rule '{rid}'")
        if rid not in cats:
            raise ModeError(f"mode {mode.get('id')}: ask_rules names unknown rule '{rid}'")
        if rid not in out:
            out.append(rid)
    wanted = set(mode.get("ask_categories") or [])
    for rid, cat in cats.items():
        if cat in wanted and rid not in floor and rid not in out:
            out.append(rid)
    return out


def coverage(mode: Dict[str, Any]) -> Tuple[int, int]:
    """(rules that block under this mode, total rules) — computed, not asserted.

    Derived from the real ruleset so the number in `mode explain` tracks the
    policy as rules are added, instead of drifting into a marketing figure.
    Rules a mode turns into an ask do not count as blocking.
    """
    _, total = _floor_rule_ids()
    asks = set(ask_rule_ids(mode))
    selector = str(mode.get("enforce_rules") or "none")
    if selector == "all":
        return total - len(asks), total
    return len(set(enforcing_rule_ids(mode)) - asks), total


# ── Compilation ─────────────────────────────────────────────────────────────

def _check_metadata_deny(mode: Dict[str, Any]) -> None:
    """Refuse to compile an egress-enabled mode that lost the metadata denies.

    settings.update() replaces `egress` wholesale, so an edit that drops these
    from modes.yaml would silently reopen the cloud-metadata SSRF pivot on
    every workspace running that mode. Fail loudly at compile instead.
    """
    egress = mode.get("egress") or {}
    if not egress.get("enabled"):
        return
    hosts = {
        (e.get("host") if isinstance(e, dict) else e)
        for e in (egress.get("deny") or [])
    }
    missing = _REQUIRED_DENY_HOSTS - hosts
    if missing:
        raise ModeError(
            f"mode '{mode.get('id')}' enables egress but its deny list is missing "
            f"{sorted(missing)} — settings.egress is replaced wholesale, so these "
            f"must be carried forward or cloud metadata becomes reachable"
        )


def _check_tag_inference_declared(mode: Dict[str, Any]) -> None:
    """Refuse to compile a tag-enforcing mode that inherits the inference default.

    ``trifecta.classify_tool_tags`` falls back to event-type inference when a
    tool matches no explicit or built-in tag. How wide that fallback reaches
    decides how much of an agent's ordinary work a tag rule touches, so it is
    part of what a mode *is*: a mode that inherits it silently changes meaning
    whenever the default does.

    The posture is legitimate either way; inheriting it silently is not. A mode
    that turns tag enforcement on has to say which one it chose.
    """
    tags = mode.get("tool_tags") or {}
    if not tags.get("enabled"):
        return
    if "inference_enabled" not in tags:
        raise ModeError(
            f"mode '{mode.get('id')}' enables tool_tags but does not declare "
            f"tool_tags.inference_enabled — the tagging posture a mode "
            f"enforces on is part of what the mode is, and inheriting it "
            f"silently means the mode changes meaning when the default does. "
            f"Set it explicitly."
        )


def needs_sandbox_engine(mode: Dict[str, Any]) -> bool:
    """Whether this mode's shell path depends on the OS sandbox engine.

    True only when all three hold: the sandbox is on, it is *enforcing*, and the
    mode still lets the agent run a shell. An observing sandbox degrades to a
    warning when the engine is missing, and a mode that denies Bash never
    reaches the sandbox gate at all — `regulated-airgap` is the second case, so
    it runs fine on a host with no sandbox engine.
    """
    sandbox = mode.get("sandbox") or {}
    if not sandbox.get("enabled"):
        return False
    if str(sandbox.get("mode", "observe")).lower() != "enforce":
        return False
    denied = {str(t) for t in (mode.get("tools") or {}).get("deny") or []}
    return "Bash" not in denied


def sandbox_preflight(mode: Dict[str, Any]) -> Optional[str]:
    """Why this mode's sandbox will not work on this host, or None if it will.

    Containment is one axis of a posture, not the posture itself: a mode whose
    sandbox cannot start still has its rules, its egress allowlist and its tag
    rules, and all of those work on a host with no sandbox engine. So this
    reports the problem and :func:`apply_mode` degrades that one axis to
    ``observe`` — it is not a reason to refuse the whole mode, which would
    leave the workspace with no policy at all.
    """
    if not needs_sandbox_engine(mode):
        return None
    from prismor.runtime.sandbox import backend_status
    status = backend_status()
    if status.get("available"):
        return None
    return str(status.get("error") or "no native sandbox on this host")


# One wording for "no sandbox engine, so the sandbox is skipped", used by
# `mode apply`, `mode show`, `prismor setup` and the hook path. Callers key off
# the NOTE: prefix rather than the prose, so the sentence can be reworded
# without breaking them.
SANDBOX_SKIPPED_NOTE = (
    "NOTE: no native sandbox here ({reason}) — the sandbox is skipped. "
    "Rules, egress and tag rules still enforce; OS containment needs macOS."
)


def degrade_sandbox(mode: Dict[str, Any]) -> Dict[str, Any]:
    """A copy of ``mode`` whose sandbox observes instead of enforcing.

    Used when the host has no sandbox engine. Every other axis is left
    exactly as the mode declares it, so what the operator loses is OS
    containment, not the rules, the egress allowlist or the tag rules.

    The copy is flagged so :func:`compile_mode` can stamp the provenance:
    without it the written policy differs from the mode's own compile and
    `mode show` reports the degrade as hand-edited drift.
    """
    degraded = copy.deepcopy(mode)
    sandbox = degraded.get("sandbox") or {}
    sandbox["mode"] = "observe"
    degraded["sandbox"] = sandbox
    degraded["_sandbox_skipped"] = True
    return degraded


def _command_allowlists(mode: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Compile ``commands.allow`` into allowlist entries over this mode's rules.

    Read-only inspection is the bulk of what an agent does, and it reaches
    policy as the same ``shell`` event as everything else — so a mode's own
    ``deny``/``ask`` patterns match it whenever the command happens to *mention*
    something (``grep -rn 'sudo' docs/``). These entries suppress that.

    Deliberately scoped to the ``mode-*-commands`` ids this module generates:
    an allowlist that could name a floor rule would let a mode switch off
    protection it does not own, which is precisely what the floor exists to
    prevent.
    """
    patterns = (mode.get("commands") or {}).get("allow") or []
    if not patterns:
        return []
    rule_ids = [
        f"mode-{mode['id']}-{action}-commands"
        for action in ("deny", "ask")
        if (mode.get("commands") or {}).get(action)
    ]
    if not rule_ids:
        return []
    return [{
        "id": f"mode-{mode['id']}-readonly-commands",
        "rule_ids": rule_ids,
        "patterns": list(patterns),
        "reason": (
            f"read-only inspection commands auto-approved by mode {mode['id']}"
        ),
    }]


def _command_rules(mode: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Compile `commands.deny` / `commands.ask` into generated policy rules.

    One rule per action rather than one per pattern: the engine reports the
    first matching pattern as evidence either way, and a single rule keeps the
    generated policy readable when someone opens it to see what a mode did.
    """
    commands = mode.get("commands") or {}
    out: List[Dict[str, Any]] = []
    for action, severity, verb in (
        ("deny", "HIGH", "block"),
        ("ask", "MEDIUM", "step_up"),
    ):
        patterns = commands.get(action) or []
        if not patterns:
            continue
        out.append({
            "id": f"mode-{mode['id']}-{action}-commands",
            "severity": severity,
            "category": "mode_command_control",
            "title": f"Command {'denied' if action == 'deny' else 'gated'} by mode {mode['id']}",
            "event_types": ["shell"],
            "fields": ["command"],
            "patterns": list(patterns),
            "action": verb,
            "mode": "enforce",
        })
    return out


def compile_mode(mode: Dict[str, Any], observe: bool = False) -> str:
    """Render a mode as the text of a complete `.prismor/policy.yaml`.

    Pure: takes a mode, returns YAML text, touches no disk. That is what lets
    `mode apply --dry-run` show exactly what would land, and what makes the
    compiler testable without a workspace.

    ``observe`` compiles the same posture with nothing enforcing: every rule
    overlay and every sub-policy mode drops to observe, so the findings are
    identical and no verdict blocks. It answers "what would this mode stop?",
    which is the question someone adopting a posture actually has — and it is a
    modifier rather than a mode of its own because the answer is only useful
    relative to a specific posture.
    """
    import yaml
    _check_metadata_deny(mode)
    _check_tag_inference_declared(mode)

    settings: Dict[str, Any] = {
        "mode_id": mode["id"],
        "default_mode": "observe" if observe else mode.get("default_mode", "observe"),
    }
    if observe:
        # Provenance, so `mode show` can say which posture is being previewed
        # and never reports a dry run as the enforcing article.
        settings["mode_observe"] = True
    if mode.get("_sandbox_skipped"):
        # Same idea for a host with no container runtime: the file legitimately
        # differs from this mode's own compile, and without the stamp
        # `has_drifted` reads that difference as a hand edit.
        settings["mode_sandbox_skipped"] = True
    # `selection: explicit` says "the rules listed below are the blocking set",
    # which is only meaningful when the mode names one. An `all` mode carries
    # enforcement in default_mode and must NOT set it, or the floor turns opt-in.
    if str(mode.get("enforce_rules")) != "all":
        settings["selection"] = "explicit"
    if mode.get("agent_notices") is not None:
        settings["agent_notices"] = bool(mode["agent_notices"])
    for key in ("egress", "tool_tags", "sandbox", "data_boundary"):
        value = mode.get(key)
        if not value:
            continue
        if observe and isinstance(value, dict) and "mode" in value:
            value = {**value, "mode": "observe"}
        settings[key] = value

    # `egress.allow_extra` folds into `allow`. YAML anchors cannot extend a
    # sequence, so without this a mode that wants "the shared destination list
    # plus a few of its own" has to restate the whole list — and two lists
    # maintained by hand drift apart silently.
    egress = settings.get("egress")
    if isinstance(egress, dict) and egress.get("allow_extra"):
        egress = dict(egress)
        egress["allow"] = list(egress.get("allow") or []) + list(egress.pop("allow_extra"))
        settings["egress"] = egress

    rules: List[Dict[str, Any]] = [
        {"id": rid, "mode": "observe" if observe else "enforce"}
        for rid in enforcing_rule_ids(mode)
    ]
    # Asks: the rule fires, and a person approves the call instead of it being
    # refused. Enforced, or an observe-mode step_up would never stop anything.
    by_id = {r["id"]: r for r in rules}
    for rid in ask_rule_ids(mode):
        entry = by_id.get(rid)
        if entry is None:
            entry = {"id": rid, "mode": "observe" if observe else "enforce"}
            rules.append(entry)
            by_id[rid] = entry
        entry["action"] = "step_up"
    for rule in _command_rules(mode):
        rules.append({**rule, "mode": "observe"} if observe else rule)

    document: Dict[str, Any] = {
        "version": "1.0", "settings": settings, "rules": rules,
    }
    allowlists = _command_allowlists(mode)
    if allowlists:
        document["allowlists"] = allowlists

    body = yaml.dump(
        document,
        default_flow_style=False, sort_keys=False, width=100, allow_unicode=True,
    )
    blocking, total = coverage(mode)
    flag = " --observe" if observe else ""
    header = "\n".join([
        f"# Prismor governance mode: {mode['id']} ({mode.get('name', '')})",
        f"# Generated by `prismor mode apply {mode['id']}{flag}` on {date.today().isoformat()}.",
        "#",
        f"# {mode.get('intent', '')}",
        (
            f"# PREVIEW ONLY — nothing blocks. {blocking} of {total} rules would block "
            f"without --observe."
            if observe else
            f"# {blocking} of {total} rules block. See the residual risk before you trust it:"
        ),
        f"#   prismor mode explain {mode['id']}",
        "#",
        "# Safe to hand-edit — but `prismor mode show` will then report drift, and",
        "# re-applying a mode overwrites this file (a .bak is kept).",
        "",
    ])
    return header + body


def apply_mode(
    workspace: Path, mode_id: str, force: bool = False, observe: bool = False
) -> Tuple[Path, List[str]]:
    """Write a mode's compiled policy into ``workspace``. Returns (path, notes).

    Refuses to overwrite a policy this tool did not generate unless ``force``,
    because a hand-written policy is somebody's deliberate work and clobbering
    it silently is how a governance tool loses an argument it should win. A
    ``.bak`` is kept either way.

    ``observe`` writes the preview build of the same posture — see
    :func:`compile_mode`. Tool denies are skipped in that build: ``agents.yaml``
    has no observe tier, so writing them would enforce the one axis the flag
    promises not to.
    """
    mode = get_mode(mode_id)
    policy_path = workspace / ".prismor" / "policy.yaml"
    notes: List[str] = []

    # An --observe build already compiles the sandbox to observe, so it needs no
    # runtime. Otherwise: if the host cannot reach a container runtime, degrade
    # that one axis rather than refusing the mode. Refusing left the workspace
    # with no policy at all — strictly worse than a posture whose rules, egress
    # allowlist and tag rules all work and whose containment is a warning.
    #
    # Deliberately NOT gated on `force`. `force` means "overwrite a policy I did
    # not generate"; conflating it with "skip the runtime check" is what let
    # `prismor setup` write an enforcing sandbox onto a host with no sandbox engine.
    if not observe:
        problem = sandbox_preflight(mode)
        if problem is not None:
            mode = degrade_sandbox(mode)
            notes.append(SANDBOX_SKIPPED_NOTE.format(reason=problem))

    previous = active_mode(workspace) if policy_path.exists() else None
    if policy_path.exists():
        if previous is None and not force:
            raise ModeError(
                f"{policy_path} was not generated by a mode — applying '{mode_id}' would "
                f"overwrite it. Review it first, then re-run with --force."
            )
        backup = policy_path.with_suffix(".yaml.bak")
        backup.write_text(policy_path.read_text(encoding="utf-8"), encoding="utf-8")
        notes.append(f"previous policy backed up to {backup}")

    policy_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_text(compile_mode(mode, observe=observe), encoding="utf-8")

    # Tool axis lives in agents.yaml, not the policy — set_tool_policy owns the
    # deny/ask/allow tri-state and keeps the two lists disjoint for us.
    if observe:
        tools = mode.get("tools") or {}
        if tools.get("deny") or tools.get("ask"):
            notes.append(
                "tool deny/ask list not written (--observe): agents.yaml has no "
                "observe tier, so those denials would really deny"
            )
    else:
        from prismor.runtime.agents import set_tool_policy
        tools = mode.get("tools") or {}
        # Lift the tool rules the previous mode wrote, or they outlive the switch
        # (regulated-airgap -> dev-safe kept denying Bash and WebFetch).
        if previous and previous != mode_id:
            try:
                old_tools = get_mode(previous).get("tools") or {}
            except Exception:
                old_tools = {}
            keep = set(tools.get("deny") or []) | set(tools.get("ask") or [])
            for action in ("deny", "ask"):
                for tool in old_tools.get(action) or []:
                    if tool not in keep:
                        set_tool_policy(workspace, "global", tool, "allow")
                        notes.append(f"tool '{tool}' -> allow (lifted from '{previous}')")
        for action in ("deny", "ask"):
            for tool in tools.get(action) or []:
                set_tool_policy(workspace, "global", tool, action)
                notes.append(f"tool '{tool}' -> {action} (global)")

    return policy_path, notes


def active_mode(workspace: Path) -> Optional[str]:
    """The mode id stamped into this workspace's policy, or None if unmanaged."""
    import yaml
    policy_path = workspace / ".prismor" / "policy.yaml"
    if not policy_path.exists():
        return None
    try:
        raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    except Exception:
        return None
    mode_id = ((raw.get("settings") or {}).get("mode_id"))
    return str(mode_id) if mode_id else None


def is_observe_build(workspace: Path) -> bool:
    """Whether this workspace holds the preview build of its mode."""
    import yaml
    policy_path = workspace / ".prismor" / "policy.yaml"
    if not policy_path.exists():
        return False
    try:
        raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    except Exception:
        return False
    return bool((raw.get("settings") or {}).get("mode_observe"))


def is_sandbox_skipped_build(workspace: Path) -> bool:
    """Whether this policy was compiled on a host with no container runtime."""
    import yaml
    policy_path = workspace / ".prismor" / "policy.yaml"
    if not policy_path.exists():
        return False
    try:
        raw = yaml.safe_load(policy_path.read_text(encoding="utf-8")) or {}
    except Exception:
        return False
    return bool((raw.get("settings") or {}).get("mode_sandbox_skipped"))


def has_drifted(workspace: Path) -> bool:
    """True when the policy claims a mode but no longer matches its compile.

    Drift is not an error — hand-editing a generated policy is legitimate. It
    is reported so `mode show` never claims a posture the file stopped having.
    """
    mode_id = active_mode(workspace)
    if mode_id is None:
        return False
    policy_path = workspace / ".prismor" / "policy.yaml"
    try:
        mode = get_mode(mode_id)
        # A policy compiled with no sandbox engine legitimately differs from
        # the catalogue mode. Compare it against what it actually is, or every
        # such install reports itself hand-edited the moment it is written.
        if is_sandbox_skipped_build(workspace):
            mode = degrade_sandbox(mode)
        current = policy_path.read_text(encoding="utf-8")
        expected = compile_mode(mode, observe=is_observe_build(workspace))
    except (OSError, ModeError):
        return False
    # Compare content, not text: the header carries a date, and setup writes
    # the judge choice (settings.semantic_guard) into the same file right after
    # compiling the mode. The judge is not a mode axis, so it is not drift.
    import yaml

    def _axes(text: str) -> Any:
        try:
            raw = yaml.safe_load(text) or {}
        except yaml.YAMLError:
            return _strip_header(text)
        if isinstance(raw, dict) and isinstance(raw.get("settings"), dict):
            raw["settings"].pop("semantic_guard", None)
        return raw
    return _axes(current) != _axes(expected)


def _strip_header(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.startswith("#")
    ).strip()


# ── Presentation ────────────────────────────────────────────────────────────

def _bar(pct: int, width: int = 20) -> str:
    filled = max(0, min(width, round(pct / 100 * width)))
    return "█" * filled + "░" * (width - filled)


def format_list(workspace: Optional[Path] = None) -> str:
    """The `mode list` table: id, what it costs, what it gives back."""
    active = active_mode(workspace) if workspace is not None else None
    lines = ["", "  Prismor governance modes", ""]
    for mode_id, mode in load_modes().items():
        blocking, total = coverage({**mode, "id": mode_id})
        pct = round(blocking / total * 100) if total else 0
        marker = " ← active" if mode_id == active else ""
        lines.append(f"  {mode_id:<20} {mode.get('name', '')}{marker}")
        lines.append(f"  {'':<20} {mode.get('intent', '')}")
        lines.append(
            f"  {'':<20} coverage {pct:>3}%  ·  friction {mode.get('friction_index', 0):>3}%"
            f"  ·  {blocking}/{total} rules block"
        )
        lines.append("")
    lines.append("  prismor mode explain <id>   the risk/reward trade before you adopt it")
    lines.append("  prismor mode apply <id>     compile it into .prismor/policy.yaml")
    lines.append("")
    return "\n".join(lines)


def format_explain(mode: Dict[str, Any]) -> str:
    """The `mode explain` risk-reward preview.

    Reward and friction get equal billing, and residual risk gets the last
    word, because the failure this whole feature guards against is somebody
    adopting a posture they believe is stronger than it is.
    """
    blocking, total = coverage(mode)
    pct = round(blocking / total * 100) if total else 0
    friction = int(mode.get("friction_index", 0))
    egress = mode.get("egress") or {}
    tools = mode.get("tools") or {}

    lines = [
        "",
        "  " + "=" * 72,
        f"  MODE EXPLAIN: {mode['id']}  ({mode.get('name', '')})",
        "  " + "=" * 72,
        "",
        f"  {mode.get('intent', '')}",
        "",
        "  " + _wrap(mode.get("scenario", ""), indent=2),
        "",
        "  [ REWARD: PROTECTED THREAT VECTORS ]",
    ]
    for item in mode.get("reward") or []:
        lines.append(f"    + {item}")
    lines += ["", "  [ RISK / FRICTION: DEVELOPER IMPACT ]"]
    for item in mode.get("friction") or []:
        lines.append(f"    ! {item}")

    lines += ["", "  [ POLICY AXES ]"]
    # default_mode is only the fallback for rules the mode does not select;
    # printed as "Enforcement: observe" it read as "this mode doesn't block".
    rest = "the rest observe" if mode.get("default_mode", "observe") == "observe" else "all enforce"
    lines.append(f"    Blocking       : {blocking} of {total} rules  ({rest})")
    if egress.get("enabled"):
        allow = egress.get("allow") or []
        dest = ", ".join(str(a) for a in allow[:4]) + ("…" if len(allow) > 4 else "")
        lines.append(f"    Egress         : default {egress.get('default', 'allow')}"
                     f"  ({dest or 'nothing allowed'})")
    else:
        lines.append("    Egress         : unrestricted (no destination check)")
    tag_rules = (mode.get("tool_tags") or {}).get("rules") or []
    lines.append(f"    Tag rules      : {tag_rules[0] if tag_rules else 'none'}")
    for extra in tag_rules[1:]:
        lines.append(f"                     {extra}")
    sandbox = mode.get("sandbox") or {}
    if sandbox.get("enabled"):
        from prismor.runtime.sandbox import describe as _describe_sandbox
        ring = f"{sandbox.get('mode', 'observe')}, {_describe_sandbox(sandbox)}"
    else:
        ring = "off (unconfined)"
    lines.append(f"    Sandbox        : {ring}")
    denied = ", ".join(tools.get("deny") or []) or "none"
    asked = ", ".join(tools.get("ask") or []) or "none"
    lines.append(f"    Tools denied   : {denied}")
    lines.append(f"    Tools gated    : {asked}")

    lines += [
        "",
        "  [ OPERATIONAL METRICS ]",
        f"    Security coverage : [{_bar(pct)}] {pct}%",
        f"    Developer friction: [{_bar(friction)}] {friction}%",
        "",
        "  [ RESIDUAL RISK — what this mode does NOT stop ]",
        "  " + _wrap(mode.get("residual_risk", ""), indent=2),
        "",
        f"  RECOMMENDED FOR    : {mode.get('recommended_for', '')}",
        f"  NOT RECOMMENDED FOR: {mode.get('not_recommended_for', '')}",
        "",
        f"  Apply it:  prismor mode apply {mode['id']}",
        "",
    ]
    return "\n".join(lines)


def _wrap(text: str, width: int = 74, indent: int = 2) -> str:
    import textwrap
    return ("\n" + " " * indent).join(
        textwrap.wrap(" ".join(str(text).split()), width=width)
    )
