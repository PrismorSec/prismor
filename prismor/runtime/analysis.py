"""Session analysis: run the policy engine over a session's events.

Lives below the CLI so the runtime, the proxy, the MCP gateway and the
transcript replayer can call it without importing ``prismor.runtime.cli``.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from prismor.runtime.feed import load_feed, match_advisories
from prismor.runtime.policy_engine import PolicyEngine, drop_post_twin_findings

SEVERITY_WEIGHT = {
    "CRITICAL": 30,
    "HIGH": 18,
    "MEDIUM": 8,
    "LOW": 3,
    "UNKNOWN": 1,
}

# Time one more backlog event may need, kept free before the hook's deadline.
_BACKLOG_RESERVE_S = 2.0
# Kept free for saving the sidecar and the session when an event is cut short.
_SAVE_RESERVE_S = 1.0
# An event cut short after this long, or twice, is given up on.
_EVENT_TRY_S = 2.0

_SECRET_PATTERNS = re.compile(
    r"((?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{10,})"    # GitHub tokens
    r"|((?:sk|pk)[-_][A-Za-z0-9-]{16,})"                            # Stripe/OpenAI keys
    r"|((?:AKIA)[A-Z0-9]{12,})"                                    # AWS access keys
    r"|(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,})"           # JWTs
    r"|((?:token|secret|password|bearer|apikey)[\s=:\"']+\S{8,})", # key=value secrets
    re.IGNORECASE,
)


def analyze_events(
    events: List[Dict[str, Any]],
    *,
    repo_root: Path,
    workspace: Optional[Path] = None,
    session_id: str = "",
    start: int = 0,
    prior_findings: Optional[List[Dict[str, Any]]] = None,
    judge_from: int = 0,
    gate: Optional[Callable[[int], str]] = None,
) -> Dict[str, Any]:
    """Evaluate ``events[start:]``. Events before ``judge_from`` get no LLM judge
    and no package registry lookup (the heuristic and the rules still run): see
    analyze_session_incremental. ``gate(index)`` is asked before each event and
    may answer "stop" or "skip"; ``analyzed`` in the result is how many events
    are behind us. An event still running at the hook's soft deadline ends the
    loop; ``cutAfter`` is then the seconds it had."""
    import time
    from contextlib import nullcontext
    from prismor.runtime.hook_failclosed import run_until
    no_judge: Any = nullcontext
    if start < judge_from:  # only then: the import costs ~10ms on a hook with no judge
        from prismor.runtime.semantic_guard_v2 import judge_deadline
        no_judge = lambda: judge_deadline(0)  # noqa: E731
    engine = PolicyEngine(workspace=workspace)
    engine.stored = True
    findings: List[Dict[str, Any]] = list(prior_findings or [])
    analyzed = start
    cut_after: Optional[float] = None
    for index in range(start, len(events)):
        step = gate(index) if gate is not None else ""
        if step == "stop":
            break
        if step == "skip":
            analyzed = index + 1
            continue
        engine.backlog = index < judge_from
        found: List[Dict[str, Any]] = []

        def evaluate() -> None:
            with no_judge() if engine.backlog else nullcontext():
                found.extend(engine.evaluate(events[index], index, session_id=session_id))
        began = time.monotonic()
        if not run_until(_SAVE_RESERVE_S, evaluate):
            cut_after = time.monotonic() - began
            break
        analyzed = index + 1
        findings.extend(drop_post_twin_findings(found, events, index, findings))

    feed_matches = match_advisories(findings, load_feed(repo_root))
    summary = {
        "totalEvents": len(events),
        "totalFindings": len(findings),
        "riskScore": min(100, sum(SEVERITY_WEIGHT.get(finding.get("severity", "UNKNOWN"), 1) for finding in findings)),
        "severityBreakdown": severity_breakdown(findings),
    }
    return {
        "summary": summary,
        "findings": sorted(findings, key=lambda item: SEVERITY_WEIGHT.get(item.get("severity", "UNKNOWN"), 0), reverse=True),
        "feedMatches": feed_matches,
        "blockCategories": sorted(engine.block_categories),
        "analyzed": analyzed,
        "cutAfter": cut_after,
    }


def analyze_session_incremental(
    events: List[Dict[str, Any]],
    *,
    repo_root: Path,
    workspace: Path,
    session_id: str,
) -> Dict[str, Any]:
    """``analyze_events`` for a live session: evaluate only the events added
    since the last call and carry the earlier findings forward from a sidecar
    next to the session log, so a hook call costs O(new events) instead of
    O(session) (#477). Cross-event state lives in the on-disk taint store, not
    the engine, so this matches a full replay. A missing or out-of-step sidecar
    falls back to a full analysis.

    A sidecar AHEAD of ``events`` is not out of step: concurrent hooks in one
    session (parallel subagents share it) each append, then read, then take
    this lock, so one can find a later call already analysed past its view.
    That view's findings are the sidecar's, cut to its length. Replaying the
    whole session here instead cost ~20s on a 1.5k-event session, under the
    lock, and every other hook in the session queued behind it.

    Only the newest event may wait on the LLM judge. Earlier unanalysed events
    are backlog (a hook that crashed or timed out, a parallel subagent's call
    that has its own decision): their verdict cannot block anything now, and
    judging them spent the live call's time budget. One slow verdict in the
    backlog refused every later call in the session this way. The same holds
    for package registry lookups: a backlog of install commands cost 88s on a
    real session, so every call timed out before the sidecar could advance.

    The sidecar also advances when the backlog is not finished: the loop stops
    before the hook's deadline and the next call carries on from there. A
    backlog event that got a hook killed (its index is still in the attempt
    file) is skipped, not tried again by every later call."""
    from prismor.runtime import perf
    from prismor.runtime.hook_failclosed import time_left
    from prismor.runtime.store import locked_json_update, session_analysis_path
    sidecar = session_analysis_path(workspace, session_id)
    attempt = sidecar.with_suffix(".attempt")
    with locked_json_update(sidecar) as state:
        done = state.get("events")
        prior = state.get("findings")
        if isinstance(done, int) and done > len(events) > 0 and isinstance(prior, list):
            seen = [f for f in prior if isinstance(f, dict)
                    and isinstance(f.get("eventIndex"), int) and f["eventIndex"] < len(events)]
            return analyze_events(events, repo_root=repo_root, workspace=workspace,
                                  session_id=session_id, start=len(events), prior_findings=seen)
        if not (isinstance(done, int) and 0 < done <= len(events) and isinstance(prior, list)):
            done, prior = 0, []
        newest = len(events) - 1
        # Every event that got a hook killed since the last save, not only the
        # last one: two slow neighbours took turns and no call got past them.
        try:
            killed_on = set(attempt.read_text(encoding="utf-8").split()) if done < newest else set()
        except (OSError, ValueError):
            killed_on = set()

        def gate(index: int) -> str:
            left = time_left()
            if index > done and left is not None and left < _BACKLOG_RESERVE_S:
                perf.degraded("session_analysis:backlog")
                return "stop"
            if index < newest:
                if str(index) in killed_on:
                    perf.degraded("session_analysis:skipped_event")
                    state["skipped"] = [*(state.get("skipped") or []), index]
                    return "skip"
                try:
                    attempt.write_text(" ".join([*killed_on, str(index)]), encoding="utf-8")
                except OSError:
                    pass
            return ""

        analysis = analyze_events(events, repo_root=repo_root, workspace=workspace,
                                  session_id=session_id, start=done, prior_findings=prior,
                                  judge_from=newest, gate=gate)
        before = state.pop("cut", None)
        if analysis["cutAfter"] is not None:
            perf.degraded("session_analysis:cut")
            index = analysis["analyzed"]
            if index < newest and (analysis["cutAfter"] >= _EVENT_TRY_S or before == index):
                # It had a fair try and did not finish: later calls go on without it.
                state["skipped"] = [*(state.get("skipped") or []), index]
                analysis["analyzed"] += 1
            else:
                state["cut"] = index
        state["events"] = analysis["analyzed"]
        state["findings"] = analysis["findings"]
        # Bytes of the log that hold exactly these events, one per line: the
        # next hook call decodes only what comes after (read_session_events_since).
        # Also when some are still waiting: losing the place made every call of a
        # busy session decode the whole log, which kept it behind.
        clean_offset = getattr(events, "clean_offset", None)
        offset = clean_offset(analysis["analyzed"]) if clean_offset else None
        if offset:
            state["offset"] = offset
        else:
            state.pop("offset", None)
    if done < newest:  # only once the sidecar holds what the file said
        attempt.unlink(missing_ok=True)
    return analysis


def severity_breakdown(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for finding in findings:
        summary[finding.get("severity", "UNKNOWN")] += 1
    return summary
