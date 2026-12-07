"""Session analysis: run the policy engine over a session's events.

Lives below the CLI so the runtime, the proxy, the MCP gateway and the
transcript replayer can call it without importing ``prismor.runtime.cli``.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from prismor.runtime.feed import load_feed, match_advisories
from prismor.runtime.policy_engine import PolicyEngine, drop_post_twin_findings

SEVERITY_WEIGHT = {
    "CRITICAL": 30,
    "HIGH": 18,
    "MEDIUM": 8,
    "LOW": 3,
    "UNKNOWN": 1,
}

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
) -> Dict[str, Any]:
    """Evaluate ``events[start:]``. Events before ``judge_from`` get no LLM judge
    and no package registry lookup (the heuristic and the rules still run): see
    analyze_session_incremental."""
    from contextlib import nullcontext
    no_judge: Any = nullcontext
    if start < judge_from:  # only then: the import costs ~10ms on a hook with no judge
        from prismor.runtime.semantic_guard_v2 import judge_deadline
        no_judge = lambda: judge_deadline(0)  # noqa: E731
    engine = PolicyEngine(workspace=workspace)
    findings: List[Dict[str, Any]] = list(prior_findings or [])
    for index in range(start, len(events)):
        engine.backlog = index < judge_from
        with no_judge() if engine.backlog else nullcontext():
            found = engine.evaluate(events[index], index, session_id=session_id)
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
    real session, so every call timed out before the sidecar could advance."""
    from prismor.runtime.store import locked_json_update, session_analysis_path
    sidecar = session_analysis_path(workspace, session_id)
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
        analysis = analyze_events(events, repo_root=repo_root, workspace=workspace,
                                  session_id=session_id, start=done, prior_findings=prior,
                                  judge_from=len(events) - 1)
        state["events"] = len(events)
        state["findings"] = analysis["findings"]
        # Bytes of the log that hold exactly these events, one per line: the
        # next hook call decodes only what comes after (read_session_events_since).
        if getattr(events, "clean_count", None) == len(events):
            state["offset"] = events.clean_end  # type: ignore[attr-defined]
        else:
            state.pop("offset", None)
    return analysis


def severity_breakdown(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    summary = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    for finding in findings:
        summary[finding.get("severity", "UNKNOWN")] += 1
    return summary
