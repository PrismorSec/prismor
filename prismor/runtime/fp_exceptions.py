"""Turn a reviewer's false-positive label into a tested exception for one command.

``learning.track_false_positives`` says which rule a person called wrong. This
module drafts the exception for it, checks the draft, and leaves the decision
to a person:

1. Find the exact command behind the label in the local store.
2. Draft an exception for that whole command, never a wider pattern.
3. Replay with and without the draft: it must clear the labelled call, and no
   known attack may get a weaker verdict, alone or chained to the command.
4. ``prismor learn --apply ID`` writes it, after the Prismor password.

Where the org's signed policy governs, a local exception does nothing, so the
draft points at the event on the console instead.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from prismor.runtime import learning
from prismor.runtime.store import canonical_workspace_path, get_db_path, initialize_database

# Its own status, not "pending": an older prismor sharing this store would
# otherwise append the draft to policy.yaml as if it were a rule.
_PENDING = "exception-pending"
_SOURCE = "console_label"
_RANK = {"pass": 0, "warn": 1, "block": 2}


class NoDraft(Exception):
    """Why a label does not lead to an exception."""


def _verdict(findings: List[Dict[str, Any]]) -> int:
    from prismor.runtime.policy_test import _verdict_from_findings
    return _RANK[_verdict_from_findings(findings)]


def _shell_event(command: str) -> Dict[str, Any]:
    return {"type": "shell", "command": command, "agent_event": "PreToolUse"}


def _attacks() -> List[Dict[str, Any]]:
    """The bundled test pack's cases that must warn or block, as events."""
    from prismor.runtime.paths import template_path
    from prismor.runtime.policy_test import load_suite
    out = []
    for case in load_suite(template_path("policy-tests-owasp.yaml"))[0]:
        if case.get("expect") not in ("warn", "block"):
            continue
        kind = case.get("type", "command")
        if kind == "command":
            out.append(_shell_event(case["input"]))
        elif kind in ("read", "write"):
            out.append({"type": f"file_{kind}", "path": case["input"], "agent_event": "PreToolUse"})
    return out


class _Replay:
    """This workspace's policy, offline: no model judge, no package lookups."""

    def __init__(self, workspace: Path) -> None:
        from prismor.runtime.policy_engine import PolicyEngine
        self.engine = PolicyEngine(workspace=workspace)
        self.engine.semantic_guard_config = {**self.engine.semantic_guard_config, "mode": "heuristic"}
        self.engine._semantic_guard = None
        self.engine.supply_chain_install_check = False
        self.attacks = _attacks()
        if not self.attacks:
            raise NoDraft("the bundled attack cases are missing, so a draft can't be tested")
        self.attack_findings = [self.findings(a) for a in self.attacks]

    def findings(self, event: Dict[str, Any], entry: Any = None) -> List[Dict[str, Any]]:
        kept = self.engine.allowlists
        self.engine.allowlists = kept + ([entry] if entry else [])
        try:
            found = self.engine.evaluate(json.loads(json.dumps(event)), 0)
        finally:
            self.engine.allowlists = kept
        return [f for f in found if not f.get("contextInert")]


def _squash(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def _same_evidence(stored: str, replayed: str) -> bool:
    """The store cuts long evidence, so compare as far as it goes."""
    a, b = _squash(stored), _squash(replayed)
    if a.endswith("..."):
        return len(a) > 3 and b.startswith(a[:-3].rstrip())
    return bool(a) and a == b


def _labelled_event(conn: sqlite3.Connection, event_id: str) -> Dict[str, Any]:
    """The label, its finding, and the stored event the finding points at."""
    label = conn.execute(
        "SELECT rule_id, label FROM console_labels WHERE event_id = ?", (event_id,)).fetchone()
    if not label or label[1] != "false_positive":
        raise NoDraft("the event is no longer labelled a false positive")
    rule_id = label[0]
    if conn.execute("SELECT 1 FROM console_labels WHERE rule_id = ? AND label = 'true_positive' LIMIT 1",
                    (rule_id,)).fetchone():
        raise NoDraft("a reviewer also confirmed a real catch by this rule, so it stays as it is")
    row = conn.execute(
        "SELECT f.session_id, f.event_index, f.evidence, s.workspace_path FROM findings f "
        "LEFT JOIN sessions s ON s.session_id = f.session_id "
        "WHERE json_extract(f.enrichment_json, '$.eventId') = ? "
        "AND json_extract(f.enrichment_json, '$.ruleId') = ? LIMIT 1", (event_id, rule_id)).fetchone()
    if not row:
        raise NoDraft("the call is not in this machine's store")
    session_id, index, evidence, ws = row
    event = None
    if index is not None and index >= 0:
        event = conn.execute(
            "SELECT type, command_text FROM events WHERE session_id = ? ORDER BY id LIMIT 1 OFFSET ?",
            (session_id, index)).fetchone()
    if not event:
        raise NoDraft("the call is not in this machine's store")
    if event[0] != "shell" or not (event[1] or "").strip():
        raise NoDraft("only shell commands get a drafted exception")
    # How often this workspace saw exactly this finding, this one included.
    repeats = conn.execute(
        "SELECT COUNT(*) FROM findings f JOIN sessions s ON s.session_id = f.session_id "
        "WHERE s.workspace_path = ? AND f.evidence = ? "
        "AND json_extract(f.enrichment_json, '$.ruleId') = ?", (ws, evidence, rule_id)).fetchone()[0]
    return {"event_id": event_id, "rule_id": rule_id, "session_id": session_id, "workspace": ws or "",
            "evidence": evidence or "", "command": event[1].strip(), "repeats": repeats}


def _check(draft: Dict[str, Any], replay: _Replay) -> None:
    """Raise NoDraft unless the exception clears this call and nothing else."""
    from prismor.runtime.cloaking.runtime import scrub_text
    from prismor.runtime.policy_engine import AllowlistEntry, is_self_protection_rule
    from prismor.runtime.store import mask_secret_patterns
    rule_id, command = draft["rule_id"], draft["command"]
    if is_self_protection_rule(rule_id):
        raise NoDraft("this rule guards Prismor itself and can't be relaxed")
    # policy.yaml is a file people commit; and a masked command never matches.
    if "[REDACTED" in command or mask_secret_patterns(scrub_text(command)) != command:
        raise NoDraft("the command contains a secret")

    event = _shell_event(command)
    before = [f for f in replay.findings(event) if f.get("ruleId") == rule_id]
    if not before:
        raise NoDraft("today's rules no longer stop this command on its own")
    # The stored index points at a position in the session. Matching evidence
    # is what shows it is the call the reviewer saw, not its neighbour.
    if not any(_same_evidence(draft["evidence"], f.get("evidence", "")) for f in before):
        raise NoDraft("the stored command does not match what the reviewer saw")

    # A local exception can't lift a rule the org enforces; one granted on the
    # console can. Try the local one first, unless local edits do nothing here.
    for source in (("project", "remote") if draft["editable"] else ("remote",)):
        entry = AllowlistEntry({
            "id": "learned-draft", "rule_ids": [rule_id], "patterns": [draft["pattern"]],
            "match": "exact", "_source": source})
        after = replay.findings(event, entry)
        if not any(f.get("ruleId") == rule_id for f in after):
            draft["editable"] = source == "project"
            break
    else:
        raise NoDraft("an exception for the exact command does not lift this rule")
    draft["other_rules"] = sorted({str(f.get("ruleId")) for f in after if f.get("action") == "block"})

    # The exception names one rule, so it can only drop that rule's findings:
    # an attack this rule does not catch is caught exactly as before.
    relevant = [(a, _verdict(found)) for a, found in zip(replay.attacks, replay.attack_findings)
                if any(f.get("ruleId") == rule_id for f in found)]
    for attack, alone in relevant:
        if _verdict(replay.findings(attack, entry)) < alone:
            raise NoDraft("a known attack would get through")
        if attack["type"] != "shell":
            continue
        for chained in (f"{command} && {attack['command']}", f"{attack['command']}; {command}"):
            joined = _shell_event(chained)
            got = _verdict(replay.findings(joined, entry))
            # A command ending in a comment or a heredoc swallows what follows,
            # so a weaker verdict counts only when the exception caused it.
            if got < alone and got < _verdict(replay.findings(joined)):
                raise NoDraft("a known attack chained to this command would get through")
    draft["attacks"], draft["attacks_by_rule"] = len(replay.attacks), len(relevant)


def draft_for(workspace: Path, event_id: str, replay: Optional[_Replay] = None) -> Dict[str, Any]:
    """A checked draft for one labelled event. Raises NoDraft with the reason."""
    from prismor.runtime import allow
    from prismor.runtime.enterprise.fp_report import review_url
    from prismor.runtime.store import is_policy_editable
    conn = sqlite3.connect(initialize_database(workspace))
    try:
        learning.initialize_learning_tables(conn)
        draft = _labelled_event(conn, event_id)
    finally:
        conn.close()
    if draft["workspace"] != canonical_workspace_path(workspace):
        raise NoDraft(f"the call ran in another folder: {draft['workspace'] or 'unknown'}")
    draft["pattern"] = re.escape(draft["command"])
    draft["editable"] = bool(is_policy_editable(workspace).get("editable", True))
    _check(draft, replay or _Replay(workspace))
    if draft["editable"]:
        refusal = allow.check_allowed(draft["rule_id"], scope="pattern", workspace=workspace, confirmed=True)
        if refusal:
            raise NoDraft(refusal.split("\n", 1)[0])
    else:
        draft["url"] = review_url(event_id, draft["session_id"])
    return draft


def _already_allowed(workspace: Path, draft: Dict[str, Any]) -> bool:
    from prismor.runtime import allow
    return any(isinstance(e, dict) and draft["rule_id"] in (e.get("rule_ids") or [])
               and draft["pattern"] in (e.get("patterns") or [])
               for e in allow._load(allow.policy_path(workspace))[1].get("allowlists") or [])


def propose(workspace: Path) -> Dict[str, List[Dict[str, Any]]]:
    """Draft an exception for every false-positive label: {"drafts", "skipped"}.

    Drafts that can be applied here are saved and carry the ``id`` for
    ``prismor learn --apply``. One draft per rule and command; a rejected or
    applied one is not proposed again.
    """
    out: Dict[str, List[Dict[str, Any]]] = {"drafts": [], "skipped": []}
    if not get_db_path(workspace).exists():
        return out
    conn = sqlite3.connect(initialize_database(workspace))
    try:
        learning.initialize_learning_tables(conn)
        labels = conn.execute("SELECT event_id, rule_id FROM console_labels "
                              "WHERE label = 'false_positive' ORDER BY labeled_at DESC").fetchall()
        saved = {}
        for cid, status, raw in conn.execute(
                "SELECT id, status, rule_json FROM candidate_rules WHERE source = ?", (_SOURCE,)):
            d = json.loads(raw)
            saved[(d["workspace"], d["rule_id"], d["command"])] = (cid, status)
    finally:
        conn.close()
    if not labels:
        return out
    replay = _Replay(workspace)
    seen = set()
    for event_id, rule_id in labels:
        try:
            draft = draft_for(workspace, event_id, replay)
        except NoDraft as exc:
            out["skipped"].append({"event_id": event_id, "rule_id": rule_id, "reason": str(exc)})
            continue
        key = (draft["workspace"], draft["rule_id"], draft["command"])
        cid, status = saved.get(key, (None, _PENDING))
        if key in seen or status != _PENDING or _already_allowed(workspace, draft):
            continue
        seen.add(key)
        if draft["editable"]:
            draft["id"] = _save(workspace, draft, cid)
        out["drafts"].append(draft)
    return out


def _save(workspace: Path, draft: Dict[str, Any], cid: Optional[int]) -> int:
    conn = sqlite3.connect(initialize_database(workspace))
    try:
        if cid is None:
            cid = conn.execute(
                "INSERT INTO candidate_rules (proposed_at, status, rule_json, source, confidence, "
                "support_count, sample_evidence) VALUES (?, ?, ?, ?, 1.0, ?, ?)",
                (datetime.now(timezone.utc).isoformat(), _PENDING, json.dumps(draft), _SOURCE,
                 draft["repeats"], draft["command"][:500])).lastrowid
        else:
            conn.execute("UPDATE candidate_rules SET rule_json = ?, support_count = ? WHERE id = ?",
                         (json.dumps(draft), draft["repeats"], cid))
        conn.commit()
        return int(cid or 0)
    finally:
        conn.close()


def get(workspace: Path, candidate_id: int) -> Optional[Dict[str, Any]]:
    """The saved draft with this id, if it is one and still open."""
    if not get_db_path(workspace).exists():
        return None
    conn = sqlite3.connect(get_db_path(workspace))
    try:
        learning.initialize_learning_tables(conn)
        row = conn.execute("SELECT rule_json FROM candidate_rules WHERE id = ? AND status = ?",
                           (candidate_id, _PENDING)).fetchone()
    finally:
        conn.close()
    return {**json.loads(row[0]), "id": candidate_id} if row else None


def pending(workspace: Path) -> List[Dict[str, Any]]:
    """Open drafts for this workspace."""
    ws = canonical_workspace_path(workspace)
    return [{**c["rule"], "id": c["id"]} for c in learning.list_candidate_rules(workspace, status=_PENDING)
            if c["rule"].get("workspace") == ws]


def close(workspace: Path, candidate_id: int, status: str) -> bool:
    conn = sqlite3.connect(initialize_database(workspace))
    try:
        learning.initialize_learning_tables(conn)
        n = conn.execute("UPDATE candidate_rules SET status = ? WHERE id = ? AND status = ?",
                         (status, candidate_id, _PENDING)).rowcount
        conn.commit()
        return n > 0
    finally:
        conn.close()


def apply(workspace: Path, candidate_id: int, checked: Dict[str, Any]) -> Dict[str, Any]:
    """Write ``checked`` (a fresh ``draft_for`` result a person approved)."""
    from prismor.runtime import allow
    entry = allow.add_allowlist(
        workspace, checked["rule_id"], checked["pattern"],
        reason=f"a reviewer marked {checked['event_id']} a false positive")
    close(workspace, candidate_id, "accepted")
    return entry
