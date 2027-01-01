""""Threats by Category" counts every match, so it adds up to "Rules fired".

It listed six fixed categories and dropped the rest: 77% of matches on a real
store, the largest group among them.
"""
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from prismor.runtime import store

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")

ROWS = [("prompt_injection_semantic", "HIGH")] * 5 + [("prompt_injection", "HIGH")] * 2 + [
    ("lethal_trifecta", "CRITICAL"), ("pii_exposure", "MEDIUM"), ("tool_call_abuse", "HIGH"),
    ("remote_execution", "HIGH"), ("audit", "INFO")]


def _save(ws, session_id, rows, ts):
    ws.mkdir(exist_ok=True)
    findings = [{"id": f"{session_id}-{i}", "ruleId": "r", "eventIndex": i, "severity": sev, "category": cat,
                 "title": "t", "evidence": "e", "mode": "observe", "action": "block"} for i, (cat, sev) in enumerate(rows)]
    store.save_session_snapshot(
        workspace=ws, session_id=session_id, agent="claude", source="hook", repo_url=None,
        events=[{"ts": ts, "type": "shell", "command": "x"}] * len(rows),
        analysis={"summary": {"riskScore": 0, "totalFindings": len(rows)}, "findings": findings, "feedMatches": []})


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    monkeypatch.setattr(store, "_MIGRATED_PATHS", set())
    now = time.time()
    fmt = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    _save(tmp_path / "ws", "now", ROWS, fmt(now))
    _save(tmp_path / "ws", "before", ROWS, fmt(now - 36 * 3600))
    import sqlite3
    with sqlite3.connect(store.get_db_path(tmp_path / "ws")) as c:
        c.execute("UPDATE sessions SET updated_at = ? WHERE session_id = 'now'", (fmt(now),))
        c.execute("UPDATE sessions SET updated_at = ? WHERE session_id = 'before'", (fmt(now - 36 * 3600),))
    return tmp_path / "ws"


def test_categories_add_up_to_rules_fired(ws):
    s = store.get_aggregate_stats(hours=24)
    assert sum(s["threatsByCategory"].values()) == sum(s["severityBreakdown"].values()) == len(ROWS)
    assert s["threatsByCategory"]["lethal_trifecta"] == 1
    # The judge finds the same thing the pattern rules do: one group.
    assert s["threatsByCategory"]["prompt_injection"] == 7
    assert "prompt_injection_semantic" not in s["threatsByCategory"]
    # Same matches in both windows, so no change.
    assert s["kpis"]["deltas"]["threats"] == 0.0


@pytest.mark.parametrize("category", ["prompt_injection", "tool_call_abuse", "lethal_trifecta"])
def test_category_filter_finds_the_rows_the_chart_counts(ws, category):
    counted = store.get_aggregate_stats(hours=24)["threatsByCategory"][category]
    assert store.get_findings_page(category=category, since_hours=24)["total"] == counted


def test_chart_names_the_largest_and_folds_the_rest_into_other():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    js = HTML[HTML.index("const ranked=Object.entries(threats)"):HTML.index("_donutKeys=top.map(")]
    subprocess.run([node, "-e", "const assert=require('assert');const threats={a:1,b:9,c:8,d:7,e:6,f:5,g:4,h:0,i:2};"
                    + js + "assert.deepEqual(top,[['b',9],['c',8],['d',7],['e',6],['f',5],['g',4],['other',3]]);"], check=True)
