"""Every blocked number on the dashboard is one count: calls Prismor stopped.

The Overview tile, the chart, the Sessions tile and the "Stopped by Prismor"
card each counted something else and disagreed on one screen (728, 628, 52).
"""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from test_session_blocked_count import REFUSED, SID, _build, home  # noqa: F401

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


@pytest.fixture
def logs(home, monkeypatch):  # noqa: F811
    from prismor.runtime import logs, refusals
    for store in (logs._IDX, logs._RECENT, logs._BLOCKS, refusals._FILES, refusals._PATHS):
        store.clear()
    monkeypatch.setattr(logs, "_cutoff", lambda days: "2025-01-01T00:00:00")  # the fixture's calls are old
    return logs


def _end_line(tmp_path):
    with open(tmp_path / "t.jsonl", "a") as fh:  # a real transcript ends every row with a newline
        fh.write("\n")


@pytest.mark.parametrize("transcript", [True, False])
@pytest.mark.parametrize("twice", [True, False])
def test_the_dashboard_counts_what_the_session_page_counts(logs, tmp_path, transcript, twice):
    page = _build(tmp_path, transcript=transcript, twice=twice)
    _end_line(tmp_path)
    want = sum(ev["verdict"] == "blocked" for ev in page["recent_events"])
    d = logs.query_logs({}, days=7, fit=True)
    assert want >= 2
    assert d["stats"]["blocked"] == d["blocks"]["total"] == logs.stops(7)["stopsTotal"] == want
    assert sum(a["blocked"] for a in d["blocks"]["agents"]) == want
    assert logs.blocked_by_session(7) == {SID: want}
    # The record opened from the list says the same as the list.
    for it in d["items"]:
        if it["id"] and not twice:  # the second log of one call is listed as flagged, so it counts once
            assert logs.get_log_event(it["id"], it["post"])["status"] == it["status"], it


def test_a_call_that_ran_is_flagged_and_a_timeout_is_blocked(logs, tmp_path):
    _build(tmp_path)
    _end_line(tmp_path)
    by = {}
    for it in logs.query_logs({}, days=7)["items"]:
        by[it["detail"]] = it["status"]
    assert by["run refused"] == "blocked" and by["run ran"] == "flagged"
    assert by["run late"] == "blocked"  # its timeout left no event at all
    stops = {s["detail"]: s for s in logs.stops(7)["stops"]}
    assert stops["run late"]["by"] == "timeout" and "nope" in stops["run refused"]["error"]
    assert logs.stops(7)["stopsUnsure"] == 0


def test_blocks_without_a_transcript_are_marked_unsure(logs, tmp_path):
    _build(tmp_path, transcript=False)
    d = logs.stops(7)
    assert d["stopsUnsure"] == d["stopsTotal"] > 0


def test_only_whole_new_lines_are_read(logs, tmp_path):
    _build(tmp_path)
    _end_line(tmp_path)
    before = logs.stops(7)["stopsTotal"]
    use = {"type": "assistant", "timestamp": "2026-01-01T00:08:00Z", "message": {"content": [
        {"type": "tool_use", "id": "new", "name": "Bash", "input": {"command": "run new"}}]}}
    res = {"type": "user", "timestamp": "2026-01-01T00:08:01Z", "message": {"content": [
        {"type": "tool_result", "tool_use_id": "new", "content": REFUSED, "is_error": True}]}}
    line = json.dumps(res) + "\n"
    with open(tmp_path / "t.jsonl", "a") as fh:
        fh.write(json.dumps(use) + "\n" + line[:40])
    assert logs.stops(7)["stopsTotal"] == before
    with open(tmp_path / "t.jsonl", "a") as fh:
        fh.write(line[40:])
    assert logs.stops(7)["stopsTotal"] == before + 1


def test_the_chart_covers_the_whole_window(logs, monkeypatch):
    from datetime import datetime, timedelta, timezone
    old = (datetime.now(timezone.utc) - timedelta(days=7) + timedelta(minutes=1)).isoformat()
    row = (1, old, "s", "shell", "PreToolUse", "Bash", "", "x", 0, "claude", "")
    monkeypatch.setattr(logs, "_all_rows", lambda days: [(0, row, "blocked", [], None)])
    d = logs.query_logs({}, days=7, bucket_hours=3)
    assert sum(b["blocked"] for b in d["histogram"]) == d["stats"]["blocked"] == 1


def test_nothing_to_compare_with_is_not_zero_percent():
    from prismor.runtime.store import pct_change
    assert pct_change(5, 0) is None and pct_change(5, None) is None
    assert pct_change(5, 4) == 25.0 and pct_change(4, 4) == 0.0


def test_a_quiet_agent_keeps_its_sessions(home, tmp_path):  # noqa: F811
    """They were picked out of the newest 200 sessions of every agent."""
    import sqlite3
    from prismor.runtime import store
    ws = tmp_path / "ws"
    ws.mkdir()
    store.register_workspace(ws)
    empty = {"summary": {"totalFindings": 0, "riskScore": 0}, "findings": [], "feedMatches": []}
    store.save_session_snapshot(workspace=ws, session_id="quiet", agent="antigravity", source="hook", repo_url=None,
                                events=[], analysis=empty)
    conn = sqlite3.connect(store.get_db_path(ws))
    conn.execute("UPDATE sessions SET findings_count = 3, updated_at = '2026-01-01T00:00:00Z'")
    cols = [r[1] for r in conn.execute("PRAGMA table_info(sessions)")]
    vals = ", ".join("'busy-' || n" if c == "session_id" else "'claude'" if c in ("agent", "agent_name")
                     else "'2026-01-02T00:00:00Z'" if c == "updated_at" else c for c in cols)
    conn.execute(f"WITH RECURSIVE k(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM k WHERE n < 250) "
                 f"INSERT INTO sessions ({', '.join(cols)}) SELECT {vals} FROM sessions, k WHERE session_id = 'quiet'")
    conn.execute("UPDATE sessions SET agent_name = 'my-label' WHERE session_id = 'quiet'")
    conn.commit()
    for name in ("antigravity", "my-label"):  # an agent page is opened by either
        d = store.get_sessions_page(agent=name, limit=25)
        assert [s["sessionId"] for s in d["items"]] == ["quiet"] and d["findingsTotal"] == 3
    assert "_allSessionsCache.filter(s=>sessionBelongsToAgent" not in HTML


CARDS_JS = "\n".join(re.search(p, HTML, re.S).group(0) for p in (
    r"function vsPrevious\(pct\) \{.*?\n\}", r"function renderBlocks\(b\) \{.*?\n\}"))
CARDS_CHECK = r"""
const assert = require('assert');
let days = 7; const els = {}, chart = () => ({ data: { labels: [], datasets: [{}] }, update() {} });
global.window = global; global.windowDays = () => days; global.fmtNum = String; global.safe = String;
global._ccCapped = false; global.CC_MAX_DAYS = 30; global.agentBarChart = chart(); global.ringChart = chart();
global.sessLink = global.agentLink = global.agentIcon = global.tsCell = () => '';
global.document = { getElementById: id => els[id] || (els[id] = {}) };
const b = { total: 25, change: 291.9, agents: [], sessions: [], calls: 1000 };
renderBlocks(b);
assert.equal(els.kpiDangerous.textContent, '25'); assert.equal(els.ssBlocked.textContent, '25');
assert.equal(els.kpiDangerousDelta.textContent, '+291.9% vs previous 7 days');
assert.equal(els.kpiRate.textContent, '97.5'); assert.equal(els.ovRateSub.textContent, '975 of 1000 not blocked');
days = 1; renderBlocks({ ...b, change: -3 }); assert.equal(els.ssBlockedSub.textContent, '-3% vs previous 24 hours');
renderBlocks({ ...b, change: null }); assert.equal(els.ssBlockedSub.textContent.trim(), '');
_ccCapped = true; days = 90; renderBlocks(b); assert.equal(els.ssBlockedSub.textContent, 'last 30 days');
assert.equal(els.ovRateSub.textContent, '975 of 1000 not blocked, last 30 days');
renderBlocks(null); assert.equal(els.kpiDangerous.textContent, '-'); assert.equal(els.kpiRate.textContent, '-');
"""


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_the_cards_say_what_they_count():
    r = subprocess.run(["node", "-e", CARDS_JS + CARDS_CHECK], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "vs yesterday" not in HTML
