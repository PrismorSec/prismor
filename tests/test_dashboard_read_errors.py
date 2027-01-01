"""A database that cannot be read shows as an error, never as zero calls and zero blocks."""
import json
import shutil
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from prismor.runtime import server as srv
from prismor.runtime import store

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")

READERS = [store.get_aggregate_stats, store.get_findings_page, store.get_events_page, store.get_network_calls,
           store.get_supply_chain_stats, store.get_sessions_page, store.get_top_mcp_and_skills,
           store.get_dependency_usage]


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / ".prismor"
    home.mkdir()
    monkeypatch.setenv("PRISMOR_HOME", str(home))
    monkeypatch.setattr(store, "_MIGRATED_PATHS", set())
    return home


def _save(ws, findings=()):
    ws.mkdir(exist_ok=True)
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    store.save_session_snapshot(
        workspace=ws, session_id="s1", agent="claude", source="hook", repo_url=None,
        events=[{"ts": now, "type": "shell", "command": "ls"}] * 4,
        analysis={"summary": {"riskScore": 0, "totalFindings": 0}, "findings": list(findings), "feedMatches": []})


@pytest.mark.parametrize("read", READERS, ids=lambda f: f.__name__)
def test_unreadable_database_raises(home, monkeypatch, read):
    (home / "prismor.db").write_bytes(b"not a database " * 100)
    with pytest.raises(store.StoreReadError, match="prismor.db"):
        read()
    # A file that cannot even be opened gives no connection at all.
    monkeypatch.setattr(store, "_connect_ro", lambda p: None)
    with pytest.raises(store.StoreReadError):
        read()


def test_session_view_raises_instead_of_clean_run(home, tmp_path):
    (home / "prismor.db").write_bytes(b"not a database " * 100)
    with pytest.raises(store.StoreReadError):
        store.get_session_scoped_detail(tmp_path, "s1")


@pytest.mark.parametrize("read", READERS, ids=lambda f: f.__name__)
def test_missing_or_old_store_is_still_empty_not_an_error(home, read):
    assert "unreadable" not in read()  # no file yet
    with sqlite3.connect(home / "prismor.db") as c:
        c.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY, agent TEXT)")  # no index, few columns
        c.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, session_id TEXT, ts TEXT, type TEXT)")
    assert "unreadable" not in read()


def test_brief_lock_is_waited_out(home, tmp_path):
    _save(tmp_path / "ws")
    c = sqlite3.connect(home / "prismor.db", check_same_thread=False, isolation_level=None)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("BEGIN EXCLUSIVE")
    threading.Timer(0.7, lambda: c.execute("COMMIT")).start()
    assert store.get_sessions_page()["total"] == 1


def test_one_bad_store_keeps_the_good_data_and_is_named(home, tmp_path, monkeypatch):
    _save(tmp_path / "ws")
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database " * 100)
    good = home / "prismor.db"
    monkeypatch.setattr(store, "_state_query_workspaces", lambda: [good, bad])
    monkeypatch.setattr(store, "get_db_path", lambda p: p)
    stats = store.get_aggregate_stats()
    assert stats["kpis"]["toolCallsInspected24h"] == 4
    assert stats["unreadable"] == [str(bad)]
    assert store.get_sessions_page()["unreadable"] == [str(bad)]


def test_api_answers_500_with_the_reason(home):
    (home / "prismor.db").write_bytes(b"not a database " * 100)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.PrismorRequestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        for path in ("stats", "findings", "events", "network-calls", "supply-chain"):
            with pytest.raises(urllib.error.HTTPError) as err:
                urllib.request.urlopen(f"http://127.0.0.1:{httpd.server_address[1]}/api/{path}", timeout=20)
            assert err.value.code == 500
            assert "Could not read" in json.loads(err.value.read())["error"]
    finally:
        httpd.shutdown()


def _finding(fid, idx, sev, mode):
    return {"id": fid, "ruleId": fid, "eventIndex": idx, "severity": sev, "category": "c", "title": fid,
            "evidence": "e", "mode": mode, "action": "block"}


def test_severe_matches_that_were_not_stopped(home, tmp_path):
    _save(tmp_path / "ws", [
        _finding("watched", 0, "CRITICAL", "observe"),
        _finding("stopped", 1, "HIGH", "enforce"),
        _finding("same-call", 1, "HIGH", "observe"),  # the call was stopped by the other rule
        _finding("minor", 2, "MEDIUM", "observe")])
    from prismor.runtime import logs
    assert logs.query_logs({}, days=1, fit=True)["blocks"]["severe"] == 1


ATTENTION = r"""
const assert = require('assert'), els = {};
global.document = { getElementById: id => els[id] || (els[id] = {}) };
const fmtNum = n => String(n), safe = s => String(s);
let _attn = {ext: {review: 0}};
%s
renderAttention({blocked: 0, total: 50, severe: 3, days: 7});
assert.notEqual(els.attnTitle.textContent, 'All clear');
assert.match(els.attnList.innerHTML, /3 calls with a critical or high match ran/);
renderAttention({blocked: 0, total: 50, severe: 0, days: 7});
assert.equal(els.attnTitle.textContent, 'All clear');
const _ccCapped = false;
const line = (blocked, severe) => { const total = 50, sess = 2, winTxt = 'the last 7 days'; %s; return els.attnSub.textContent; };
assert.match(line(0, 0), /Nothing needed stopping/);
assert.doesNotMatch(line(0, 3), /Nothing needed stopping/);
assert.match(line(0, 3), /3 calls with a critical or high match ran/);
"""


def test_overview_is_not_all_clear_with_severe_matches():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    attention = HTML[HTML.index("function renderAttention(k){"):HTML.index("async function loadTopMcp")]
    sentence = HTML[HTML.index("document.getElementById('attnSub').textContent = total"):]
    sentence = sentence[:sentence.index("\n}")]
    subprocess.run([node, "-e", ATTENTION % (attention, sentence)], check=True)
