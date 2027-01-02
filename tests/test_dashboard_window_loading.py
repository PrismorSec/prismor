"""Picking another time window shows that it is loading, and never leaves the old one's data up.

On a 6.8 GB store the 90-day sessions list took 34 s. The page gave up after 8 s,
said so only in the console, and kept the 7-day rows on screen.
"""
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")
WINDOW_JS = HTML[HTML.index("const WIN_READ_MS"):HTML.index("function fmtMtime(mt)")]

CHECK = r"""
const assert = require('assert');
const els = {};
const make = () => { const c = new Set(), a = {}; return { hidden: true, textContent: '', a, cls: c, closest: () => null,
  classList: { add: x => c.add(x), remove: x => c.delete(x) }, setAttribute: (k, v) => a[k] = v, removeAttribute: k => delete a[k] }; };
global.document = { getElementById: id => els[id] || (els[id] = make()),
  querySelectorAll: () => Object.values(els).filter(e => e.cls.has('win-wait')) };
let calls = [];
global.apiFetch = (url, o) => new Promise((ok, fail) => {
  calls.push({ url, ok, fail });
  o.signal.addEventListener('abort', () => fail(Object.assign(new Error('x'), { name: 'AbortError' })));
});
const settle = () => new Promise(r => setImmediate(r));
(async () => {
  // A poll joins the read that is already running, and a later one starts afresh.
  const a = winFetch('/x'), b = winFetch('/x');
  assert.equal(calls.length, 1); calls.pop().ok(1);
  assert.deepEqual([await a, await b], [1, 1]); await settle();
  winFetch('/x').then(() => {}); assert.equal(calls.length, 1); calls.pop().ok(1); await settle();

  // 30 then 90 days: the 30-day read is dropped and cannot end the 90-day loading state.
  const seen = [];
  const load = d => async () => { try { seen.push(await winFetch('/s?days=' + d)); } catch (e) { seen.push(e.stale ? 'stale' : e.name); } };
  const fast = async () => {};
  loadWindow(30, [[load(30), ['kpi']]]);
  assert.equal(els.winLoading.hidden, false);
  assert.match(els.winLoadingTxt.textContent, /last 30 days/);
  loadWindow(90, [[load(90), ['kpi']], [fast, ['quick']]]); await settle(); await settle();
  assert.deepEqual(seen, ['stale']);
  assert.match(els.winLoadingTxt.textContent, /last 90 days/);
  assert.equal(els.winLoading.hidden, false);
  assert(els.kpi.cls.has('win-wait')); assert.equal(els.kpi.a['aria-busy'], 'true');
  assert(!els.quick.cls.has('win-wait'), 'a card clears as soon as its own data lands');
  calls.pop().ok('ninety'); await settle(); await settle();
  assert.deepEqual(seen, ['stale', 'ninety']);
  assert.equal(els.winLoading.hidden, true); assert(!els.kpi.cls.has('win-wait')); assert(!('aria-busy' in els.kpi.a));

  // A failure is the loader's to report; the loading state still ends.
  loadWindow(1, [[load(1), ['kpi']]]); assert.match(els.winLoadingTxt.textContent, /last 24 hours/);
  calls.pop().fail(new Error('HTTP 500')); await settle(); await settle();
  assert.equal(seen.pop(), 'Error'); assert.equal(els.winLoading.hidden, true);
})().catch(e => { console.log(e); process.exit(1); });
"""


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_window_change_shows_loading_and_drops_the_old_reads():
    out = subprocess.run(["node", "-e", WINDOW_JS + CHECK], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stdout + out.stderr


def test_tool_breakdown_follows_the_window(tmp_path, monkeypatch):
    from prismor.runtime import store

    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    db = store.get_db_path(store.prismor_home())
    db.parent.mkdir(parents=True, exist_ok=True)
    store.initialize_database(store.prismor_home())
    now = datetime.now(timezone.utc)
    conn = store.sqlite3.connect(db)
    for i, days_ago in enumerate((1, 20, 60)):
        ts = (now - timedelta(days=days_ago)).isoformat()
        conn.execute("INSERT INTO events (session_id, ts, type, raw_json) VALUES (?, ?, 'shell', '{}')", (f"s{i}", ts))
    conn.commit()
    conn.close()
    counts = [sum(t["count"] for t in store.get_aggregate_stats(hours=d * 24)["toolCallBreakdown"]) for d in (7, 30, 90)]
    assert counts == [1, 2, 3]
