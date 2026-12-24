"""The Tool calls chart, its totals and Allow rate never show another window's numbers.

When /api/logs failed, the chart drew a 30-day series from /api/stats under the
"Last 7 days" label: 142.9k calls where the week had about 16k.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")
CHART_JS = HTML[HTML.index("const CC_SERIES"):HTML.index("function updateSessHeaders()")]

BLOCKS_JS = "\n".join(re.search(p, HTML, re.S).group(0) for p in (
    r"function vsPrevious\(pct\) \{.*?\n\}", r"function renderBlocks\(b\) \{.*?\n\}"))
STUB = """global.window = global; global.addEventListener = () => {}; global.renderHeadline = global.ssFillStats = () => {};
const chart = () => ({ data: { labels: [], datasets: [{}, {}] }, update() {} });
global.agentBarChart = chart(); global.ringChart = chart(); global.lineChart = chart(); global.windowDays = () => 7;
"""
CHECK = r"""
const assert = require('assert');
const els = {};
console.error = () => {};
global.document = { getElementById: id => els[id] || (els[id] = { textContent: 'stale', innerHTML: 'stale', clientWidth: 640,
  querySelector: () => ({}), querySelectorAll: () => [] }) };
global.fmtNum = String; global.safe = String;
let calls = [];
global.apiFetch = url => new Promise((ok, fail) => calls.push({ url, ok, fail }));
const settle = () => new Promise(r => setImmediate(r));
const NUMS = ['ccTotal', 'ccPass', 'ccFlag', 'ccAsk', 'ccBlock', 'kpiRate'];
const good = n => ({ histogram: [{ t: '2026-12-20T00:00:00Z', allowed: n, flagged: 0, asked: 0, blocked: n }],
  stats: { total: 2 * n }, blocks: { total: n, change: null, agents: [], sessions: [] } });
const blank = (why) => { NUMS.forEach(id => assert.equal(els[id].textContent, '-', why + ': ' + id)); assert.equal(window._ccPts, null, why); };
_brAt = Date.now();  // the 30-day card has its own request
(async () => {
  // First load fails.
  loadCallsChart('7'); calls.pop().fail(Object.assign(new Error('x'), { name: 'AbortError' })); await settle();
  blank('first load');
  assert.match(els.callsChart.innerHTML, /took too long/); assert.match(els.callsChart.innerHTML, /loadCallsChart\(7\)/);
  assert.equal(els.ovRateSub.textContent, 'unavailable');

  // A good load draws; a failed refresh of the same window clears it.
  loadCallsChart('7'); calls.pop().ok(good(8)); await settle();
  assert.equal(els.ccTotal.textContent, '16'); assert.equal(els.kpiRate.textContent, '50.0');
  loadCallsChart('7'); assert.equal(els.ccTotal.textContent, '16', 'a refresh keeps the bars while it loads');
  calls.pop().fail(new Error('HTTP 500')); await settle();
  blank('failed refresh');

  // A new window drops the old numbers at once, and a late answer for the old one is ignored.
  loadCallsChart('7'); calls.pop().ok(good(8)); await settle();
  loadCallsChart('7'); const old = calls.pop();
  loadCallsChart('30'); blank('window changed');
  calls.pop().ok(good(50)); await settle();
  assert.equal(els.ccTotal.textContent, '100');
  old.fail(new Error('late')); await settle();
  assert.equal(els.ccTotal.textContent, '100');
  loadCallsChart('30'); const late = calls.pop(); loadCallsChart('30'); calls.pop().ok(good(60)); late.ok(good(1)); await settle();
  assert.equal(els.ccTotal.textContent, '120');
  assert.equal(els.ccCap.textContent, ''); assert.doesNotMatch(els.ovRateSub.textContent, /last/);

  // The data stops at 30 days: a 90-day window asks for 30 and says so, before and after it loads.
  loadCallsChart('90'); blank('90 days picked'); const long = calls.pop();
  assert.match(long.url, /days=30&/); assert.match(long.url, /bucket_hours=12&/);
  assert.match(els.ccCap.textContent, /last 30 days/);
  long.ok(good(70)); await settle();
  assert.match(els.ovRateSub.textContent, /last 30 days/); assert.match(els.ccCap.textContent, /last 30 days/);
  loadCallsChart('7'); assert.equal(els.ccCap.textContent, '');
})().catch(e => { process.stdout.write(String(e.stack)); process.exit(1); });
"""


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_failed_or_late_request_shows_no_other_windows_numbers():
    r = subprocess.run(["node", "-"], input=STUB + BLOCKS_JS + CHART_JS + CHECK, capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert r.returncode == 0, r.stdout + r.stderr


def test_stats_series_is_not_a_stand_in():
    body = re.search(r"async function loadCallsChart\((.*?)\n}", HTML, re.S).group(0)
    assert "loadCallsChart(days)" in HTML and "Fallback" not in body
