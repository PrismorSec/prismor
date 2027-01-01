"""The Agent friction card asks once more when the first read after a restart passes the time limit."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")
LOAD_JS = "\n".join(re.search(p, HTML, re.S).group(0) for p in (
    r"async function loadFriction\(\) \{.*?\n\}", r"let _stopsDrawn = false.*?(?=\n// ── Extensions)"))
CHECK = r"""
const assert = require('assert');
const out = {}, els = { frictionOut: out, stopsOut: {}, stopsNote: {} };
global.extWhen = String;
global.window = global; global.safe = global.safeAttr = String; global.windowDays = () => 7;
global.document = { getElementById: id => els[id], querySelector: () => null };
const late = Object.assign(new Error('took too long'), { name: 'AbortError' }), data = { sessions: 2, stopsDays: 7, patterns: [
  { command: 'npm test', sessions: 2, failures: 3, error: 'no module', agentsMd: '- x' }] };
const run = async (...answers) => {
  let n = 0; out.innerHTML = '';
  global.winFetch = async () => { const a = answers[n++]; if (a instanceof Error) throw a; return a; };
  await loadFriction(); return n;
};
(async () => {
  assert.equal(await run(new Error('HTTP 500')), 1); assert.match(els.stopsOut.innerHTML, /HTTP 500/);
  assert.equal(await run(data), 1); assert.match(out.innerHTML, /npm test/);
  assert.match(els.stopsOut.innerHTML, /No rule or guard stopped a call/);
  await run({ ...data, stopsUnsure: 3 });
  assert.match(els.stopsOut.innerHTML, /3 of these come from Prismor.s own record/);
  const stop = (by, detail) => ({ by, detail, tool: 'Bash', ts: 't', sessionId: 's1', error: 'PreToolUse:Bash hook error: [command hook 1]: Prismor blocked this action: r' });
  await run({ ...data, stopsTotal: 2, stops: [stop('prismor', 'rm x'), stop('timeout', 'slow y')] });
  assert.match(els.stopsOut.innerHTML, /<b>1<\/b><span><i><\/i>Check timed out/);
  assert.match(els.stopsOut.innerHTML, /rm x.*>R<\/button>/s);  // the reason, without the hook's wrapper words
  assert.doesNotMatch(els.stopsOut.innerHTML, /slow y/);       // timeouts wait for their tile
  pickStopKind('timeout');
  assert.match(els.stopsOut.innerHTML, /slow y/); assert.doesNotMatch(els.stopsOut.innerHTML, /rm x/);
  pickStopKind('timeout');
  assert.equal(await run(late, data), 2); assert.match(out.innerHTML, /npm test/);
  assert.equal(await run(late, late, data), 2); assert.match(out.innerHTML, /took too long/);
  assert.equal(await run(new Error('HTTP 500'), data), 1); assert.match(out.innerHTML, /HTTP 500/);
})().catch(e => { console.error(e); process.exit(1); });
"""


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
def test_friction_card_retries_a_timeout_once():
    r = subprocess.run(["node", "-e", LOAD_JS + CHECK], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr


def test_friction_card_loads_after_the_other_startup_requests():
    boot = HTML.split("const _bootTasks = [", 1)[1].split("\n];", 1)
    assert "loadFriction" not in boot[0]
    assert "Promise.allSettled(_bootTasks).then(() => loadFriction());" in boot[1]
