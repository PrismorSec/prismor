"""Blocked calls open in Logs, session tables fit a small window, Pause works on a phone."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")
needs_node = pytest.mark.skipif(not shutil.which("node"), reason="node not installed")


def _fn(name):
    return re.search(r"^function " + name + r"\((?:[^\n]*}\n|.*?^}\n)", HTML, re.S | re.M).group(0)


def _node(script):
    r = subprocess.run(["node", "-e", script], capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert r.returncode == 0, r.stderr


STUBS = """
const assert = require('assert'), els = {}, clicked = [];
const el = id => els[id] = els[id] || {id, value: 'old', click: () => clicked.push(id)};
const document = {getElementById: el, querySelector: el};
const safe = x => String(x), safeAttr = safe, safeJsArg = safe, fmtNum = String, fmtTok = String;
"""


@needs_node
def test_both_blocked_links_open_logs_with_only_that_filter():
    tile = re.search(r'aria-label="Open blocked calls" onclick="([^"]+)"', HTML).group(1)
    _node(STUBS + """
const LOG_FACETS = [['status'], ['rule'], ['type'], ['tool'], ['server'], ['agent'], ['session']];
let _logs, _attn = {ext: {review: 0}};
""" + _fn("openLogs") + _fn("renderAttention") + """
const go = days => { renderAttention({blocked: 3, total: 9, days}); return el('attnList').innerHTML; };
const link = go('7').match(/onclick="([^"]+)"/)[1];
for (const js of [link, """ + repr(tile) + """]) {
  _logs = {f: {status: ['flagged'], rule: ['r'], type: [], tool: [], server: [], agent: ['codex'], session: ['s']}, q: 'old', page: 4};
  eval(js);
  assert.deepStrictEqual(_logs.f, {status: ['blocked'], rule: [], type: [], tool: [], server: [], agent: [], session: []});
  assert.deepStrictEqual([_logs.q, _logs.page, clicked.pop()], ['', 1, '.tab-btn[data-tab="logs"]']);
}
assert(!/30 days/.test(go('30').split('</b>')[1]));
assert(/Logs cover the last 30 days/.test(go('90')));
""")


@needs_node
def test_a_session_column_is_dropped_with_its_heading():
    # The heading and the cell are hidden by class: one without the other shifts every column after it.
    _node(STUBS + """
let _showMcpHandshakes;
const statusPill = () => '', agentIcon = () => '', workspaceName = safe, shortId = safe, sessCostCell = () => '$1';
""" + _fn("sessWsSub") + _fn("renderSessionControl") + """
renderSessionControl([{sessionId: 'a', workspaceName: 'shop', costTokens: 5, costKnown: 1, costUsd: 1}]);
const [head, row] = el('sessCtrlBody').innerHTML.split('</thead>');
const dropped = (html, re) => html.match(re).slice(0, 8).map(t => (t.match(/at-(wide|mid)/) || [''])[0]);
assert.deepStrictEqual(dropped(head, /<th\\b[^>]*>/g), ['', '', '', 'at-wide', 'at-mid', '', '', '']);
assert.deepStrictEqual(dropped(row, /<td\\b[^>]*>/g), ['', '', '', 'at-wide', 'at-mid', '', '', '']);
assert(/sess-ws-sub">shop</.test(row));  // the workspace stays, under the name
""")


def test_pause_is_on_a_phone_and_big_enough_to_tap():
    phone = HTML[HTML.rindex("@media (max-width:640px)"):HTML.index("</style>\n</head>")]
    hidden = " ".join(re.findall(r"([^{}]*)\{display:none !important\}", phone))
    assert "#refreshBtn" in hidden and "#rtPause" not in hidden and "#modeChip" not in hidden
    assert "#rtPause .upgrade-btn{width:44px;height:44px" in phone
