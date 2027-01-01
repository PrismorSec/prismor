"""The session page lists the newest turn first, and can show only the prompts."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from prismor.runtime import server

_HTML = Path(server.__file__).with_name("dashboard.html")
_NODE = shutil.which("node")

# A document just big enough to render the tree into, read back as rows of text.
_DRIVER = r"""
const h = require('fs').readFileSync(process.argv[1], 'utf8');
const cut = (a, b) => h.slice(h.indexOf(a), h.indexOf(b));
const el = () => ({ children: [], dataset: {}, style: {}, className: '', innerHTML: '',
  classList: { add(){}, toggle(){} }, appendChild(c){ this.children.push(c); } });
const ids = {};
const document = { createElement: el, getElementById: id => ids[id] = ids[id] || el() };
const src = cut('const LANE_LABEL', 'function treeRowEl')
  + "const treeRowEl = o => ({row: o.cls + ':' + o.label});"
  + "const treeLeafEl = (ev, i) => ({row: 'leaf:' + eventSummary(ev), i});"
  + "const flowVerdict = ev => ev.v || 'allow', safe = String, fmtNum = String, fmtMs = String, subagentCards = el;"
  + "let _amap = null, _amapSel = 'main', _flowTrail, _flowVisible, _flowVerdictFilter = 'all';"
  + cut('// What the person typed', 'function treeToggleAll')
  + "return {renderSessionFlow, setFlowVerdictFilter, visible: () => _flowVisible};";
const page = new Function('document', src)(document);
const rows = n => n.row ? [[n.row, n.i]] : (n.children || []).flatMap(rows);
const say = (m, extra) => ({type:'prompt', lane:'prompt', artifacts:{user_message:m, ...extra}});
const run = (c, v) => ({type:'shell', lane:'shell', v, artifacts:{command:c}});
const trail = [say('first'), run('ls'), say('second'), say('second'), run('pwd'),
  say('told to a subagent', {subagent_id: 'x'}),
  say('<task-notification><task-id>b1</task-id><summary>done</summary></task-notification>'), say('third')];
const shown = () => {
  const list = rows(ids.sessFlowCanvas);
  ids.sessFlowCanvas.children = [];
  // Clicking a row opens _flowVisible[i], so each row must still point at its own event.
  const right = list.every(([r, i]) => i === undefined || r.includes((page.visible()[i].artifacts.user_message || page.visible()[i].artifacts.command).slice(0, 4)) || r.includes('b1'));
  return {list: list.map(x => x[0]), right};
};
page.renderSessionFlow(trail);
const out = {all: shown()};
page.setFlowVerdictFilter('prompt'); out.prompt = shown(); out.bar = ids.sessToolGroupBar.innerHTML;
page.setFlowVerdictFilter('block'); out.none = ids.sessFlowCanvas.innerHTML;
console.log(JSON.stringify(out));
"""


@pytest.mark.skipif(_NODE is None, reason="node not installed")
def test_newest_turn_first_and_a_prompts_filter():
    done = subprocess.run([_NODE, "-e", _DRIVER, str(_HTML)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    turns = [r for r in out["all"]["list"] if r.startswith("turn:")]
    assert turns[0] == "turn:Turn %d" % len(turns) and turns[-1] == "turn:Turn 1"
    assert out["all"]["list"].index("leaf:third") < out["all"]["list"].index("leaf:first")
    assert out["all"]["right"] and out["prompt"]["right"]
    # Once each: not the repeat, the subagent's instructions or the task notification.
    assert out["prompt"]["list"] == ["leaf:third", "leaf:second", "leaf:first"]
    assert "Prompts (3)" in out["bar"]
    assert "No blocked calls in this session." in out["none"]
