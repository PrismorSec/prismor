"""Session view shows prompts and tool arguments as words, and never loses a flagged row."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

_NODE = shutil.which("node")
_HTML = Path(__file__).resolve().parents[1] / "prismor" / "runtime" / "dashboard.html"

_DRIVER = r"""
const h = require('fs').readFileSync(process.argv[1], 'utf8');
const cut = (a, b) => h.slice(h.indexOf(a), h.indexOf(b));
const src = cut('const LANE_LABEL', 'function treeRowEl') + cut('function argText', 'function stepParts');
const {readPrompt, argText, groupTrail} = new Function(src + '; return {readPrompt, argText, groupTrail};')();
const say = (m, verdict) => ({type:'prompt', lane:'prompt', verdict, artifacts:{user_message:m}});
const note = say('<task-notification><task-id>a</task-id><summary>done</summary></task-notification>', 'warned');
const turn = groupTrail([
  say('go', 'allowed'),
  {type:'subagent_spawn', lane:'tools', artifacts:{subagent_id:'a'}},
  say('go', 'blocked'),
  note,
])[0];
console.log(JSON.stringify({
  shell: readPrompt('<bash-input>prismor update</bash-input><bash-stdout>no</bash-stdout>'),
  slash: readPrompt('<command-name>/wiki-capture</command-name><command-args>--quick</command-args>'),
  added: readPrompt('<system-reminder>x</system-reminder>\nfix it').text,
  kept: readPrompt('what does <system-reminder> do?').text,
  cut: argText('{"tab_id": "0", "recap": "Saved one \\"quick\\" no'),
  plain: argText('{"tab_id": "0", "lines": 30}'),
  prompt: turn.lanes.get('prompt').map(o => o.ev.verdict),
  noteKept: turn.lanes.get('sub:a').some(o => o.ev === note),
  launched: readPrompt('Background (from the session that started this one):\nWe saw timeouts.\n\nTask:\nFind the slow stage').text,
}));
"""


@pytest.mark.skipif(_NODE is None, reason="node not installed")
def test_readable_text_and_flagged_rows():
    done = subprocess.run([_NODE, "-e", _DRIVER, str(_HTML)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    out = json.loads(done.stdout)
    assert out["shell"] == {"from": "Your shell", "text": "prismor update"}
    assert out["slash"]["text"] == "/wiki-capture --quick"
    assert out["added"] == "fix it"
    assert out["kept"] == "what does <system-reminder> do?"
    assert out["cut"] == 'Saved one "quick" no'
    assert out["plain"] == "tab_id: 0 · lines: 30"
    assert out["prompt"] == ["blocked"]   # the flagged copy stands for the message
    assert out["noteKept"]                # a flagged finish notice is still a row
    assert out["launched"] == "Find the slow stage"   # the task, not the background
