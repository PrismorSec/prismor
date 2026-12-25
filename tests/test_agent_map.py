"""The local dashboard's agent map: who started whom, and their messages."""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import pytest

from prismor.runtime.agent_map import build

_HTML = Path(__file__).resolve().parents[1] / "prismor" / "runtime" / "dashboard.html"
NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
_clock = iter(range(10_000))


def ev(kind, tool="", phase="PreToolUse", who="", use="", given=None, result=None, **raw):
    n = next(_clock)
    hook = {"tool_name": tool, "tool_input": given or {}, **({"tool_use_id": use} if use else {}), **({"tool_response": result} if result else {})}
    meta = {"raw": hook, "tool_name": tool, **({"subagent_id": who, "subagent_type": "Explore"} if who else {})}
    return {"ts": f"2026-01-01T{n // 3600:02d}:{n // 60 % 60:02d}:{n % 60:02d}Z", "phase": phase, "raw": {"type": kind, "metadata": meta, **raw}}


def launch(use, name, agent="", by="", **result):
    given = {"description": name, "prompt": f"Do {name}", "subagent_type": "Explore"}
    pre = ev("subagent_spawn", "Agent", who=by, use=use, given=given)
    return [pre, ev("subagent_spawn", "Agent", "PostToolUse", by, use, given, {"agentId": agent, **result})] if agent else [pre]


def call(who):
    return ev("shell", "Bash", who=who, use=f"c{next(_clock)}", command="ls")


def stop(who, text):
    return ev("subagent_stop", phase="SubagentStop", who=who, response=text)


def send(who, to, text, **result):
    given, use = {"to": to, "message": text}, f"s{next(_clock)}"
    return [ev("tool_result", "SendMessage", who=who, use=use, given=given),
            ev("tool_result", "SendMessage", "PostToolUse", who, use, given, {"success": True, **result})]


def said(d):
    return [(m["from"], m["to"], m["text"], m["state"]) for m in d["messages"]]


def test_nesting_parents_reports_and_helpers():
    d = build([*launch("t1", "Outer", "agentouter"), call("agentouter"), *launch("t2", "Inner", "agentinner", by="agentouter"),
               call("agentinner"), stop("agentinner", "Inner done"), stop("agentouter", "Outer done"), stop("helper01", "a title")], NOW)
    assert [(a["name"], a["parent"], a["state"]) for a in d["agents"]] == [("Outer", "main", "done"), ("Inner", "agentouter", "done")]
    assert d["helpers"] == 1        # a finish and nothing else is Claude Code's own
    assert said(d) == [("main", "agentouter", "Do Outer", "started"), ("agentouter", "agentinner", "Do Inner", "started"),
                       ("agentinner", "agentouter", "Inner done", "reported"), ("agentouter", "main", "Outer done", "reported")]
    assert d["agents"][0]["calls"] == 2     # its own call and the launch, each counted once


def test_message_delivery_states_and_recipients():
    d = build([*launch("t1", "Worker", "agentworker"), call("agentworker"),
               *send("", "agentworker", "one", queuedForAgent=True), *send("", "Worker", "two", resumedAgentId="agentworker"),
               *send("agentworker", "main", "three"), *send("", "local_abc", "four"), *send("", "agentworker", "five")[:1]], NOW)
    got = [m for m in said(d) if m[3] != "started"]
    assert got == [("main", "agentworker", "one", "queued"), ("main", "agentworker", "two", "woken"), ("agentworker", "main", "three", "sent"),
                   ("main", "outside:local_abc", "four", "sent"), ("main", "agentworker", "five", "unknown")]


def test_another_session_is_named_by_what_it_sent():
    text = '<cross-session-message from="local_abc" from-name="Docs">Ready?</cross-session-message>'
    d = build([ev("prompt", phase="UserPromptSubmit", prompt=text), ev("prompt", phase="UserPromptSubmit", prompt=text)], NOW)
    assert d["outside"] == [{"id": "outside:local_abc", "name": "Docs", "session": True}]
    assert len({(m["from"], m["text"]) for m in d["messages"]}) == 1 == len(d["messages"])   # a doubled hook is one message


def test_report_falls_back_to_the_notice_then_the_result():
    note = "<task-notification><task-id>agentbg</task-id><status>failed</status><result>Ran out of time</result></task-notification>"
    d = build([*launch("t1", "Background", "agentbg"), call("agentbg"), ev("prompt", phase="UserPromptSubmit", prompt=note),
               *launch("t2", "Waited", "agentfg", content=[{"type": "text", "text": "From the result"}])], NOW)
    assert ("agentbg", "main", "Ran out of time", "reported") in said(d)
    assert ("agentfg", "main", "From the result", "reported") in said(d)
    assert [a["state"] for a in d["agents"]] == ["failed", "done"]


def test_a_launch_with_no_result_is_paired_or_never_ran():
    d = build([*launch("t1", "Still going"), call("agentlive"), *launch("t2", "Stopped")], NOW)
    assert [(a["name"], a["id"], a["state"]) for a in d["agents"]] == [("Still going", "agentlive", "unknown"), ("Stopped", "never:t2", "never_ran")]


def test_a_loop_in_the_log_still_draws():
    d = build([*launch("t1", "A", "agentaaa", by="agentbbb"), *launch("t2", "B", "agentbbb", by="agentaaa")], NOW)
    parents = {a["id"]: a["parent"] for a in d["agents"]}
    assert "main" in parents.values()


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_page_escapes_names_and_marks_a_blocked_message():
    driver = r"""
const h = require('fs').readFileSync(process.argv[1], 'utf8');
const cut = (a, b) => h.slice(h.indexOf(a), h.indexOf(b));
const el = {hidden:true, innerHTML:'', querySelector:()=>null, querySelectorAll:()=>[]};
const esc = s => String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/"/g,'&quot;');
const run = new Function('document','safe','safeAttr','fmtNum','flowVerdict','_sessionViewState','data',
  cut('// ── Agent map ──', '// The dialog is native') + "; _amap = data; _amapSay = 'edge:a'; renderAgentMap();");
const box = {innerHTML:''};
run({getElementById:id => id === 'amapSay' ? box : el}, esc, esc, String, ev => ev.v,
  {data:{recent_events:[{v:'block', toolUseId:'s1', artifacts:{}}]}},
  {main:{calls:1}, helpers:0, outside:[], agents:[{id:'a', parent:'main', name:'<img src=x>', type:'', state:'done', calls:2}],
   messages:[{ts:'', from:'main', to:'a', text:'<script>', state:'unknown', call:'s1'}]});
console.log(el.innerHTML + box.innerHTML);
"""
    out = subprocess.run([shutil.which("node"), "-e", driver, str(_HTML)], capture_output=True, text=True, check=True).stdout
    assert "<img" not in out and "<script" not in out
    assert "Blocked" in out and "No result recorded" not in out
    assert "1 message sent, 0 back" in out


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_a_picked_line_keeps_each_side_apart():
    driver = r"""
const h = require('fs').readFileSync(process.argv[1], 'utf8');
const cut = (a, b) => h.slice(h.indexOf(a), h.indexOf(b));
const el = {hidden:true, innerHTML:'', querySelector:()=>null, querySelectorAll:()=>[]};
const run = new Function('document','safe','safeAttr','fmtNum','flowVerdict','_sessionViewState','data',
  cut('// ── Agent map ──', '// The dialog is native') + "; _amap = data; _amapSay = 'edge:b'; renderAgentMap();");
const box = {innerHTML:''};
const agent = (id, parent) => ({id, parent, name:id.toUpperCase(), type:'', state:'done', calls:1});
const say = (from, to, text) => ({ts:'', from, to, text, state:'sent', call:''});
run({getElementById:id => id === 'amapSay' ? box : el}, String, String, String, () => 'allow', {data:null},
  {main:{calls:1}, helpers:0, outside:[], agents:[agent('a','main'), agent('b','a')],
   messages:[say('main','a','elsewhere'), say('a','b','ask one'), say('a','b','ask two'), say('b','a','answer')]});
const said = [...box.innerHTML.matchAll(/<details class="am-said( back)?">.*?class="am-clip">(.*?)</g)].map(m => [!!m[1], m[2]]);
console.log(JSON.stringify({said, title: box.innerHTML.includes('2 messages sent, 1 back')}));
"""
    out = json.loads(subprocess.run([shutil.which("node"), "-e", driver, str(_HTML)], capture_output=True, text=True, check=True).stdout)
    assert out == {"said": [[False, "ask one"], [False, "ask two"], [True, "answer"]], "title": True}


def test_redaction_that_breaks_the_json_hides_the_value(monkeypatch):
    """The 30-day log view and this map share it: one odd call took both down."""
    import re
    from prismor.runtime import devlog, query
    # Greedy past the closing quote, as a real pattern was.
    monkeypatch.setattr(query, "_redactor", lambda ws: lambda t: re.sub(r'(tok_\w+|"pin": \d+)"?', "XX", t))
    got = devlog._redact({"a": "keep", "list": [{"cmd": "use tok_abc"}, "fine"], "pin": 1234, "n": 5})
    assert got == {"a": "keep", "list": [{"cmd": "use XX"}, "fine"], "pin": "[redacted]", "n": 5}
