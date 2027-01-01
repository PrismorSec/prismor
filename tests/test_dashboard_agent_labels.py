"""The Agents tab's numbers are session counts; the labels must say so.

`get_agent_stats` returns `total_calls` / `blocked_calls`, but they count
sessions and sessions with findings (see its docstring). Labelled "Calls" and
"Calls blocked", "2 · 66.7% of 3 calls" read as two blocked tool calls.
"""
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_agents_tab_does_not_call_sessions_calls():
    assert '<span>Calls blocked</span></div><div class="ref-big" id="agStatBlocked">' not in HTML
    assert "agentStat('Calls blocked'" not in HTML
    assert "agentStat('Calls · '" not in HTML
    assert "fmtNum(totCalls) + ' calls'" not in HTML
    assert '<th title="Sessions in the top-bar window">Sessions</th>' in HTML
