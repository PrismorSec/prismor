"""Logs "Asked" and Sessions "Awaiting approval" no longer read as the same queue.

Logs "Asked" counts step_up calls (the agent asked a person inline). Sessions
"Awaiting approval" counts approve-once requests, which Logs files as Blocked.
Both were described as "held for approval", so "Awaiting approval 3" next to
"Asked 0" looked like a bug.
"""
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_labels_distinguish_the_two_counts():
    assert "held for approval'" not in HTML
    assert "calls held for a person" not in HTML
    assert "blocked calls you can let through</div>" in HTML
    assert "stat('Asked', fmtNum(s.asked), 'confirmed in the agent first')" in HTML
