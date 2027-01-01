"""The Logs event drawer closes when the page changes.

It used to stay open over the next tab (Policy, Agents, ...), still showing the
log event, until closed by hand.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_tab_click_closes_log_drawer():
    handler = HTML.split("document.querySelectorAll('.tab-btn').forEach(btn => {", 1)[1].split("recordView(", 1)[0]
    assert "closeLogDrawer()" in handler


def test_sub_page_closes_log_drawer():
    body = re.search(r"function showSubPage\(id\)\{(.*?)\n\}", HTML, re.S).group(1)
    assert "closeLogDrawer()" in body
