"""Approval requests show their age in minutes, not "just now" for up to an hour.

The panel reused `vselAgo`, the Vault agent picker's hour-granularity helper,
so a request 40 minutes old read "just now". Requests are time-sensitive (an
unanswered one expires), so the panel uses `fmtLastSeen`.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_approvals_panel_uses_minute_precision():
    line = next(l for l in HTML.splitlines() if "when.toLocaleString()" in l and "<span title=" in l)
    assert "fmtLastSeen(when.toISOString())" in line
    assert "vselAgo" not in line
    helper = re.search(r"function fmtLastSeen\(iso\) \{(.*?)\n\}", HTML, re.S).group(1)
    assert "diff < 90" in helper and "m ago" in helper
