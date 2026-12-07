"""The Policy header shows the same mode as the topbar chip.

The chip shows the server's effective mode (enforce when any rule blocks); the
header preferred the winning layer's `mode`, which is only the default for
unlisted rules, so one screen said "enforce" and "observe · 24 of 118 rules block".
"""
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_header_prefers_effective_mode():
    assert "' governs · ' + (eff.mode || win.mode || 'observe')" in HTML
    assert "(win.mode || eff.mode" not in HTML
