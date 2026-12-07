"""The highlighted Docs heading stays readable in dark mode.

`.doc-hit` painted --amber (pale yellow in both themes) behind the heading's
own text colour, which is near-white in dark mode.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_doc_hit_sets_dark_text():
    rule = re.search(r"\.doc-hit\{([^}]*)\}", HTML).group(1)
    assert "background:var(--amber)" in rule
    assert re.search(r"(^|;)color:#1f2937", rule)
