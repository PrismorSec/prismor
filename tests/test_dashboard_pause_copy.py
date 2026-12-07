"""Session pause copy names the product, matching its own "Resume Prismor" button."""
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_pause_copy_says_prismor():
    assert "Immunity" not in HTML
    assert HTML.count(">Prismor paused<") == 2
    assert "Prismor is paused</span>" in HTML
