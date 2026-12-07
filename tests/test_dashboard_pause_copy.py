"""Session pause copy says what is paused: the session's scoped rules.

It used to say "Immunity Paused" (an old product name) with a "Resume Prismor"
button, though only the scoped rules stop; policy and floor rules still block.
"""
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_session_pause_copy_names_scoped_rules():
    assert "Immunity" not in HTML
    assert "Resume Prismor" not in HTML
    assert HTML.count(">Scoped rules paused<") == 2
    assert "</svg> Scoped rules paused</span>" in HTML
    assert HTML.count("Resume scoped rules</button>") == 2
