""""Reset to default" says what it does: it clears the editor, and Save applies it.

The dialog used to say "The file will be left empty", but nothing was written
until the person also pressed Save.
"""
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_reset_dialogs_say_save_applies():
    assert "The file will be left empty" not in HTML
    for scope in ("global", "project"):
        handler = HTML.split(f"getElementById('{scope}PolicyReset').addEventListener", 1)[1].split("});", 1)[0]
        assert "Press Save to apply" in handler
        assert f"setPolicySaveStatus('{scope}PolicySaveStatus', 'Cleared." in handler
