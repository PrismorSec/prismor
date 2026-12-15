"""`tui_format.mark`: glyph always, colour only on a terminal without NO_COLOR."""
import io

from prismor.runtime.tui_format import _GREEN, _RED, mark


class _Tty(io.StringIO):
    def isatty(self):
        return True


def test_mark_colours_on_tty_only(monkeypatch):
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert mark("ok", "approved", _Tty()).startswith("\033[1m" + _GREEN + "✓ approved")
    assert _RED + "✗ denied" in mark("err", "denied", _Tty())
    assert mark("ask", "no such id", io.StringIO()) == "? no such id"
    monkeypatch.setenv("NO_COLOR", "1")
    assert mark("warn", "already approved", _Tty()) == "! already approved"
