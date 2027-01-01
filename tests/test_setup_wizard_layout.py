"""The setup wizard's confirm box has to hold what it prints.

The box was a fixed 48 columns and its row padding floors at zero, so a value
wider than the box -- ten enrolled agents, comfortably -- printed straight
through the right border.
"""

import os
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import setup_wizard as wizard  # noqa: E402

AGENTS = ["claude", "cursor", "windsurf", "openclaw", "codex", "grok", "kiro",
          "openhands", "qwen", "goose"]


def _plain(line: str) -> str:
    return re.sub(r"\x1b\[[0-9;]*m", "", line)


def _confirm_lines(width: int, mode: str = "observe", **kw):
    captured = []
    original = (wizard._render, wizard._read_key, wizard._term_width)
    wizard._render = lambda lines: captured.append(list(lines))
    wizard._read_key = lambda: "q"
    wizard._term_width = lambda: width
    try:
        wizard._step_confirm(Path.home() / "workspace", mode,
                             [{"on": True, "recommended": True}], AGENTS,
                             cloak=True, scope="project", **kw)
    except SystemExit:
        pass
    finally:
        wizard._render, wizard._read_key, wizard._term_width = original
    return [_plain(l) for l in captured[0]]


class TestConfirmBox(unittest.TestCase):
    def test_every_box_line_is_the_same_width(self):
        for width in (64, 80, 100, 140):
            lines = [l for l in _confirm_lines(width)
                     if l.lstrip().startswith(("│", "╭", "╰"))]
            widths = {len(l) for l in lines}
            self.assertEqual(len(widths), 1,
                             f"ragged box at term width {width}: {sorted(widths)}")

    def test_the_box_fits_the_terminal(self):
        for width in (64, 80, 100):
            for line in _confirm_lines(width):
                self.assertLessEqual(len(line), width, f"line wider than {width}: {line!r}")

    def test_a_long_agent_list_wraps_rather_than_truncates(self):
        body = " ".join(_confirm_lines(64))
        for agent in AGENTS:
            self.assertIn(agent, body, f"{agent} vanished from the summary")


class TestConfirmBoxEnforce(unittest.TestCase):
    """The governance line ("dev-safe  (26/118 rules . 22% coverage . 9% friction)") and a judge
    with a model name are wider than the agent list, and used to cross the right border."""

    KW = dict(gov_mode="dev-safe", judge=("claude", "claude-sonnet-5-5"))

    def test_governance_and_judge_stay_inside_the_box(self):
        for width in (64, 80, 96, 140):
            lines = _confirm_lines(width, "enforce", **self.KW)
            box = [l for l in lines if l.lstrip().startswith(("│", "╭", "╰"))]
            self.assertEqual(len({len(l) for l in box}), 1, f"ragged box at {width}")
            for line in lines:
                self.assertLessEqual(len(line), width, f"line wider than {width}: {line!r}")

    def test_nothing_is_lost_when_it_wraps(self):
        body = " ".join(_confirm_lines(64, "enforce", **self.KW))
        for part in ("dev-safe", "coverage", "friction)", "claude-sonnet-5-5"):
            self.assertIn(part, body)


class TestWrapValue(unittest.TestCase):
    def test_breaks_on_commas_first(self):
        self.assertEqual(wizard._wrap_value("alpha, beta, gamma", 12), ["alpha, beta,", "gamma"])

    def test_short_value_is_left_alone(self):
        self.assertEqual(wizard._wrap_value("observe", 20), ["observe"])

    def test_an_unbreakable_value_is_still_cut_to_width(self):
        out = wizard._wrap_value("x" * 30, 10)
        self.assertTrue(all(len(chunk) <= 10 for chunk in out), out)


if __name__ == "__main__":
    unittest.main()
