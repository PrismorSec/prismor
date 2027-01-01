"""Policy header and cards refresh after a save.

Saving the global or project YAML, or the rule toggles, left the header
("Built-in defaults governs", rule totals) as it was until a reload.
"""
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def _ok_branch(button_id):
    handler = HTML.split(f"getElementById('{button_id}').addEventListener", 1)[1]
    return handler.split("if (result.ok) {", 1)[1].split("} else {", 1)[0]


def test_saves_reload_policy():
    for button in ("globalPolicySave", "projectPolicySave", "rulesSave"):
        assert "loadPolicy()" in _ok_branch(button), button
    assert "loadRules()" in _ok_branch("rulesSave")
