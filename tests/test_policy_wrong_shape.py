"""A policy that is valid YAML but has the wrong shape must not stop the engine.

``rules: 5`` used to raise a TypeError in the merge, outside the handler for
invalid policies, so every tool call failed. The broken file was also saved as
the last good copy first, so later loads had nothing to fall back to.
"""
import pytest
import yaml

from prismor.runtime.policy_engine import PolicyEngine, validate_policy

GOOD = """version: '1.0'
rules:
  - {id: no-foo, severity: HIGH, category: custom, title: No foo, event_types: [shell],
     fields: [command], patterns: [foo-tool], action: block, mode: enforce}
"""
RULE = "{id: r, severity: HIGH, category: c, title: t, action: block, event_types: [shell], patterns: [x]%s}"
ALLOW = "{id: a, rule_ids: [r], patterns: [x]%s}"

WRONG_SHAPES = [
    ("rules: 5", "'rules' must be a list"),
    ("rules: {no-foo: {mode: enforce}}", "'rules' must be a list"),
    ("rules: [5]", "rules[0]: must be a mapping"),
    ("rules: [{mode: enforce}]", "rules[0]: missing required field 'id'"),
    ("rules: [{id: [a], mode: enforce}]", "rules[0].id"),
    ("rules: [%s]" % (RULE % ", fields: 5"), "rules[0].fields"),
    ("rules: [%s]" % RULE.replace("[shell]", "shell") % "", "rules[0].event_types"),
    ("rules: [%s]" % RULE.replace("[x]", "5") % "", "rules[0].patterns"),
    ("settings: [default_mode]", "'settings' must be a mapping"),
    ("allowlists: 5", "'allowlists' must be a list"),
    ("allowlists: [5]", "allowlists[0]: must be a mapping"),
    ("allowlists: [{rule_ids: [r], patterns: [x]}]", "allowlists[0]: missing required field 'id'"),
    ("allowlists: [%s]" % ALLOW.replace("[x]", "5") % "", "allowlists[0].patterns"),
]


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home" / ".prismor"))
    (tmp_path / "ws" / ".prismor").mkdir(parents=True)
    return tmp_path / "ws"


def _hits(engine, command):
    return [f["ruleId"] for f in engine.evaluate({"type": "shell", "command": command}, 0)]


@pytest.mark.parametrize("body,problem", WRONG_SHAPES)
def test_wrong_shape_is_reported_and_built_in_rules_still_apply(ws, body, problem):
    path = ws / ".prismor" / "policy.yaml"
    path.write_text(f"version: '1.0'\n{body}\n")

    engine = PolicyEngine(workspace=ws)

    assert str(path) in engine.project_policy_error and problem in engine.project_policy_error
    assert not engine.project_policy_fallback
    assert not (ws / ".prismor" / ".policy.last-good.yaml").exists()
    assert _hits(engine, "rm -rf /")
    assert any(problem in e for e in validate_policy(path))


def test_last_good_policy_stays_enforced(ws):
    path = ws / ".prismor" / "policy.yaml"
    path.write_text(GOOD)
    assert "no-foo" in _hits(PolicyEngine(workspace=ws), "foo-tool")

    path.write_text("version: '1.0'\nrules: 5\n")
    for _ in range(2):  # the broken file must not replace the good copy
        engine = PolicyEngine(workspace=ws)
        assert engine.project_policy_fallback
        assert "no-foo" in _hits(engine, "foo-tool")


def test_broken_last_good_copy_is_not_used(ws):
    # Versions without the shape check saved the broken file as the good copy.
    for name in ("policy.yaml", ".policy.last-good.yaml"):
        (ws / ".prismor" / name).write_text("version: '1.0'\nrules: 5\n")
    engine = PolicyEngine(workspace=ws)
    assert engine.project_policy_error and not engine.project_policy_fallback
    assert _hits(engine, "rm -rf /")


@pytest.mark.parametrize("body", ["rules:\nsettings:\nallowlists:", yaml.safe_dump(
    {"rules": [{"id": "no-foo", "add_patterns": None}], "allowlists": []})])
def test_empty_sections_stay_valid(ws, body):
    (ws / ".prismor" / "policy.yaml").write_text(f"version: '1.0'\n{body}\n")
    assert PolicyEngine(workspace=ws).project_policy_error is None
