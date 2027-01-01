"""The Policy page counts the Global policy (~/.prismor/policy.yaml), as the runtime does.

It said the file was not applied, and listed a rule switched off there as on.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

from prismor.runtime import store
from prismor.runtime.policy_engine import PolicyEngine, _load_yaml

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")
CUSTOM = """  - id: {id}
    severity: HIGH
    category: {category}
    title: {id}
    event_types: [shell]
    fields: [command]
    action: block
    patterns: ['zzz']
"""


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    ws = tmp_path / "ws"
    ws.mkdir()
    return ws


def _global(text):
    assert store.write_policy_layer("global", text)["ok"]


def _catalog(ws):
    return {r["id"]: r for r in store.get_policy_rule_catalog(ws)}


def _runs(ws):
    return {r.id for r in PolicyEngine(workspace=ws).rules}


def _project_rules(ws):
    path = ws / ".prismor" / "policy.yaml"
    return {r["id"]: r for r in (_load_yaml(path) or {}).get("rules") or []} if path.exists() else {}


def _off(ws, change=()):
    """What the page sends: every unpinned rule that is off, after flipping ``change``."""
    off = {i for i, r in _catalog(ws).items() if not r["enabled"] and not r["locked"]}
    return sorted(off ^ set(change))


def test_catalog_reflects_the_global_policy(ws):
    _global("rules:\n  - id: prompt-injection\n    enabled: false\n  - id: bulk-pii-exfiltration\n    mode: enforce\n"
            + CUSTOM.format(id="my-global-rule", category="custom"))
    (ws / ".prismor").mkdir()
    # A later layer touching the rule does not take the blame for switching it off.
    (ws / ".prismor" / "policy.yaml").write_text(
        "rules:\n  - id: prompt-injection\n    mode: enforce\n" + CUSTOM.format(id="my-project-rule", category="custom"))
    rules = _catalog(ws)
    assert not rules["prompt-injection"]["enabled"] and rules["prompt-injection"]["offBy"] == "global"
    assert rules["my-global-rule"]["enabled"] and rules["my-global-rule"]["origin"] == "global"
    assert rules["my-project-rule"]["enabled"] and rules["my-project-rule"]["origin"] == "project"
    assert rules["bulk-pii-exfiltration"]["blocks"] and rules["bulk-pii-exfiltration"]["modeBy"] == "local"
    assert {i for i, r in rules.items() if r["enabled"]} == _runs(ws)


def test_save_without_a_change_writes_no_rule(ws):
    _global("rules:\n  - id: prompt-injection\n    enabled: false\n")
    assert store.set_project_rule_states(ws, _off(ws))["ok"]
    assert _project_rules(ws) == {}


def test_turning_on_a_rule_the_global_policy_switched_off(ws):
    _global("rules:\n  - id: prompt-injection\n    enabled: false\n")
    assert store.set_project_rule_states(ws, _off(ws, ["prompt-injection"]))["ok"]
    assert _project_rules(ws) == {"prompt-injection": {"id": "prompt-injection", "enabled": True}}
    assert "prompt-injection" in _runs(ws) and _catalog(ws)["prompt-injection"]["enabled"]
    # Off again: back to what the global policy says.
    assert store.set_project_rule_states(ws, _off(ws, ["prompt-injection"]))["ok"]
    assert _project_rules(ws) == {} and "prompt-injection" not in _runs(ws)


def test_custom_rules_can_be_switched_off_and_on(ws):
    _global("rules:\n" + CUSTOM.format(id="my-global-rule", category="custom"))
    for wanted in (False, True):
        assert store.set_project_rule_states(ws, _off(ws, ["my-global-rule"]))["ok"]
        assert ("my-global-rule" in _runs(ws)) is wanted


def test_global_rule_in_a_core_category_is_pinned_for_a_project(ws):
    _global("rules:\n" + CUSTOM.format(id="my-core-rule", category="destructive_command"))
    rule = _catalog(ws)["my-core-rule"]
    assert rule["locked"] and not rule["floorOffAllowed"] and "Global policy" in rule["lockReason"]
    assert store.set_project_rule_states(ws, ["my-core-rule"])["ignored"] == ["my-core-rule"]


def test_toggle_works_when_project_and_global_are_one_file(tmp_path, monkeypatch):
    # The dashboard started in the home folder.
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    for wanted in (False, True):
        assert store.set_project_rule_states(tmp_path, _off(tmp_path, ["prompt-injection"]))["ok"]
        assert ("prompt-injection" in _runs(tmp_path)) is wanted


def test_save_does_not_replace_a_broken_project_policy(ws):
    (ws / ".prismor").mkdir()
    path = ws / ".prismor" / "policy.yaml"
    path.write_text("settings: [oops\n")
    assert not store.set_project_rule_states(ws, ["prompt-injection"])["ok"]
    assert path.read_text() == "settings: [oops\n"


def test_org_switched_off_rule(ws, monkeypatch):
    from prismor.runtime.enterprise import remote_policy, workspace_scope
    monkeypatch.setattr(workspace_scope, "is_managed", lambda w: w is not None)
    monkeypatch.setattr(remote_policy, "verify_and_load", lambda: {
        "rules": [{"id": "prompt-injection", "enabled": False}], "_remote_meta": {"version": 3}})
    rule = _catalog(ws)["prompt-injection"]
    assert not rule["enabled"] and rule["offBy"] == "org"


def test_global_layer_text_says_it_applies(ws):
    summary = lambda: next(e for e in store.get_policy_precedence(ws)["chain"] if e["scope"] == "global")["summary"]  # noqa: E731
    assert "not applied" not in summary()
    _global("settings:\n  default_mode: enforce\n")
    assert "every project on this computer" in summary()
    assert "not applied by the runtime" not in HTML and "Not merged" not in HTML


def test_card_says_a_lower_layer_also_applies():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    js = HTML[HTML.index("function renderPolicyPrecedenceHtml("):HTML.index("function tsCell(")]
    subprocess.run([node, "-e", "const assert=require('assert');const safe=String,safeAttr=String,safeJsArg=String,policyScopeTarget=String;" + js + """
const html = renderPolicyPrecedenceHtml({chain: [
  {scope:'project', exists:true, winning:true}, {scope:'global', exists:true}]});
assert.match(html, /Also applies/);"""], check=True)


def test_row_says_which_layer_switched_it_off():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    js = HTML[HTML.index("const RULE_OFF_BY"):HTML.index("let _rulesFilter = 'all';")]
    subprocess.run([node, "-e", "const assert=require('assert');" + js + """
assert.match(ruleNote({offBy:'global'}, false, false), /Off in the Global policy.*this project only/);
assert.doesNotMatch(ruleNote({offBy:'global'}, false, true), /this project only/);
assert.equal(ruleNote({offBy:'global'}, true, false), '');
assert.match(ruleNote({origin:'project'}, true, false), /Custom rule/);
assert.equal(ruleNote({}, true, false), '');"""], check=True)
