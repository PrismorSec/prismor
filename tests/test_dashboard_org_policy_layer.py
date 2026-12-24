"""The Policy page reads the organization policy the way the runtime does.

It looked for a file nothing writes, so it said no policy had been pushed and
"Global policy governs" on a device whose org policy v25 was in force.
"""
import shutil
import subprocess
from pathlib import Path

import pytest

from prismor.runtime import store
from prismor.runtime.policy_engine import PolicyEngine
from tests.test_remote_policy import _enroll, _trust_root, _write_remote  # noqa: F401  (autouse signing key)

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")
POLICY = "settings:\n  default_mode: enforce\nrules:\n  - id: prompt-injection\n    mode: enforce\n"


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / ".prismor"))
    ws = tmp_path / "ws"
    ws.mkdir()
    store.write_policy_layer("global", "settings:\n  default_mode: observe\n")
    return ws


def _enterprise(ws):
    p = store.get_policy_precedence(ws)
    entry = next(e for e in p["chain"] if e["scope"] == "enterprise")
    return p["winner"], entry, store.read_policy_layer("enterprise", ws)


def test_active_org_policy_governs_and_shows_its_version(ws, tmp_path):
    _write_remote(tmp_path / ".prismor", POLICY)
    _enroll()
    winner, entry, layer = _enterprise(ws)
    assert winner == "enterprise" and entry["exists"] and entry["mode"] == "enforce"
    assert "v7" in entry["summary"] and layer["version"] == 7
    assert "prompt-injection" in layer["yaml"]
    assert PolicyEngine(workspace=ws).remote_policy_loaded  # the runtime agrees


def test_tampered_org_policy_is_said_and_does_not_govern(ws, tmp_path):
    _write_remote(tmp_path / ".prismor", POLICY + "# edited\n", sign_with=POLICY.encode())
    _enroll()
    winner, entry, layer = _enterprise(ws)
    assert winner == "global" and not entry["exists"] and layer["yaml"] == ""
    assert entry["status"] == "Not valid" and "could not be verified" in entry["summary"]


def test_org_policy_that_does_not_cover_this_workspace(ws, tmp_path, monkeypatch):
    _write_remote(tmp_path / ".prismor", POLICY)
    _enroll()
    monkeypatch.setenv("PRISMOR_WORKSPACE_SCOPE", "personal")
    winner, entry, layer = _enterprise(ws)
    assert winner == "global" and not entry["exists"] and layer["yaml"] == ""
    assert entry["status"] == "Not used here" and "v7" in entry["summary"]
    assert not PolicyEngine(workspace=ws).remote_policy_loaded


def test_enrolled_without_a_policy(ws):
    _enroll()
    winner, entry, _ = _enterprise(ws)
    assert winner == "global" and "no organization policy" in entry["summary"]


def test_secrets_in_the_org_policy_are_masked(ws, tmp_path):
    token = "ghp_" + "a1B2" * 9
    _write_remote(tmp_path / ".prismor", f"settings:\n  outputs:\n    - type: webhook\n      token: {token}\n")
    _enroll()
    layer = _enterprise(ws)[2]
    assert "webhook" in layer["yaml"] and token not in layer["yaml"]


def test_precedence_card_shows_the_state():
    node = shutil.which("node")
    if not node:
        pytest.skip("node not installed")
    js = HTML[HTML.index("function renderPolicyPrecedenceHtml("):HTML.index("function tsCell(")]
    subprocess.run([node, "-e", "const assert=require('assert');const safe=String,safeAttr=String,safeJsArg=String,policyScopeTarget=String;" + js + """
const html = renderPolicyPrecedenceHtml({chain: [
  {scope:'enterprise', exists:false, status:'Not valid', summary:'x'}, {scope:'project', exists:true, winning:true}]});
assert.match(html, /Not valid/);"""], check=True)
