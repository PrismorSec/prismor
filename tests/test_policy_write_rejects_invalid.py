"""A policy the engine cannot load is refused at write time, not saved.

The engine skips a layer it cannot load (keeping the last good version) and
says so only on stderr, so the dashboard's YAML editor used to report "Saved"
for a broken file that never took effect.
"""
import pytest


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home" / ".prismor"))
    w = tmp_path / "ws"
    w.mkdir()
    return w


@pytest.mark.parametrize("text", [
    "version: '1.0'\nrules: [\n  - bad",          # YAML syntax error
    "- just\n- a list\n",                          # top level not a mapping
    "version: '1.0'\nsettings:\n  rate_limit: nonsense\n",  # a setting the engine rejects
])
def test_invalid_policy_is_not_written(ws, text):
    from prismor.runtime.store import _project_policy_path, write_policy_layer
    result = write_policy_layer("project", text, ws)
    assert result["ok"] is False and "invalid" in result["error"]
    assert not _project_policy_path(ws).exists()


@pytest.mark.parametrize("text", ["", "version: '1.0'\nrules: []\nsettings:\n  default_mode: enforce\n"])
def test_valid_or_empty_policy_is_written(ws, text):
    from prismor.runtime.store import _project_policy_path, write_policy_layer
    assert write_policy_layer("project", text, ws)["ok"] is True
    assert _project_policy_path(ws).read_text() == text
