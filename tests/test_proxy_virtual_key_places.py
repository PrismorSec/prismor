"""A virtual key is accepted wherever an SDK puts a provider key, and never forwarded."""
import pytest

from tests.test_proxy_coverage import rig  # noqa: F401  (fixture)

VKEY = "psk_test_places"


@pytest.fixture
def keyed(rig, monkeypatch):  # noqa: F811
    monkeypatch.setenv("REAL_KEY_FOR_TEST", "real-upstream-value")
    r = rig()
    config = r.srv.RequestHandlerClass.config
    config.keys = {VKEY: {"subject": "user:a", "upstream": "openai"}}
    config.upstreams["openai"].update(api_key_env="REAL_KEY_FOR_TEST", auth_header="api-key")
    return r


BODY = {"model": "m", "messages": [{"role": "user", "content": "hi"}]}
PATH = "/openai/deployments/d/chat/completions?api-version=2024-10-21"


@pytest.mark.parametrize("path, headers", [
    (PATH, {"api_key": VKEY}),
    (PATH, {"x_api_key": VKEY}),
    (PATH, {"x_goog_api_key": VKEY}),
    (PATH, {"authorization": f"Bearer {VKEY}"}),
    (f"{PATH}&key={VKEY}", {}),
])
def test_accepted_and_swapped(keyed, path, headers):
    status, _, sent = keyed.post(path, BODY, **headers)
    assert status == 200 and sent is not None
    upstream_path, _, upstream_headers = keyed.up.seen[0]
    assert VKEY not in upstream_path
    assert VKEY not in str(upstream_headers)
    assert {k.lower(): v for k, v in upstream_headers.items()}["api-key"] == "real-upstream-value"
    assert "api-version=2024-10-21" in upstream_path


@pytest.mark.parametrize("path, headers", [
    (PATH, {"api_key": "wrong"}),
    (f"{PATH}&key=wrong", {}),
    (PATH, {}),
])
def test_anything_else_is_refused(keyed, path, headers):
    status, _, sent = keyed.post(path, BODY, **headers)
    assert status == 401 and sent is None
