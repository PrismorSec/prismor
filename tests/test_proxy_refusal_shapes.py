"""What a refused or failed call looks like to the SDK that made it."""
import json

import pytest

from prismor.runtime import proxy
from tests.test_proxy_coverage import rig  # noqa: F401  (fixture)


@pytest.mark.parametrize("provider", ["openai", "anthropic"])
def test_an_upstream_failure_is_not_called_a_policy_block(provider):
    failed = json.loads(proxy.error_body(provider, "all upstreams failed", 502))["error"]
    assert "permission" not in json.dumps(failed) and "policy_block" not in json.dumps(failed)
    blocked = json.loads(proxy.error_body(provider, "Blocked by Prismor", 403))["error"]
    assert blocked["type"] == "permission_error"


def test_unreachable_upstream_end_to_end(rig):  # noqa: F811
    r = rig()
    r.srv.RequestHandlerClass.config.upstreams["openai"] = {"base_url": "http://127.0.0.1:1"}
    status, out, _ = r.post("/v1/chat/completions", {"model": "m", "messages": []})
    assert status == 502
    assert json.loads(out)["error"]["code"] == "prismor_upstream_error"


def _spoken(rig_factory, stream):
    r = rig_factory(models={"deny": ["*forbidden*"]})
    (r.ws / ".prismor" / "policy.yaml").write_text(
        'version: "1.0"\nsettings:\n  models: {deny: ["*forbidden*"]}\n'
        "rules:\n  - id: model-not-allowed\n    mode: enforce\n")
    status, out, sent = r.post("/v1/responses",
                               {"model": "gpt-forbidden", "input": "hi", "stream": stream},
                               x_prismor_refusal="spoken")
    assert status == 200 and sent is None
    return out


def test_spoken_refusal_is_a_responses_object(rig):  # noqa: F811
    body = json.loads(_spoken(rig, False))
    assert body["object"] == "response"
    assert body["output"][0]["content"][0]["text"] == proxy.SPOKEN_REFUSAL


def test_spoken_refusal_streams_as_responses_events(rig):  # noqa: F811
    events = [json.loads(line[5:]) for line in _spoken(rig, True).decode().splitlines()
              if line.startswith("data:")]
    assert events[0]["type"] == "response.created"
    assert events[-1]["type"] == "response.completed"
    said = "".join(e["delta"] for e in events if e["type"] == "response.output_text.delta")
    assert said == proxy.SPOKEN_REFUSAL
