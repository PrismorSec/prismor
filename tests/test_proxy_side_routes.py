"""Calls an SDK makes beside generation must work in enforce: Gemini embeddings,
Responses token counting and compaction."""
import json

import pytest

from prismor.runtime import proxy
from tests.test_proxy_coverage import EVIL, FAKE_KEY, rig  # noqa: F401  (fixture)


@pytest.mark.parametrize("path", [
    "/v1beta/models/gemini-embedding-001:embedContent",
    "/v1beta/models/gemini-embedding-001:batchEmbedContents",
    "/v1/projects/p/locations/l/publishers/google/models/m:embedContent",
    "/v1/responses/input_tokens",
])
def test_forwarded_and_masked_in_enforce(rig, path):  # noqa: F811
    status, _, sent = rig().post(path, {"input": f"key {FAKE_KEY}"})
    assert status == 200
    assert sent is not None and FAKE_KEY not in sent


@pytest.mark.parametrize("path", ["/v1/responses/compact", "/openai/v1/responses/compact",
                                  "/backend-api/codex/responses/compact"])
def test_compaction_is_screened_like_a_model_call(rig, path):  # noqa: F811
    assert proxy.generation_route(path)[1] == "openai"
    reply = {"id": "r", "object": "response.compaction", "output": [
        {"type": "function_call", "call_id": "c", "name": "run_shell",
         "arguments": json.dumps({"command": EVIL})}]}
    status, out, sent = rig().post(
        path, {"model": "gpt-5", "input": [{"role": "user", "content": f"key {FAKE_KEY}"}]},
        reply=reply)
    assert status == 200
    assert FAKE_KEY not in sent
    assert b"Blocked by Prismor" in out


def test_an_unknown_generation_path_is_still_refused(rig):  # noqa: F811
    status, _, sent = rig().post("/v1/responses/brand_new_thing", {"input": "x"})
    assert status == 403 and sent is None
