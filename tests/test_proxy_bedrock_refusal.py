"""A refused Bedrock call must be readable by an AWS SDK."""
import json
from http.client import HTTPConnection

import pytest

from tests.test_proxy_coverage import rig  # noqa: F401  (fixture)


@pytest.mark.parametrize("operation", ["converse", "converse-stream", "invoke",
                                       "invoke-with-response-stream"])
def test_refusal_is_an_aws_error(rig, operation):  # noqa: F811
    r = rig()
    conn = HTTPConnection("127.0.0.1", r.srv.server_address[1], timeout=60)
    conn.request("POST", f"/model/anthropic.claude-v2%3A1/{operation}", b"not json",
                 {"content-type": "application/json"})
    resp = conn.getresponse()
    body = json.loads(resp.read())
    conn.close()
    assert resp.status == 403
    assert resp.getheader("x-amzn-errortype") == "AccessDeniedException"
    assert body["message"].startswith("Blocked by Prismor")


def test_other_paths_keep_their_own_shape(rig):  # noqa: F811
    status, out, _ = rig().post("/v1/messages", b"not json")
    assert status == 403 and json.loads(out)["type"] == "error"
