"""Gateway cancellation: a client's notifications/cancelled reaches the
upstream that is running the call, under the id the gateway sent it.

The client names its own request id; the gateway forwards the call as
``gw-N``. Sent on unchanged, the cancel named an id the upstream never saw,
so the tool kept running and the gateway kept waiting for its reply.

Run: python3 -m pytest tests/test_gateway_cancel.py
"""
from __future__ import annotations

import sys
import threading
import time
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO))

from prismor.runtime.mcp_gateway import Gateway, UpstreamSpec, UpstreamStdio  # noqa: E402
from prismor.runtime.runtime import Decision  # noqa: E402

# `slow` never answers on its own: it waits for a cancel naming its request,
# logs the id it was cancelled under to argv[1] and, like the TypeScript SDK,
# sends no reply for the cancelled request. Every cancel it sees is logged.
_SERVER = r'''
import json, sys
log = open(sys.argv[1], "a")
for line in sys.stdin:
    msg = json.loads(line)
    m, i = msg.get("method"), msg.get("id")
    if m == "notifications/cancelled":
        log.write("cancelled %s\n" % msg["params"]["requestId"]); log.flush()
        continue
    if i is None:
        continue
    if m == "initialize":
        r = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "f", "version": "1"}}
    elif m == "tools/list":
        r = {"tools": [{"name": "slow", "inputSchema": {"type": "object"}}]}
    elif m == "tools/call":
        log.write("call %s\n" % i); log.flush()
        continue
    else:
        r = {}
    print(json.dumps({"jsonrpc": "2.0", "id": i, "result": r}), flush=True)
'''

_INIT = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}


def _wait(cond, secs=10.0):
    end = time.monotonic() + secs
    while time.monotonic() < end and not cond():
        time.sleep(0.05)
    return cond()


def test_client_cancel_reaches_the_upstream_under_its_gateway_id(tmp_path, monkeypatch):
    script = tmp_path / "server.py"
    script.write_text(_SERVER)
    log = tmp_path / "log"
    log.write_text("")
    spec = UpstreamSpec(name="fake", command=[sys.executable, str(script), str(log)],
                        transport="stdio", inherit_env=True, call_timeout=60)
    gateway = Gateway([spec], workspace=tmp_path, mode="enforce")
    for old in gateway.upstreams:
        old.close()
    up = UpstreamStdio(spec)
    gateway.upstreams = [up]
    sent = []
    monkeypatch.setattr(gateway, "_send", sent.append)
    monkeypatch.setattr("prismor.runtime.runtime.evaluate_tool_call",
                        lambda **kw: Decision(allow=True))
    try:
        up.initialize(_INIT)
        gateway._handle_tools_list("L", {})
        worker = threading.Thread(target=gateway._handle_tools_call_safe,
                                  args=(7, {"name": "fake__slow", "arguments": {}}))
        worker.start()
        assert _wait(lambda: "call " in log.read_text()), "call never reached the upstream"
        upstream_id = log.read_text().split("call ", 1)[1].split()[0]

        gateway._dispatch({"jsonrpc": "2.0", "method": "notifications/cancelled",
                           "params": {"requestId": 7, "reason": "user pressed Esc"}})

        assert _wait(lambda: "cancelled" in log.read_text()), "upstream never saw the cancel"
        assert f"cancelled {upstream_id}\n" in log.read_text()
        assert "cancelled 7\n" not in log.read_text()
        # The upstream sends nothing for a cancelled request; the gateway must
        # not sit on the call until call_timeout.
        worker.join(10)
        assert not worker.is_alive(), "gateway still waiting on a cancelled call"

        # Once the call is over, a cancel naming it goes nowhere.
        gateway._dispatch({"jsonrpc": "2.0", "method": "notifications/cancelled",
                           "params": {"requestId": 7}})
        time.sleep(0.3)
        assert log.read_text().count("cancelled") == 1
    finally:
        gateway.close()
