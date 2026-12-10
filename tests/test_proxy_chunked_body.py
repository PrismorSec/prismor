"""A request body sent with ``Transfer-Encoding: chunked`` is read and screened."""
import io
import json
import socket

import pytest

from prismor.runtime.proxy import _read_chunked
from tests.test_proxy_coverage import FAKE_KEY, rig  # noqa: F401  (fixture)

BODY = {"model": "gpt-4o-mini", "messages": [{"role": "user", "content": f"my key is {FAKE_KEY}"}]}


def _send_chunked(r, payload: bytes, pieces: int = 3):
    r.up.seen.clear()
    r.up.reply = ({"choices": []}, "application/json")
    step = len(payload) // pieces + 1
    wire = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in
                    (payload[i:i + step] for i in range(0, len(payload), step)))
    with socket.create_connection(("127.0.0.1", r.srv.server_address[1]), timeout=60) as s:
        s.sendall(b"POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                  b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"
                  b"Connection: close\r\n\r\n" + wire + b"0\r\n\r\n")
        reply = b""
        while True:
            data = s.recv(65536)
            if not data:
                break
            reply += data
    return int(reply.split()[1]), (r.up.seen[0][1] if r.up.seen else None)


@pytest.mark.parametrize("mode", ["observe", "enforce"])
def test_chunked_body_reaches_the_provider_screened(rig, mode):  # noqa: F811
    status, sent = _send_chunked(rig(mode), json.dumps(BODY).encode())
    assert status == 200
    assert json.loads(sent)["model"] == "gpt-4o-mini"
    assert FAKE_KEY not in sent


@pytest.mark.parametrize("wire, status", [
    (b"zz\r\n", 400),                          # not a size
    (b"-1\r\n", 400),
    (b"5\r\nab", 400),                         # cut off
    (b"2\r\nabXX\r\n0\r\n\r\n", 400),          # longer than it said
    (b"ff\r\n", 413),                          # over the cap
])
def test_bad_framing_is_rejected(wire, status):
    assert _read_chunked(io.BytesIO(wire), limit=100) == (None, status)


def test_extensions_and_trailers_are_skipped():
    wire = b"3;x=1\r\nabc\r\n0\r\nX-Trailer: 1\r\n\r\n"
    assert _read_chunked(io.BytesIO(wire), limit=100) == (b"abc", 200)
