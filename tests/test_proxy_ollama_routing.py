"""Ollama's own API goes to the ``ollama`` upstream, not the default provider.

An Ollama client sends no credential, so any endpoint the proxy did not name
fell through to ``default_upstream`` (Anthropic): local embedding input left the
machine in observe mode, and enforce refused the call.
"""
import json
import threading
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

import pytest

from tests.test_proxy_coverage import _Provider, rig  # noqa: F401  (fixture)


@pytest.fixture
def split(rig):  # noqa: F811
    """A proxy whose ``ollama`` upstream is a different server from every other."""
    made = []

    def make(mode):
        r = rig(mode)
        ollama = ThreadingHTTPServer(("127.0.0.1", 0), _Provider)
        ollama.seen, ollama.reply = [], ({}, "application/json")
        threading.Thread(target=ollama.serve_forever, daemon=True).start()
        made.append(ollama)
        r.srv.RequestHandlerClass.config.upstreams["ollama"] = {
            "base_url": f"http://127.0.0.1:{ollama.server_address[1]}"}
        return r, ollama
    yield make
    for server in made:
        server.shutdown()


@pytest.mark.parametrize("mode", ["observe", "enforce"])
@pytest.mark.parametrize("path", ["/api/embed", "/api/embeddings", "/api/show"])
def test_lookups_and_embeddings_reach_ollama(split, mode, path):
    r, ollama = split(mode)
    status, _, other = r.post(path, {"model": "llama3", "input": "local only"})
    assert status == 200
    assert other is None, "sent to the default provider"
    assert [seen[0] for seen in ollama.seen] == [path]


def test_openai_compatible_embeddings_route_still_follows_its_key(split):
    r, ollama = split("observe")
    _, _, other = r.post("/api/embeddings", {"model": "m", "input": "x"}, authorization="Bearer k")
    assert other is not None
    assert not ollama.seen


def test_model_store_changes_are_refused_in_enforce(split):
    r, ollama = split("enforce")
    status, out, other = r.post("/api/pull", {"model": "llama3"})
    assert status == 403
    assert other is None and not ollama.seen
    assert isinstance(json.loads(out)["error"], str)


def test_model_store_changes_stay_on_ollama_in_observe(split):
    r, ollama = split("observe")
    _, _, other = r.post("/api/pull", {"model": "llama3"})
    assert other is None
    assert [seen[0] for seen in ollama.seen] == ["/api/pull"]


def test_model_list_is_forwarded_on_get(split):
    r, ollama = split("enforce")
    ollama.RequestHandlerClass = type("_Get", (_Provider,), {"do_GET": _Provider.do_POST})
    conn = HTTPConnection("127.0.0.1", r.srv.server_address[1], timeout=30)
    conn.request("GET", "/api/tags")
    assert conn.getresponse().status == 200
    conn.close()
    assert [seen[0] for seen in ollama.seen] == ["/api/tags"]


def test_chat_refusal_is_a_string_ollama_clients_can_read(split):
    r, _ = split("enforce")
    status, out, _ = r.post("/api/chat", b"not json")
    assert status == 403
    assert "Blocked by Prismor" in json.loads(out)["error"]
