"""The inventory HTTP client must not carry a token to the host a redirect names."""
from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from prismor.runtime.inventory.context import default_http


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_returned_and_the_token_stays_put(status):
    seen = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get("Authorization")))
            self.send_response(status if self.path == "/first" else 200)
            self.send_header("Location", f"http://localhost:{self.server.server_port}/second")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        result = default_http("GET", f"http://127.0.0.1:{server.server_port}/first",
                              headers={"Authorization": "Bearer not-a-real-token"}, timeout=5)
    finally:
        server.shutdown()
        server.server_close()
    assert result.status == status
    assert seen == [("/first", "Bearer not-a-real-token")]
