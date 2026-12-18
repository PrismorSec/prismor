"""Approving one blocked call from the dashboard (approvals_local.py via /api/approvals)."""
import http.client
import json
import os
import sys
import threading
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import approvals_local, unlock
from prismor.runtime import server as srv


def _serve():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.PrismorRequestHandler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    def call(method, path, body=None, cookie=None, set_cookie=None):
        conn = http.client.HTTPConnection("127.0.0.1", httpd.server_address[1], timeout=10)
        headers = {"Content-Type": "application/json", **({"Cookie": cookie} if cookie else {})}
        conn.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers)
        r = conn.getresponse(); data = json.loads(r.read() or b"{}"); conn.close()
        if set_cookie is not None:
            set_cookie.append(r.getheader("Set-Cookie") or "")
        return r.status, data
    return httpd, call


PW = "correct horse battery staple"


def _pending():
    return approvals_local.request("fp1", agent="claude", session_id="s1",
                                   finding={"ruleId": "destructive-command", "severity": "CRITICAL", "title": "rm -rf"},
                                   summary="rm -rf build/")


def test_list_and_approve_once():
    httpd, call = _serve()
    try:
        rid = _pending()["id"]
        status, data = call("GET", "/api/approvals")
        assert status == 200 and [r["id"] for r in data["requests"]] == [rid]
        assert "fp" not in data["requests"][0]  # the fingerprint stays server-side
        unlock.set_password(PW)
        assert call("POST", "/api/approvals", {"id": rid, "approve": True, "password": PW})[0] == 200
        assert call("GET", "/api/approvals")[1]["requests"] == []
        assert call("POST", "/api/approvals", {"id": "nope", "approve": True, "password": PW})[0] == 404
    finally:
        httpd.shutdown(); httpd.server_close()


def test_refused_while_an_unlock_window_is_open():
    httpd, call = _serve()
    try:
        rid = _pending()["id"]
        unlock.set_password(PW)
        unlock.open_window(password=PW)
        status, data = call("POST", "/api/approvals", {"id": rid, "approve": True})
        assert status == 403 and "terminal" in data["error"]
    finally:
        httpd.shutdown(); httpd.server_close()


# A script on this machine reaches the server with no Origin header, so the
# browser gate lets it through; the password is what keeps it from approving
# its own blocked call (the dashboard twin of cli._confirm_person).

def test_approve_needs_the_password():
    httpd, call = _serve()
    try:
        rid = _pending()["id"]
        unlock.set_password(PW)
        status, data = call("POST", "/api/approvals", {"id": rid, "approve": True})
        assert status == 401
        assert call("POST", "/api/approvals", {"id": rid, "approve": True, "password": "guess"})[0] == 401
        assert [r["id"] for r in call("GET", "/api/approvals")[1]["requests"]] == [rid]  # still pending
        assert call("POST", "/api/approvals", {"id": rid, "approve": True, "password": PW})[0] == 200
    finally:
        httpd.shutdown(); httpd.server_close()


def test_approve_refused_when_no_password_is_set():
    httpd, call = _serve()
    try:
        rid = _pending()["id"]
        status, data = call("POST", "/api/approvals", {"id": rid, "approve": True})
        assert status == 403 and "prismor approvals approve " + rid in data["error"]
        assert "--set-password" in data["error"]
    finally:
        httpd.shutdown(); httpd.server_close()


def test_deny_needs_no_password():
    httpd, call = _serve()
    try:
        rid = _pending()["id"]
        unlock.set_password(PW)
        assert call("POST", "/api/approvals", {"id": rid, "approve": False})[0] == 200
    finally:
        httpd.shutdown(); httpd.server_close()


def test_extension_approve_needs_the_password(tmp_path, monkeypatch):
    from prismor.runtime import extensions
    seen = []
    monkeypatch.setattr(extensions, "approve", lambda ws, ident: seen.append(ident) or {"id": ident})
    httpd, call = _serve()
    try:
        body = {"id": "skill:x", "workspace": str(tmp_path)}
        status, data = call("POST", "/api/extensions/approve", body)
        assert status == 403 and "prismor extensions approve skill:x" in data["error"]
        unlock.set_password(PW)
        assert call("POST", "/api/extensions/approve", body)[0] == 401
        assert call("POST", "/api/extensions/approve", {**body, "password": "guess"})[0] == 401
        assert seen == []
        assert call("POST", "/api/extensions/approve", {**body, "password": PW})[0] == 200
        assert seen == ["skill:x"]
    finally:
        httpd.shutdown(); httpd.server_close()


def test_empty_password_is_not_a_failed_attempt():
    """The UI posts once without a password to learn whether its cookie still
    holds; that probe must not count toward the lockout."""
    httpd, call = _serve()
    try:
        rid = _pending()["id"]
        unlock.set_password(PW)
        for _ in range(10):
            status, data = call("POST", "/api/approvals", {"id": rid, "approve": True})
            assert status == 401 and data["needs_password"] is True
        assert unlock.lockout_remaining() == 0
    finally:
        httpd.shutdown(); httpd.server_close()


def test_password_is_good_for_thirty_minutes_in_that_browser(monkeypatch):
    import time
    httpd, call = _serve()
    try:
        unlock.set_password(PW)
        got = []
        assert call("POST", "/api/approvals", {"id": _pending()["id"], "approve": True, "password": PW},
                    set_cookie=got)[0] == 200
        assert "HttpOnly" in got[0] and "SameSite=Strict" in got[0] and f"Max-Age={srv.PERSON_TTL}" in got[0]
        cookie = got[0].split(";")[0]
        assert call("POST", "/api/approvals", {"id": _pending()["id"], "approve": True}, cookie=cookie)[0] == 200
        # A made-up token, or none, still needs the password.
        assert call("POST", "/api/approvals", {"id": _pending()["id"], "approve": True},
                    cookie="prismor_person=forged")[0] == 401
        # After 30 minutes the cookie no longer counts.
        later = time.time() + srv.PERSON_TTL + 1
        monkeypatch.setattr(time, "time", lambda: later)
        assert call("POST", "/api/approvals", {"id": _pending()["id"], "approve": True}, cookie=cookie)[0] == 401
    finally:
        httpd.shutdown(); httpd.server_close()
