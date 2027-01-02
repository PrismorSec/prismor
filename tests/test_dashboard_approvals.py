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
        assert status == 401 and data["needs_password_set"] is True  # the dashboard offers to create one
        assert "prismor approvals approve " + rid in data["error"] and "--set-password" in data["error"]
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
        assert status == 401 and data["needs_password_set"] and "prismor extensions approve skill:x" in data["error"]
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


# Every change that can loosen policy takes the password too; the tightening
# twin of each does not.
LOOSEN = [
    ("POST", "/api/decisions", {"target": "rule", "ruleId": "destructive-command", "action": "allow", "scope": "device"}),
    ("POST", "/api/tool-policy", {"scope": "global", "tool": "shell", "action": "allow"}),
    ("POST", "/api/allow-rules", {"action": "on", "ids": ["x"]}),
    ("POST", "/api/mcp-config", {"override": False}),
    ("POST", "/api/extensions/toggle", {"id": "x", "enabled": False}),
    ("POST", "/api/extensions/toggle", {"id": "x", "enabled": True}),
    ("POST", "/api/decisions", {"target": "rule", "ruleId": "destructive-command", "action": "deny", "scope": "device",
                                "expires": "2999-01-01T00:00:00Z"}),
    ("POST", "/api/agents/claude", {"mode": "observe"}),
    ("POST", "/api/agents/claude", {"mode": None}),
    ("POST", "/api/agents/claude", {"mode": ""}),
    ("POST", "/api/startup-context/apply", {"agent": "claude", "off": []}),
    ("POST", "/api/startup-context/measure", {"agent": "claude", "off": []}),
    ("POST", "/api/startup-context/profiles", {"agent": "claude", "name": "x", "off": []}),
    ("POST", "/api/startup-context/profiles/delete", {"agent": "claude", "name": "x"}),
    ("POST", "/api/agents/skills", {"id": "x", "remove": True}),
    ("POST", "/api/vault/remove", {"name": "X"}),
    ("POST", "/api/vault/agents", {"name": "X", "agents": None}),
    ("POST", "/api/pause", {"paused": True}),
    ("PUT", "/api/policy/global", {"yaml": "# cleared\n"}),
    ("PUT", "/api/policy/rules", {"disabled": ["destructive-command"]}),
    ("PUT", "/api/policy/egress", {"action": "add", "host": "evil.test", "list": "allow"}),
    ("PATCH", "/api/sessions/s1/control", {"action": "pause"}),
]
TIGHTEN = [
    ("POST", "/api/decisions", {"target": "rule", "ruleId": "destructive-command", "action": "deny", "scope": "device"}),
    ("POST", "/api/tool-policy", {"scope": "global", "tool": "shell", "action": "deny"}),
    ("POST", "/api/allow-rules", {"action": "off", "ids": ["x"]}),
    ("POST", "/api/agents/claude", {"mode": "enforce"}),
    ("POST", "/api/agents/claude", {"enabled": True, "mode": "enforce"}),  # the page's Watch -> Block
    ("POST", "/api/agents/codex", {"enabled": False}),
    ("POST", "/api/pause", {"paused": False}),
    ("PUT", "/api/policy/egress", {"action": "add", "host": "evil.test", "list": "deny"}),
    ("PATCH", "/api/sessions/s1/control", {"action": "resume"}),
]


def test_loosening_needs_the_password_and_tightening_does_not(tmp_path, monkeypatch):
    from prismor.runtime import startup_context
    monkeypatch.setattr(srv, "_SERVER_WORKSPACE", tmp_path)
    for name in ("apply", "measure", "save_profile", "delete_profile"):  # never start a real agent
        monkeypatch.setattr(startup_context, name, lambda *a: {})
    httpd, call = _serve()
    try:
        unlock.set_password(PW)
        for method, path, body in LOOSEN:
            status, data = call(method, path, {**body, "workspace": str(tmp_path)})
            assert status == 401 and data.get("needs_password"), (path, body, status, data)
        for method, path, body in TIGHTEN:
            status, data = call(method, path, {**body, "workspace": str(tmp_path)})
            assert not data.get("needs_password"), (path, body, status, data)
        # The password, or the cookie it earns, lets the loosening ones through the gate.
        got = []
        status, data = call("PUT", "/api/policy/rules", {"disabled": [], "workspace": str(tmp_path), "password": PW},
                            set_cookie=got)
        assert status == 200, data
        cookie = got[0].split(";")[0]
        for method, path, body in LOOSEN:
            status, data = call(method, path, {**body, "workspace": str(tmp_path)}, cookie=cookie)
            # A pause is signed with the password, so it needs the password itself.
            assert bool(data.get("needs_password")) == (path == "/api/pause"), (path, status, data)
    finally:
        httpd.shutdown(); httpd.server_close()


def test_lifting_a_deny_needs_the_password(tmp_path, monkeypatch):
    """GHSA-43g5: removing a deny was free and removing an allow was not; a deny
    re-posted with a past expiry replaced the standing one and then lapsed."""
    from prismor.runtime import decisions
    monkeypatch.setattr(srv, "_SERVER_WORKSPACE", tmp_path)
    httpd, call = _serve()
    try:
        unlock.set_password(PW)
        made = {a: decisions.add({"target": "tool", "tool": "T" + a, "action": a, "scope": "device",
                                  "workspace": str(tmp_path)})["id"] for a in ("allow", "ask", "deny")}
        deny = {"target": "tool", "tool": "Tdeny", "action": "deny", "scope": "device", "workspace": str(tmp_path)}
        assert call("POST", "/api/decisions", {**deny, "expires": "2020-01-01T00:00:00Z"})[0] == 401
        assert call("POST", "/api/decisions", {"remove": made["deny"]})[0] == 401
        assert call("POST", "/api/decisions", {"remove": made["ask"]})[0] == 401
        assert call("POST", "/api/decisions", {"remove": made["allow"]})[0] == 200
        assert {d["id"] for d in decisions.list_all()} == {made["ask"], made["deny"]}
        assert call("POST", "/api/decisions", {"remove": made["deny"], "password": PW})[1]["ok"]
    finally:
        httpd.shutdown(); httpd.server_close()


def test_restarting_a_stopped_agent_needs_the_password(tmp_path, monkeypatch):
    """GHSA-43g5: ``enabled: false`` is the kill switch, so it is turning it back on that loosens."""
    from prismor.runtime.agents import resolve_agent_control
    monkeypatch.setattr(srv, "_SERVER_WORKSPACE", tmp_path)
    httpd, call = _serve()
    try:
        unlock.set_password(PW)
        for scope in ({}, {"scope": "device"}):
            assert call("POST", "/api/agents/claude", {"enabled": False, **scope})[0] == 200
            for body in ({"enabled": True}, {"enabled": True, "mode": "enforce"}):
                assert call("POST", "/api/agents/claude", {**body, "scope": "device"})[0] == 401
            assert not resolve_agent_control("claude", tmp_path).enabled
            assert call("POST", "/api/agents/claude", {"enabled": True, "scope": "device", "password": PW})[0] == 200
            assert resolve_agent_control("claude", tmp_path).enabled
    finally:
        httpd.shutdown(); httpd.server_close()


def _account(monkeypatch, good="login password"):
    monkeypatch.setattr(unlock, "account_check_available", lambda: True)
    monkeypatch.setattr(unlock, "_verify_system_password", lambda p: p == good)


def test_create_password_takes_this_computers_password(monkeypatch):
    """With no password set, a script must not be able to create one it then
    knows; the computer's own password is the proof."""
    _account(monkeypatch)
    httpd, call = _serve()
    try:
        status, _ = call("POST", "/api/unlock/password", {"password": PW, "account_password": "guess"})
        assert status == 401 and not unlock.is_configured()
        assert call("POST", "/api/unlock/password", {"password": "short", "account_password": "login password"})[0] == 400
        got = []
        assert call("POST", "/api/unlock/password", {"password": PW, "account_password": "login password"},
                    set_cookie=got)[0] == 200
        assert unlock.verify(PW)[0] and "prismor_person=" in got[0]
    finally:
        httpd.shutdown(); httpd.server_close()


def test_forgotten_password_is_reset_with_this_computers_password(monkeypatch):
    _account(monkeypatch)
    unlock.set_password("old forgotten password")
    with __import__("pytest").raises(PermissionError):
        unlock.reset_password(PW, "guess")
    assert unlock.verify("old forgotten password")[0]
    unlock.reset_password(PW, "login password")
    assert unlock.verify(PW)[0] and not unlock.verify("old forgotten password")[0]


def test_computer_password_guesses_are_locked_out(monkeypatch):
    _account(monkeypatch)
    for _ in range(6):
        assert not unlock.verify_account_password("guess")[0]
    ok, msg = unlock.verify_account_password("login password")
    assert not ok and "Too many" in msg


def _unlock_cli(monkeypatch, tmp_path, typed, **flags):
    import argparse, getpass
    from prismor.runtime import cli
    answers = iter(typed)
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": next(answers))
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_offer_harden", lambda pw: None, raising=False)
    args = argparse.Namespace(command="unlock", status=False, forget=False, set_password=False,
                              system_password=False, reset_password=False, harden=False, duration=None)
    for k, v in flags.items():
        setattr(args, k, v)
    return cli._unlock_cmd(args, tmp_path)


def test_cli_forget_needs_a_password(monkeypatch, tmp_path):
    """--forget used to need nothing, so an agent could clear the password and set its own."""
    _account(monkeypatch)
    unlock.set_password(PW)
    assert _unlock_cli(monkeypatch, tmp_path, ["guess"], forget=True) == 1 and unlock.is_configured()
    assert _unlock_cli(monkeypatch, tmp_path, ["login password"], forget=True) == 0 and not unlock.is_configured()


def test_cli_first_password_and_reset_take_this_computers_password(monkeypatch, tmp_path):
    _account(monkeypatch)
    assert _unlock_cli(monkeypatch, tmp_path, ["guess", PW, PW], set_password=True) == 1
    assert not unlock.is_configured()
    assert _unlock_cli(monkeypatch, tmp_path, ["login password", PW, PW], set_password=True) == 0
    assert unlock.verify(PW)[0]
    assert _unlock_cli(monkeypatch, tmp_path, ["login password", "new password!", "new password!"],
                       reset_password=True) == 0
    assert unlock.verify("new password!")[0]


def test_filter_options_are_escaped():
    """GHSA-vghr: a project policy names its own categories, and a process its own agent."""
    import re
    from pathlib import Path
    page = (Path(srv.__file__).parent / "dashboard.html").read_text(encoding="utf-8")
    rows = re.findall(r"data\.(?:agents|categories)\.map\(\w+=>'<option.*", page)
    assert len(rows) == 3
    for row in rows:
        assert row.count("safeAttr(") == 2, row
