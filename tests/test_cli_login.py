"""`prismor login`: the device-authorization flow the Prismor API signs in with."""
import io
import json
import webbrowser

import pytest

from prismor.runtime.enterprise import cli_login, identity

START = {
    "device_code": "cli_secret", "user_code": "WXYZ-2345",
    "verification_uri": "https://cp.example/cli",
    "verification_uri_complete": "https://cp.example/cli?code=WXYZ-2345",
    "interval": 0, "expires_in": 900,
}
APPROVED = {
    "status": "approved", "device_key": "dk_live", "device_id": "dev_1",
    "org": {"id": "org_1", "name": "Ada's Org", "plan": "free"},
    "quota": {"used": 0, "limit": 1000, "resets": "2026-10-01T00:00:00.000Z"},
}


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def home(monkeypatch, tmp_path):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    monkeypatch.setenv("PRISMOR_API_BASE", "https://cp.example")
    monkeypatch.setattr(webbrowser, "open", lambda *a, **k: False)
    return tmp_path


def transport(monkeypatch, replies):
    """Queue one reply per request; records what was sent."""
    sent = []

    def fake_urlopen(req, timeout=None):
        sent.append({"url": req.full_url,
                     "body": json.loads(req.data) if req.data else None,
                     "auth": req.get_header("Authorization")})
        return _Resp(json.dumps(replies[min(len(sent) - 1, len(replies) - 1)]).encode())
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    return sent


def test_start_asks_for_a_code_and_says_which_machine(home, monkeypatch):
    sent = transport(monkeypatch, [START])
    got = cli_login.start(label="laptop-7")
    assert got["user_code"] == "WXYZ-2345"
    assert sent[0]["url"] == "https://cp.example/api/v1/cli/login/start"
    assert sent[0]["body"]["label"] == "laptop-7" and sent[0]["body"]["platform"]


def test_polling_waits_for_the_human_then_returns_the_key(home, monkeypatch):
    transport(monkeypatch, [{"status": "pending"}, {"status": "pending"}, APPROVED])
    got = cli_login.wait_for_approval("cli_secret", interval=0)
    assert got["device_key"] == "dk_live"


@pytest.mark.parametrize("status, reason", [
    ("denied", "denied"), ("expired", "expired"), ("already_claimed", "already used"),
])
def test_a_refused_login_says_why(home, monkeypatch, status, reason):
    transport(monkeypatch, [{"status": status}])
    with pytest.raises(RuntimeError, match=reason):
        cli_login.wait_for_approval("cli_secret", interval=0)


def test_save_stores_the_identity_this_machine_will_judge_with(home, monkeypatch):
    cli_login.save(APPROVED)
    saved = identity.load_identity()
    assert saved["device_key"] == "dk_live" and saved["org_id"] == "org_1"
    assert saved["api_base"] == "https://cp.example"


def test_quota_is_read_with_the_device_key(home, monkeypatch):
    cli_login.save(APPROVED)
    sent = transport(monkeypatch, [{"plan": "free", "used": 12, "limit": 1000, "remaining": 988}])
    got = cli_login.quota()
    assert got["remaining"] == 988
    assert sent[0]["url"] == "https://cp.example/api/v1/judge/quota"
    assert sent[0]["auth"] == "Bearer dk_live"


def test_quota_is_none_when_this_machine_has_no_identity(home):
    assert cli_login.quota() is None


def test_the_flow_shows_the_code_the_link_and_what_you_got(home, monkeypatch):
    transport(monkeypatch, [START, APPROVED])
    out = io.StringIO()
    assert cli_login.run_interactive(out=out) is True
    text = out.getvalue()
    assert "WXYZ-2345" in text                      # the code to compare
    assert "https://cp.example/cli?code=WXYZ-2345" in text
    assert "1,000 verdicts a month" in text         # what the free plan includes
    assert "Ada's Org" in text
    assert identity.load_identity()["device_key"] == "dk_live"


def test_the_flow_can_set_the_workspace_judge(home, monkeypatch, tmp_path):
    transport(monkeypatch, [START, APPROVED])
    workspace = tmp_path / "repo"
    workspace.mkdir()
    assert cli_login.run_interactive(out=io.StringIO(), set_judge_for=workspace) is True
    policy = (workspace / ".prismor" / "policy.yaml").read_text()
    assert "provider: prismor" in policy


def test_a_failed_start_reports_instead_of_raising(home, monkeypatch):
    def boom(req, timeout=None):
        raise OSError("no route to host")
    monkeypatch.setattr("urllib.request.urlopen", boom)
    out = io.StringIO()
    assert cli_login.run_interactive(out=out) is False
    assert "Could not start sign-in" in out.getvalue()


def _engine(provider):
    return type("E", (), {"rules": [], "semantic_guard_config": {"provider": provider}})()


def test_status_reports_what_is_left_when_the_hosted_judge_is_configured(home, monkeypatch, capsys):
    """The docs promised `prismor status` shows this; 1.51.0 shipped without it."""
    from prismor.runtime import cli as _cli

    cli_login.save(APPROVED)
    transport(monkeypatch, [{"plan": "free", "used": 12, "limit": 1000, "remaining": 988,
                             "resets": "2026-10-01T00:00:00.000Z"}])
    _cli._print_status_quota(_engine("prismor"))
    out = capsys.readouterr().out
    assert "988 of 1,000 verdicts left" in out and "12 used" in out
    assert "resets 2026-10-01" in out


def test_status_says_nothing_about_quota_without_the_hosted_judge(home, monkeypatch, capsys):
    from prismor.runtime import cli as _cli

    monkeypatch.setattr("urllib.request.urlopen", lambda *a, **k: pytest.fail("no network call"))
    _cli._print_status_quota(_engine("codex"))
    assert capsys.readouterr().out == ""


def test_status_says_so_when_the_machine_is_not_signed_in(home, monkeypatch, capsys):
    from prismor.runtime import cli as _cli

    _cli._print_status_quota(_engine("prismor"))       # no identity saved
    assert "prismor login" in capsys.readouterr().out


def test_status_renders_for_an_unlimited_plan(home, monkeypatch, capsys):
    from prismor.runtime import cli as _cli

    cli_login.save(APPROVED)
    transport(monkeypatch, [{"plan": "enterprise", "used": 4210, "limit": None, "remaining": None}])
    _cli._print_status_quota(_engine("prismor"))
    assert "4,210 used this month (unlimited)" in capsys.readouterr().out


@pytest.mark.parametrize("ref,path", [
    ("https://evil.example/admin/sessions/sess%201?orgId=org_9", "/api/v1/sessions/sess%201"),
    ("http://localhost:3000/admin/sessions/sess%201", "/api/v1/sessions/sess%201"),
    ("sess1", "/api/v1/sessions/sess1"),
    ("https://evil.example/s/Tk_9-x", "/api/v1/shares/Tk_9-x"),
    ('https://www.prismor.dev/s/Tk_9-x  # codex · billing-api · "Add retry"', "/api/v1/shares/Tk_9-x"),
])
def test_a_session_link_is_read_from_this_machines_org_not_the_links_host(home, monkeypatch, ref, path):
    cli_login.save(APPROVED)
    sent = []

    def fake_urlopen(req, timeout=None):
        sent.append((req.full_url, req.get_header("Authorization")))
        return _Resp(b"# Prismor session sess 1\n")
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert cli_login.fetch_session(ref).startswith("# Prismor session")
    assert sent == [("https://cp.example" + path, "Bearer dk_live")]


def test_reading_a_session_needs_a_login_and_a_session_link(home):
    with pytest.raises(RuntimeError, match="prismor login"):
        cli_login.fetch_session("abc")
    cli_login.save(APPROVED)
    with pytest.raises(RuntimeError, match="not a Prismor session link"):
        cli_login.fetch_session("https://cp.example/admin/devices/abc")


def test_shared_with_me_lists_what_teammates_shared(home, monkeypatch):
    cli_login.save(APPROVED)
    sent = transport(monkeypatch, [{"shares": [{"url": "https://cp.example/s/Tk", "title": "Fix the build"}]}])
    assert cli_login.shared_with_me()[0]["title"] == "Fix the build"
    assert sent[0]["url"] == "https://cp.example/api/v1/shares"
    assert sent[0]["auth"] == "Bearer dk_live"


def test_sharing_a_session_posts_what_was_asked_with_the_login(home, monkeypatch):
    cli_login.save(APPROVED)
    sent = transport(monkeypatch, [{"url": "https://cp.example/s/Tk", "command": "prismor session https://cp.example/s/Tk",
                                    "access": "org", "people": []}])
    res = cli_login.share_session("sess 1", access="org", emails=["bob@x.dev"])
    assert res["url"] == "https://cp.example/s/Tk"
    assert sent[0]["url"] == "https://cp.example/api/v1/sessions/sess%201/share"
    assert sent[0]["body"] == {"access": "org", "emails": ["bob@x.dev"]}
    assert sent[0]["auth"] == "Bearer dk_live"


def test_a_public_link_opens_without_a_login_and_without_a_key(home, monkeypatch):
    sent = []

    def fake_urlopen(req, timeout=None):
        sent.append((req.full_url, req.get_header("Authorization")))
        return _Resp(b"# Prismor session s1\n")
    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)
    assert cli_login.fetch_session("https://www.prismor.dev/s/Tk").startswith("# Prismor session")
    assert sent == [("https://www.prismor.dev/api/v1/shares/Tk", None)]
    with pytest.raises(RuntimeError, match="prismor login"):
        cli_login.fetch_session("https://www.prismor.dev/admin/sessions/s1")


class _Tty:
    def __init__(self, tty):
        self._tty = tty

    def isatty(self):
        return self._tty


def test_only_a_person_at_a_terminal_can_make_a_session_public(monkeypatch, capsys):
    from prismor.runtime import cli, unlock
    monkeypatch.setattr("sys.stdin", _Tty(False))
    with pytest.raises(SystemExit, match="person at the keyboard"):
        cli._confirm_public_share()

    monkeypatch.setattr("sys.stdin", _Tty(True))
    monkeypatch.setattr(unlock, "is_configured", lambda: True)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "wrong")
    monkeypatch.setattr(unlock, "verify", lambda pw: (pw == "right", "That password is not right."))
    with pytest.raises(SystemExit, match="not right"):
        cli._confirm_public_share()
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "right")
    assert cli._confirm_public_share() == "password"

    monkeypatch.setattr(unlock, "is_configured", lambda: False)
    monkeypatch.setattr("prismor.runtime.agent_env.running_under_agent", lambda: False)
    assert cli._confirm_public_share() == "no-password"
    assert "No Prismor password is set" in capsys.readouterr().out
