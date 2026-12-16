"""Personal AI account detection (discover.discover_accounts).

A fake home with a Claude Max sign-in and a Codex ChatGPT Plus sign-in must be
reported as two personal accounts, carrying only the email domain on the wire.
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO))

from prismor.runtime import discover  # noqa: E402

EMAIL = "Jane.Doe@GMail.com"
UUID = "0b6f1c2e-aaaa-bbbb-cccc-1234567890ab"


def _jwt(claims: dict) -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return f"{enc({'alg': 'none'})}.{enc(claims)}.c2ln"


def _home(tmp_path: Path, claude_plan: str = "claude_max", codex_plan: str = "plus") -> Path:
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".claude.json").write_text(json.dumps({"oauthAccount": {
        "organizationType": claude_plan, "emailAddress": EMAIL, "organizationUuid": UUID,
        "organizationName": "Jane's Org", "displayName": "Jane"}}))
    token = _jwt({"email": EMAIL, "https://api.openai.com/auth": {"chatgpt_plan_type": codex_plan}})
    (home / ".codex" / "auth.json").write_text(json.dumps(
        {"auth_mode": "chatgpt", "tokens": {"id_token": token, "refresh_token": "rt-secret"}}))
    return home


def test_personal_plans_are_flagged_with_domain_only(tmp_path):
    accounts = discover.discover_accounts(_home(tmp_path))
    assert [(a.agent, a.kind, a.plan, a.email_domain) for a in accounts] == [
        ("claude", "personal", "claude_max", "gmail.com"),
        ("codex", "personal", "plus", "gmail.com"),
    ]


def test_business_and_unrecognised_plans(tmp_path):
    accounts = discover.discover_accounts(_home(tmp_path, "claude_whatever", "team"))
    assert [a.kind for a in accounts] == ["unknown", "business"]


def test_api_key_sign_ins_report_nothing(tmp_path):
    home = tmp_path / "home"
    (home / ".codex").mkdir(parents=True)
    (home / ".claude.json").write_text(json.dumps({"numStartups": 3}))
    (home / ".codex" / "auth.json").write_text(json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": "x"}))
    assert discover.discover_accounts(home) == []


def test_payload_carries_accounts_outside_findings_and_leaks_nothing(tmp_path):
    accounts = [discover.asdict(a) for a in discover.discover_accounts(_home(tmp_path))]
    report = {"workspace": str(tmp_path), "scan": {"complete_kinds": ["agent", "credential", "mcp"]},
              "summary": {}, "agents": [], "mcp": [], "credentials": [], "accounts": accounts}
    payload = discover.report_payload(report)
    assert payload["findings"] == []
    assert payload["scan"]["complete_kinds"] == ["agent", "credential", "mcp"]
    assert payload["accounts"][0] == {"agent": "claude", "kind": "personal",
                                      "plan": "claude_max", "email_domain": "gmail.com"}
    wire = json.dumps(payload)
    for leak in ("Jane", "jane.doe", UUID, "rt-secret", "eyJ"):
        assert leak not in wire


def test_legacy_report_without_accounts_sends_no_key():
    assert "accounts" not in discover.report_payload({"summary": {}})


def test_half_written_auth_file_leaves_accounts_out(tmp_path, monkeypatch):
    # Caught mid-write, .claude.json must not read as "signed out": that would
    # make the console delete the account row and recreate it next scan.
    home = _home(tmp_path)
    (home / ".claude.json").write_text('{"oauthAccount": {"organizationTy')
    assert discover.discover_accounts(home) is None
    monkeypatch.setattr(discover, "discover_accounts", lambda: None)
    assert "accounts" not in discover.report_payload({"summary": {}})
