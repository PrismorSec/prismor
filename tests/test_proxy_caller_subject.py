"""One agent key, many end users: X-Prismor-Subject on the LLM proxy."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from prismor.runtime import principal, token_usage  # noqa: E402
from prismor.runtime.proxy import ProxyHandler, Screen, _STRIP_REQUEST_HEADERS  # noqa: E402
from prismor.runtime.enterprise import identity, telemetry, telemetry_spool  # noqa: E402


def _claimed(value):
    h = ProxyHandler.__new__(ProxyHandler)
    h.headers = {"x-prismor-subject": value} if value is not None else {}
    return h._asserted_subject()


@pytest.fixture(autouse=True)
def nobody(monkeypatch):
    monkeypatch.delenv("PRISMOR_SUBJECT", raising=False)
    monkeypatch.setattr(principal, "_from_device", lambda: None)


def test_header_names_the_end_user_when_nothing_else_does():
    assert _claimed(" user:u_1 ") == "user:u_1"
    assert _claimed(None) is None and _claimed("  ") is None
    assert len(_claimed("x" * 5000)) == 200


def test_header_cannot_replace_an_enrolled_device_or_an_operator_subject(monkeypatch):
    monkeypatch.setenv("PRISMOR_SUBJECT", "user:operator")
    assert _claimed("user:someone-else") is None
    monkeypatch.delenv("PRISMOR_SUBJECT")
    monkeypatch.setattr(principal, "_from_device",
                        lambda: principal.Subject(user_id="suspended", source="device"))
    assert _claimed("user:someone-else") is None


def test_the_provider_never_sees_the_header():
    assert "x-prismor-subject" in _STRIP_REQUEST_HEADERS


def test_two_users_with_the_same_opening_get_two_sessions(tmp_path):
    screen = Screen(tmp_path, "observe", "proxy-1")
    body = {"messages": [{"role": "system", "content": "s"}, {"role": "user", "content": "hi"}]}
    a = screen.session_for(body, subject="user:a")
    assert a == screen.session_for(body, subject="user:a")
    assert len({a, screen.session_for(body, subject="user:b"), screen.session_for(body)}) == 3
    Screen._stop_writers()


def test_usage_record_names_the_user_and_stays_redacted(monkeypatch, tmp_path):
    sent = []
    monkeypatch.setattr(identity, "is_enrolled", lambda: True)
    monkeypatch.setattr(telemetry_spool, "append", sent.extend)
    monkeypatch.setattr(token_usage.store, "record_token_usages", lambda ws, sid, rows, **k: [True] * len(rows))
    for subject in ("u_1", ""):
        token_usage.record_llm_usage(workspace=tmp_path, session_id="s", agent="prismor-proxy", model="gpt-4o-mini",
                                     usage={"prompt_tokens": 3, "completion_tokens": 1},
                                     message_id=f"m{subject}", subject=subject)
    assert [r.get("subject") for r in sent] == [{"user_id": "u_1", "source": "explicit"}, None]
    for record in sent:
        telemetry.assert_redacted(record)


def test_a_suspended_user_is_refused_and_a_narrow_profile_is_not(tmp_path):
    from types import SimpleNamespace
    from prismor.runtime.iam import check_iam
    event = {"type": "prompt", "prompt": "hi", "agent_event": "UserPromptSubmit", "metadata": {"tool_name": "llm_request"}}
    enforce, observe = Screen(tmp_path, "enforce", "p"), Screen(tmp_path, "observe", "p")

    def finding(control):
        return check_iam(workspace=tmp_path, event=event, session_id="s",
                         subject=principal.resolve_subject("user:u_1"), remote_controls={"user:u_1": control})

    suspended = finding({"suspended": True})
    decision = SimpleNamespace(blocking=None, findings=[suspended])
    assert enforce.blocking(decision) is suspended and observe.blocking(decision) is None
    # A denied tool named like ours is a tool rule, not a suspension: recorded, as before.
    denied = finding({"deny_tools": ["llm_request"]})
    assert enforce.blocking(SimpleNamespace(blocking=None, findings=[f for f in [denied] if f])) is None
    Screen._stop_writers()
