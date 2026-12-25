"""Which agent a launch started, so the console can draw who started whom."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from prismor.runtime.enterprise import telemetry  # noqa: E402
from prismor.runtime.hooks import normalize_payload  # noqa: E402

GH = "ghp_" + "a1B2c3D4Z" * 4  # assembled: shaped like a token, not one


def _launch(event, response=None, **extra):
    payload = {"hook_event_name": event, "session_id": "s1", "cwd": "/tmp", "tool_name": "Agent",
               "tool_use_id": "toolu_1", "tool_input": {"description": f"Fix the invoice job {GH}", "prompt": "Bill by usage",
                                                       "subagent_type": "general-purpose"}, **extra}
    if response is not None:
        payload["tool_response"] = response
    return payload


def _record(payload, full=True):
    ev = normalize_payload(agent="claude", payload=payload, workspace=Path("/tmp"))["event"]
    return telemetry.build_record({"action": "allow"}, ev, extra={}, full_capture=full,
                                  scrub_patterns=[r"ghp_[A-Za-z0-9]{36}"])


def test_a_launch_names_the_agent_it_started_and_the_one_that_started_it():
    rec = _record(_launch("PostToolUse", {"status": "completed", "agentId": "a1b2c3"}, agent_id="parent9", agent_type="Explore"))
    assert rec["detail"]["started_agent_id"] == "a1b2c3"
    assert rec["subagent_id"] == "parent9"
    assert rec["detail"]["description"].startswith("Fix the invoice job")
    assert GH not in str(rec)


@pytest.mark.parametrize("response", [None, "text", [], {}, {"agentId": 7}, {"agentId": f"no spaces {GH}"}, {"agentId": "x" * 99}])
def test_no_id_or_a_malformed_one_sends_nothing(response):
    assert "started_agent_id" not in _record(_launch("PostToolUse", response))["detail"]


def test_a_long_result_is_cut_but_still_names_the_agent():
    rec = _record(_launch("PostToolUse", {"prompt": "x" * 9000, "agentId": "a1b2c3"}))
    assert "a1b2c3" not in rec["detail"]["response"]
    assert rec["detail"]["started_agent_id"] == "a1b2c3"


def test_redacted_capture_sends_neither():
    rec = _record(_launch("PostToolUse", {"agentId": "a1b2c3"}), full=False)
    assert "detail" not in rec
    telemetry.assert_redacted(rec)
