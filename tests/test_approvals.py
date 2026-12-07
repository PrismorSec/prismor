"""Tests for the headless STEP_UP approval client (prismor.runtime.enterprise.approvals).

Exercises the post→poll→decide loop with the HTTP layer + identity monkeypatched
(no real control plane): approved, denied, timeout, not-enrolled, and non-step_up
all resolve to the correct fail-closed / allow verdict. Run:
  python3 tests/test_approvals.py
"""
from __future__ import annotations

import json
import os
import sys
import types
import unittest
from pathlib import Path
from unittest import mock

_REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_REPO))

from prismor.runtime.enterprise import approvals  # noqa: E402

_REAL_GET_STATUS_EX = approvals._get_status_ex


def _decision(action="step_up"):
    d = types.SimpleNamespace()
    d.blocking = {
        "action": action,
        "toolName": "mcp__db__query",
        "title": "Prod DB write requires approval",
        "ruleId": "prod-db",
        "severity": "HIGH",
        "evidence_hash": "abc123",
    }
    return d


class ApprovalClient(unittest.TestCase):
    def _patch(self, target, name, value):
        """Patch for the duration of one test.

        These stubs land on shared runtime modules — ``approvals._identity`` IS
        ``prismor.runtime.enterprise.identity`` — so a bare assignment would
        leave the whole process looking enrolled to a fake org for every test
        that ran afterwards. See tests/conftest.py.
        """
        patcher = mock.patch.object(target, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def setUp(self):
        os.environ.pop("PRISMOR_APPROVALS", None)
        os.environ["PRISMOR_APPROVAL_POLL"] = "0.01"
        os.environ["PRISMOR_APPROVAL_TIMEOUT"] = "2"
        self._ident = {"device_key": "prism_dev_x", "api_base": "https://cp.example"}
        self._patch(approvals._identity, "load_identity", lambda: self._ident)
        self._patch(approvals._identity, "revoked_backoff_active", lambda: False)
        self._posts = []
        self._status_seq = []

        def fake_post(ident, body, timeout):
            self._posts.append(body)
            return {"id": "appr_1", "status": "pending"}

        def fake_status(ident, approval_id, timeout):
            status = self._status_seq.pop(0) if self._status_seq else "pending"
            return status, "full"

        self._patch(approvals, "_post_request", fake_post)
        self._patch(approvals, "_get_status_ex", fake_status)

    def test_not_step_up_returns_false(self):
        self.assertFalse(approvals.await_step_up(_decision(action="block")))

    def test_approved(self):
        self._status_seq = ["pending", "approved"]
        self.assertTrue(approvals.await_step_up(_decision(), session_id="s1", agent="langchain"))
        # The request carried the reason + a stable fingerprint.
        self.assertEqual(self._posts[0]["reason"], "Prod DB write requires approval")
        self.assertEqual(len(self._posts[0]["fingerprint"]), 32)

    def test_request_says_how_long_the_agent_waits(self):
        self._status_seq = ["approved"]
        approvals.await_step_up(_decision(), session_id="s1")
        self.assertEqual(self._posts[0]["wait_seconds"], 2)  # PRISMOR_APPROVAL_TIMEOUT in setUp

    def test_request_names_the_guarded_tool_and_instance(self):
        # SDK findings carry no toolName; the adapter's own labels must reach
        # the approver instead of "tool" / the framework id.
        d = _decision()
        d.blocking.pop("toolName")
        self._status_seq = ["approved"]
        approvals.await_step_up(d, session_id="s1", agent="langchain", tool="deploy", agent_name="deploy-bot")
        self.assertEqual(self._posts[0]["tool"], "deploy")
        self.assertEqual(self._posts[0]["agent"], "deploy-bot")

    def test_request_without_labels_keeps_old_fallbacks(self):
        d = _decision()
        d.blocking.pop("toolName")
        self._status_seq = ["approved"]
        approvals.await_step_up(d, session_id="s1", agent="langchain")
        self.assertEqual(self._posts[0]["tool"], "tool")
        self.assertEqual(self._posts[0]["agent"], "langchain")

    def _ask(self, event, full_capture, **finding):
        from prismor.runtime.enterprise import remote_policy
        self._patch(remote_policy, "current_full_capture", lambda: full_capture)
        d = _decision()
        d.blocking.update(finding)
        self._status_seq = ["approved"]
        approvals.await_step_up(d, event=event, session_id="s1")
        return self._posts[-1]

    def test_request_carries_the_masked_call_under_full_capture(self):
        key = "AKIA" + "Q7R2T9XWZ4LMNB3K"
        body = self._ask({"command": f"deploy --key {key}", "metadata": {
            "tool_use_id": "toolu_1",
            "kwargs": {"command": f"deploy --key {key}", "env": {"LD_PRELOAD": "x.so"}}}}, True)
        self.assertEqual(body["tool_use_id"], "toolu_1")
        self.assertIn("deploy --key", body["params"]["command"])
        self.assertIn("LD_PRELOAD", body["params"]["arguments"])  # not only the command line
        self.assertNotIn(key, json.dumps(body))

    def test_redacted_capture_keeps_the_call_on_the_device(self):
        for capture in (False, None):
            body = self._ask({"command": "cat /home/jane/plan.txt", "metadata": {"tool_use_id": "toolu_1"}}, capture)
            self.assertEqual(body["tool_use_id"], "toolu_1")
            self.assertNotIn("params", body)

    def test_log_payloads_server_sends_its_arguments(self):
        body = self._ask({"log_payloads": {"arguments": '{"id": 7}'}, "metadata": {"kwargs": {"id": 7}}}, False)
        self.assertEqual(body["params"], {"arguments": '{"id": 7}'})

    def test_long_call_keeps_its_end_and_the_labels(self):
        body = self._ask({"command": "echo " + "\n" * 9000 + "; rm important"}, True,
                         dataClasses=["email"], destHost="x.example")
        self.assertLess(len(json.dumps(body["params"])), 4096)
        self.assertTrue(body["params"]["command"].endswith("; rm important"))
        self.assertIn("characters not shown", body["params"]["command"])
        self.assertEqual(body["params"]["data_classes"], ["email"])

    def test_call_arguments_cannot_pose_as_labels(self):
        body = self._ask({"metadata": {"kwargs": {"data_classes": ["none"], "resource": {"id": "x"}}}}, True)
        self.assertEqual(list(body["params"]), ["arguments"])

    def test_denied(self):
        self._status_seq = ["pending", "denied"]
        self.assertFalse(approvals.await_step_up(_decision(), session_id="s1"))

    def _end(self, *response):
        d = _decision()
        with mock.patch.object(approvals, "_get_status_ex", return_value=response):
            return approvals.await_step_up(d, session_id="s1"), d

    def test_a_denied_agent_hears_that_a_person_said_no_and_why(self):
        outcome, d = self._end("denied", "full", {"id": "u1", "email": "priya@example.com"}, "Keep the\nlogs")
        self.assertFalse(outcome)
        self.assertIn('A person reviewed this call and denied it. Their reason: "Keep the logs" Do not retry', outcome.message)
        # The adapters repeat decision.reason; it names the rule but not the approver.
        self.assertIn(outcome.message, d.reason)
        self.assertIn("Prod DB write requires approval", d.reason)
        self.assertNotIn("priya", d.reason)

    def test_an_old_console_sends_no_note(self):
        outcome, _ = self._end("denied", "full", None)
        self.assertIn("denied it. Do not retry", outcome.message)

    def test_silence_is_not_reported_as_a_denial(self):
        outcome, d = self._end("expired", "full", None, "")
        self.assertIn("no one answered in time", d.reason)
        self.assertNotIn("denied", d.reason)

    def test_redacted_approval_uses_one_status_response(self):
        from urllib.error import URLError

        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps({
            "status": "approved", "decision_mode": "redacted",
        }).encode()
        # Keep the HTTP reader real so a redundant GET is observable.
        with mock.patch.object(approvals, "_get_status_ex", _REAL_GET_STATUS_EX), \
                mock.patch("urllib.request.urlopen", side_effect=[
                    response, URLError("synthetic transport failure"),
                ]) as get, \
                mock.patch.object(approvals, "_audit_outcome") as audit, \
                mock.patch.object(approvals.time, "sleep"):
            outcome = approvals.await_step_up(_decision(), session_id="s1")

        self.assertTrue(outcome.approved)
        self.assertTrue(outcome.redacted)
        self.assertEqual(outcome.status, "approved")
        self.assertEqual(outcome.approval_id, "appr_1")
        self.assertEqual(get.call_count, 1)
        self.assertEqual(audit.call_args.kwargs["status"], "approved_redacted")

    def test_status_transport_failure_then_redacted_approval(self):
        from urllib.error import URLError

        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps({
            "status": "approved", "decision_mode": "redacted",
        }).encode()
        with mock.patch.object(approvals, "_get_status_ex", _REAL_GET_STATUS_EX), \
                mock.patch("urllib.request.urlopen", side_effect=[
                    URLError("synthetic transport failure"), response,
                ]) as get, \
                mock.patch.object(approvals.time, "sleep"):
            outcome = approvals.await_step_up(_decision())

        self.assertTrue(outcome.approved)
        self.assertTrue(outcome.redacted)
        self.assertEqual(get.call_count, 2)

    def test_redaction_survives_failure_queued_after_approval(self):
        # #667 repro: a failing GET queued behind the redacted approval must
        # never be consumed, so it cannot replace the mode with "full".
        responses = [("approved", "redacted"), (None, "full")]
        calls = []

        def fake_status(ident, approval_id, timeout):
            calls.append(approval_id)
            return responses.pop(0)

        with mock.patch.object(approvals, "_get_status_ex", fake_status), \
                mock.patch.object(approvals.time, "sleep"):
            outcome = approvals.await_step_up(_decision())

        self.assertTrue(outcome.approved)
        self.assertTrue(outcome.redacted)
        self.assertEqual(len(calls), 1)

    def _approve_with_body(self, body):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = json.dumps(body).encode()
        with mock.patch.object(approvals, "_get_status_ex", _REAL_GET_STATUS_EX), \
                mock.patch("urllib.request.urlopen", return_value=response), \
                mock.patch.object(approvals, "_audit_outcome") as audit, \
                mock.patch.object(approvals.time, "sleep"):
            outcome = approvals.await_step_up(_decision())
        return outcome, audit.call_args.kwargs["status"]

    def test_approved_without_mode_fails_closed_to_redacted(self):
        outcome, audited = self._approve_with_body({"status": "approved"})
        self.assertTrue(outcome.approved)
        self.assertTrue(outcome.redacted)
        self.assertEqual(audited, "approved_redacted")

    def test_approved_with_unknown_mode_fails_closed_to_redacted(self):
        outcome, _ = self._approve_with_body({"status": "approved", "decision_mode": "partial"})
        self.assertTrue(outcome.approved)
        self.assertTrue(outcome.redacted)

    def test_explicit_full_approval_is_unredacted(self):
        outcome, audited = self._approve_with_body({"status": "approved", "decisionMode": "FULL"})
        self.assertTrue(outcome.approved)
        self.assertFalse(outcome.redacted)
        self.assertEqual(audited, "approved")

    def test_immediate_approval_without_mode_is_redacted(self):
        self._patch(approvals, "_post_request",
                    lambda ident, body, timeout: {"id": "a", "status": "approved"})
        outcome = approvals.await_step_up(_decision())
        self.assertTrue(outcome.approved)
        self.assertTrue(outcome.redacted)

    def test_status_failure_until_timeout_fails_closed(self):
        with mock.patch.object(approvals, "_get_status_ex", return_value=(None, "full")), \
                mock.patch.object(approvals, "_monotonic", side_effect=[0, 0, 2]), \
                mock.patch.object(approvals.time, "sleep"):
            outcome = approvals.await_step_up(_decision())

        self.assertFalse(outcome.approved)
        self.assertEqual(outcome.status, "timeout")

    def test_expired_is_fail_closed(self):
        self._status_seq = ["expired"]
        self.assertFalse(approvals.await_step_up(_decision()))

    def test_timeout_fails_closed(self):
        self._status_seq = []  # always "pending" → never decided
        self.assertFalse(approvals.await_step_up(_decision()))

    def test_immediate_approved_on_create(self):
        self._patch(approvals, "_post_request",
                    lambda ident, body, timeout: {"id": "a", "status": "approved"})
        self.assertTrue(approvals.await_step_up(_decision()))

    def test_not_enrolled_fails_closed(self):
        self._patch(approvals._identity, "load_identity", lambda: None)
        self.assertFalse(approvals.await_step_up(_decision()))

    def test_post_failure_fails_closed(self):
        self._patch(approvals, "_post_request", lambda ident, body, timeout: None)
        self.assertFalse(approvals.await_step_up(_decision()))


class ApprovalConfig(ApprovalClient):
    """PRISMOR_APPROVALS master switch + the event-loop-safe async variant."""

    def test_disabled_by_env_fails_closed_without_posting(self):
        os.environ["PRISMOR_APPROVALS"] = "0"
        try:
            self.assertFalse(approvals.await_step_up(_decision(), session_id="s1"))
            self.assertEqual(self._posts, [])  # never reached the control plane
        finally:
            os.environ.pop("PRISMOR_APPROVALS", None)

    def test_enabled_accepts_common_truthy_spellings(self):
        for val in ("1", "true", "on", "yes", ""):
            os.environ["PRISMOR_APPROVALS"] = val
            self.assertTrue(approvals.enabled(), val)
        for val in ("0", "false", "off", "no"):
            os.environ["PRISMOR_APPROVALS"] = val
            self.assertFalse(approvals.enabled(), val)
        os.environ.pop("PRISMOR_APPROVALS", None)

    def test_async_variant_approves_off_the_event_loop(self):
        import asyncio

        self._status_seq = ["pending", "approved"]
        loop_blocked = {"max_gap": 0.0}

        async def heartbeat():
            # If await_step_up ran ON the loop, this coroutine would starve for
            # the full poll duration; a healthy loop keeps ticking every ~1ms.
            import time as _t
            last = _t.monotonic()
            while True:
                await asyncio.sleep(0.001)
                now = _t.monotonic()
                loop_blocked["max_gap"] = max(loop_blocked["max_gap"], now - last)
                last = now

        async def main():
            hb = asyncio.ensure_future(heartbeat())
            ok = await approvals.await_step_up_async(_decision(), session_id="s1", agent="crewai")
            hb.cancel()
            return ok

        self.assertTrue(asyncio.run(main()))
        self.assertLess(loop_blocked["max_gap"], 0.5)

    def test_async_variant_not_step_up_short_circuits(self):
        import asyncio
        self.assertFalse(asyncio.run(approvals.await_step_up_async(_decision(action="block"))))

    def test_async_variant_disabled_short_circuits(self):
        import asyncio
        os.environ["PRISMOR_APPROVALS"] = "off"
        try:
            self.assertFalse(asyncio.run(approvals.await_step_up_async(_decision())))
            self.assertEqual(self._posts, [])
        finally:
            os.environ.pop("PRISMOR_APPROVALS", None)


class FingerprintBinding(ApprovalClient):
    """#1094: one approval must answer only the call it was raised for."""

    def _fp(self, tool="refund_order", rule_id="org-tool-step-up", kwargs=None, subject=None, ts=0, **extra):
        from prismor.runtime.agents import make_agent_tool_step_up_finding
        from prismor.runtime.inference_hook import _enqueue
        meta = {"tool_name": tool, "kwargs": kwargs or {"id": 1}, **extra}
        if subject:
            meta["subject"] = subject
        event = {"type": "mcp", "command": tool, "ts": ts, "metadata": meta}
        with mock.patch.object(approvals, "_audit_outcome"):
            _enqueue(make_agent_tool_step_up_finding("h", tool, "s1", rule_id=rule_id), session_id="s1", event=event)
        return self._posts[-1]["fingerprint"]

    def test_real_finding_without_event_names_the_tool(self):
        from prismor.runtime.agents import make_agent_tool_step_up_finding
        from prismor.runtime.inference_hook import _enqueue
        with mock.patch.object(approvals, "_audit_outcome"):
            for tool in ("refund_order", "delete_account"):
                _enqueue(make_agent_tool_step_up_finding("h", tool, "s1"), session_id="s1")
        self.assertEqual([p["tool"] for p in self._posts], ["refund_order", "delete_account"])
        self.assertNotEqual(self._posts[0]["fingerprint"], self._posts[1]["fingerprint"])

    def test_distinct_calls_get_distinct_fingerprints(self):
        base = self._fp()
        self.assertNotEqual(self._fp(tool="delete_account"), base)
        self.assertNotEqual(self._fp(kwargs={"id": 2}), base)               # args only in metadata.kwargs
        self.assertNotEqual(self._fp(rule_id="other-rule"), base)
        self.assertNotEqual(self._fp(subject={"source": "x", "user_id": "bob"}), base)

    def test_exact_retry_coalesces(self):
        base = self._fp()
        self.assertEqual(self._fp(ts=99, raw={"tool_use_id": "t2"}), base)

    def test_decision_call_key_wins_over_event(self):
        d = _decision()
        d.call_key = "k1"
        approvals.enqueue_step_up(d.blocking, decision=d, session_id="s1")
        approvals.enqueue_step_up(d.blocking, decision=types.SimpleNamespace(call_key="k2"), session_id="s1")
        self.assertNotEqual(self._posts[0]["fingerprint"], self._posts[1]["fingerprint"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
