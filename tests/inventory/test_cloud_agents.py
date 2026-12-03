"""Cloud-hosted agents: AWS Bedrock / AgentCore (CLI) and Entra agent identities (Graph)."""
from __future__ import annotations

import base64
import json
from datetime import datetime, timezone
from types import SimpleNamespace

from prismor.runtime.inventory import runner
from prismor.runtime.inventory.context import HttpResult, ScanContext


def _ctx(tmp_path, settings=None, **kw) -> ScanContext:
    base = dict(os_name="linux", workspace=tmp_path, org_salt="s", hostname="h", machine_id="m",
                now=datetime(2026, 12, 2, tzinfo=timezone.utc), settings=settings or {})
    base.update(kw)
    return ScanContext(**base)


def _cli(responses, calls=None):
    """Fake `aws`: responses maps (service, operation) -> dict, or an int exit code / (code, stderr)."""
    def run(argv, *, timeout=30, cwd=None):
        if calls is not None:
            calls.append(list(argv))
        got = responses.get((argv[1], argv[2]), {} if argv[2] == "list-harnesses" else None)
        if isinstance(got, dict):
            return SimpleNamespace(returncode=0, stdout=json.dumps(got).encode(), stderr=b"")
        code, err = got if isinstance(got, tuple) else (got or 255, b"")
        return SimpleNamespace(returncode=code, stdout=b"", stderr=err)
    return run


AWS = {"cloud": {"aws": {"regions": ["us-east-1"]}}}


def test_aws_lists_bedrock_agents_and_agentcore_runtimes(tmp_path):
    calls = []
    run = _cli({
        ("sts", "get-caller-identity"): {"Account": "123456789012"},
        ("bedrock-agent", "list-agents"): {"agentSummaries": [
            {"agentId": "A1", "agentName": "support-bot", "agentStatus": "PREPARED",
             "guardrailConfiguration": {"guardrailIdentifier": "g"}},
            {"agentId": "A2", "agentName": "ops-bot", "agentStatus": "PREPARED"}]},
        ("bedrock-agentcore-control", "list-agent-runtimes"): {"agentRuntimes": [
            {"agentRuntimeId": "R1", "agentRuntimeName": "coder", "status": "READY",
             "agentRuntimeArn": "arn:aws:bedrock-agentcore:us-east-1:1:runtime/R1", "agentRuntimeVersion": "3"}]},
    }, calls)
    rows = [r for r in runner.run(["aws"], _ctx(tmp_path, AWS, run=run)) if r.kind == "cloud_agent"]
    by = {r.name: r for r in rows}
    assert set(by) == {"support-bot", "ops-bot", "coder"}
    assert by["ops-bot"].attributes["no_guardrail"] is True
    assert [s["id"] for s in by["ops-bot"].risk.signals] == ["NO_GUARDRAIL"]
    assert by["support-bot"].risk.signals == []
    assert by["coder"].version == "3" and by["coder"].location.account == "123456789012"
    assert not by["coder"].governance.coverable
    assert all("--region" not in c or "us-east-1" in c for c in calls)


def test_aws_does_nothing_without_configuration(tmp_path):
    calls = []
    rows = list(runner.run(["aws"], _ctx(tmp_path, {}, run=_cli({}, calls))))
    assert calls == []                                  # no credentialed call without opt-in
    assert [r.attributes["error_code"] for r in rows] == ["not_configured"]


def test_aws_failures_become_one_diagnostic_each_and_never_carry_stderr(tmp_path):
    run = _cli({
        ("sts", "get-caller-identity"): 255,
        ("bedrock-agent", "list-agents"): (254, b"AccessDeniedException: arn:aws:iam::1:user/bob SECRETDETAIL"),
        ("bedrock-agentcore-control", "list-agent-runtimes"): (255, b"timeout"),
    })
    rows = list(runner.run(["aws"], _ctx(tmp_path, AWS, run=run)))
    diags = [r for r in rows if r.kind == "diagnostic"]
    assert [d.attributes["error_code"] for d in diags] == ["auth", "unavailable"]
    assert "SECRETDETAIL" not in json.dumps([r.to_dict() for r in rows])


def test_aws_login_problems_are_auth_and_name_the_permission(tmp_path):
    """Messages as AWS CLI 2.31 printed them."""
    for err in (b"An error occurred (AccessDeniedException) when calling the ListAgents operation: not authorized",
                b"An error occurred (InvalidClientTokenId): The security token included in the request is invalid.",
                b"Enter MFA code for arn:aws:iam::111111111111:mfa/x: \n",
                b"The config profile (nope) could not be found"):
        run = _cli({("sts", "get-caller-identity"): 255, ("bedrock-agent", "list-agents"): (255, err),
                    ("bedrock-agentcore-control", "list-agent-runtimes"): (255, err)})
        rows = list(runner.run(["aws"], _ctx(tmp_path, {"cloud": {"aws": {"regions": ["eu-west-1"]}}}, run=run)))
        assert [r.attributes["error_code"] for r in rows] == ["auth", "auth"], err
        assert "bedrock:ListAgents" in rows[0].attributes["hint"]
        assert "bedrock-agentcore:ListAgentRuntimes" in rows[1].attributes["hint"]


def test_aws_lists_agentcore_harnesses(tmp_path):
    """Fields from the ListHarnesses API reference (HarnessSummary)."""
    run = _cli({("sts", "get-caller-identity"): {"Account": "123456789012"},
                ("bedrock-agent", "list-agents"): {"agentSummaries": []},
                ("bedrock-agentcore-control", "list-agent-runtimes"): {"agentRuntimes": []},
                ("bedrock-agentcore-control", "list-harnesses"): {"harnesses": [
                    {"harnessId": "H1", "harnessName": "triage", "harnessVersion": "2", "status": "READY",
                     "arn": "arn:aws:bedrock-agentcore:eu-west-1:123456789012:harness/H1"}]}})
    (row,) = runner.run(["aws"], _ctx(tmp_path, {"cloud": {"aws": {"regions": ["eu-west-1"]}}}, run=run))
    assert (row.kind, row.product, row.name, row.version) == ("cloud_agent", "agentcore-harness", "triage", "2")
    assert row.attributes["status"] == "READY" and row.attributes["arn"].endswith("harness/H1")
    assert "no_guardrail" not in row.attributes and row.risk.signals == []


def test_an_old_aws_cli_is_reported_once_and_the_rest_still_runs(tmp_path):
    calls = []
    run = _cli({("sts", "get-caller-identity"): {"Account": "1"},
                ("bedrock-agent", "list-agents"): {"agentSummaries": [{"agentId": "A", "agentName": "a"}]},
                ("bedrock-agentcore-control", "list-agent-runtimes"): {"agentRuntimes": []},
                ("bedrock-agentcore-control", "list-harnesses"):
                    (252, b"aws: error: argument operation: Invalid choice, valid choices are: list-agent-runtimes")},
               calls)
    settings = {"cloud": {"aws": {"regions": ["eu-west-1", "us-west-2"]}}}
    rows = list(runner.run(["aws"], _ctx(tmp_path, settings, run=run)))
    diags = [r for r in rows if r.kind == "diagnostic"]
    assert [d.attributes["error_code"] for d in diags] == ["unsupported"]
    assert sum(c[2] == "list-harnesses" for c in calls) == 1
    assert len([r for r in rows if r.kind == "cloud_agent"]) == 2   # one per region


def test_aws_dry_run_makes_no_call(tmp_path):
    calls = []
    list(runner.run(["aws"], _ctx(tmp_path, AWS, run=_cli({}, calls), dry_run=True)))
    assert calls == []


def _token(tid="tenant-1"):
    body = base64.urlsafe_b64encode(json.dumps({"tid": tid}).encode()).rstrip(b"=").decode()
    return f"h.{body}.s"


def _http(pages, seen=None):
    def http(method, url, *, headers=None, body=None, timeout=30):
        if seen is not None:
            seen.append((url, dict(headers or {})))
        status, payload = pages.pop(0)
        return HttpResult(status, {}, json.dumps(payload).encode())
    return http


ENTRA = {"cloud": {"entra": {"token_env": "PRISMOR_TEST_ENTRA"}}}


def test_entra_pages_through_graph_and_labels_the_tenant(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_TEST_ENTRA", _token())
    seen = []
    http = _http([
        (200, {"value": [{"id": "1", "displayName": "Sales agent", "agentIdentityBlueprintId": "b1",
                          "accountEnabled": True}],
               "@odata.nextLink": "https://graph.microsoft.com/beta/next"}),
        (200, {"value": [{"id": "2", "displayName": "HR agent"}],
               "@odata.nextLink": "https://evil.example/steal"}),   # foreign host: never followed
    ], seen)
    rows = [r for r in runner.run(["entra"], _ctx(tmp_path, ENTRA, http=http)) if r.kind == "agent_identity"]
    assert [r.name for r in rows] == ["Sales agent", "HR agent"]
    assert rows[0].location.tenant_id == "tenant-1" and rows[0].attributes["blueprint_id"] == "b1"
    assert len(seen) == 2 and all("graph.microsoft.com" in u for u, _ in seen)
    assert seen[0][0] == "https://graph.microsoft.com/v1.0/servicePrincipals/microsoft.graph.agentIdentity?$top=100"


def test_entra_refusal_and_missing_token_are_auth_diagnostics(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_TEST_ENTRA", _token())
    rows = list(runner.run(["entra"], _ctx(tmp_path, ENTRA, http=_http([(403, {})]))))
    assert [r.attributes["error_code"] for r in rows] == ["auth"]
    monkeypatch.delenv("PRISMOR_TEST_ENTRA")
    rows = list(runner.run(["entra"], _ctx(tmp_path, ENTRA, http=_http([]))))
    assert [r.attributes["error_code"] for r in rows] == ["auth"]
    assert [r.attributes["error_code"] for r in runner.run(["entra"], _ctx(tmp_path, {}))] == ["not_configured"]


def test_a_cut_off_list_says_so(tmp_path, monkeypatch):
    from prismor.runtime.inventory.collectors import cloud_aws, cloud_entra
    codes = lambda rows: [r.attributes["error_code"] for r in rows if r.kind == "diagnostic"]

    monkeypatch.setattr(cloud_aws, "_MAX_ITEMS", 1)
    agents = [{"agentId": str(i), "agentName": f"a{i}"} for i in range(2)]
    run = _cli({("sts", "get-caller-identity"): {}, ("bedrock-agent", "list-agents"): {"agentSummaries": agents},
                ("bedrock-agentcore-control", "list-agent-runtimes"): {"agentRuntimes": []}})
    rows = list(runner.run(["aws"], _ctx(tmp_path, {"cloud": {"aws": {"regions": ["eu-west-1"]}}}, run=run)))
    assert codes(rows) == ["truncated"] and len(rows) == 2

    monkeypatch.setenv("PRISMOR_TEST_ENTRA", _token())
    monkeypatch.setattr(cloud_entra, "_MAX_PAGES", 1)
    page = {"value": [{"id": "1"}], "@odata.nextLink": "https://graph.microsoft.com/beta/next"}
    assert codes(runner.run(["entra"], _ctx(tmp_path, ENTRA, http=_http([(200, page)])))) == ["truncated"]
    last = {"value": [{"id": "1"}]}
    assert codes(runner.run(["entra"], _ctx(tmp_path, ENTRA, http=_http([(200, last)])))) == []


def test_cloud_surfaces_are_opt_in_and_not_part_of_endpoint():
    assert not {"cloud.aws", "identity.entra"} & set(runner.SURFACES["endpoint"])
    assert runner.SURFACES["cloud"] == ["cloud.aws", "identity.entra", "lowcode.m365"]
