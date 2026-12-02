"""Real AgentCore list responses (2026-12-02, AWS CLI 2.43.1), with the ids and names replaced."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

from prismor.runtime.inventory import runner
from prismor.runtime.inventory.context import ScanContext

REGION = "eu-west-1"
ARN = f"arn:aws:bedrock-agentcore:{REGION}:123456789012"
HARNESS = {
    "harnessId": "demo_agent-AAAAAAAAAA",
    "harnessName": "demo_agent",
    "arn": f"{ARN}:harness/demo_agent-AAAAAAAAAA",
    "status": "READY",
    "createdAt": "2026-12-02T16:26:31.440820+00:00",
    "updatedAt": "2026-12-02T16:26:31.440820+00:00",
    "harnessVersion": "1",
}


def _runtime(name):
    return {
        "agentRuntimeArn": f"{ARN}:runtime/{name}-BBBBBBBBBB",
        "agentRuntimeId": f"{name}-BBBBBBBBBB",
        "agentRuntimeVersion": "1",
        "agentRuntimeName": name,
        "lastUpdatedAt": "2026-12-02T16:26:32.032075+00:00",
        "status": "READY",
    }


def _scan(tmp_path, harnesses, runtimes):
    answers = {
        "get-caller-identity": {"Account": "123456789012"},
        "list-agents": {"agentSummaries": []},
        "list-agent-runtimes": {"agentRuntimes": runtimes},
        "list-harnesses": {"harnesses": harnesses},
    }

    def run(argv, **_):
        body = next(v for k, v in answers.items() if k in argv)
        return SimpleNamespace(returncode=0, stdout=json.dumps(body).encode(), stderr=b"")

    ctx = ScanContext(os_name="linux", workspace=tmp_path, run=run, hostname="h", machine_id="m",
                      now=datetime(2026, 12, 2, tzinfo=timezone.utc),
                      settings={"cloud": {"aws": {"regions": [REGION]}}})
    return sorted((r.product, r.name) for r in runner.run(["aws"], ctx))


def test_a_harness_and_the_runtime_aws_creates_for_it_are_one_agent(tmp_path):
    runtimes = [_runtime("harness_demo_agent"), _runtime("my_own_runtime")]
    assert _scan(tmp_path, [HARNESS], runtimes) == [
        ("agentcore-harness", "demo_agent"), ("agentcore-runtime", "my_own_runtime")]


def test_the_runtime_still_counts_when_its_harness_was_not_listed(tmp_path):
    assert _scan(tmp_path, [], [_runtime("harness_demo_agent")]) == [
        ("agentcore-runtime", "harness_demo_agent")]
