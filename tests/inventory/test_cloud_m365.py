"""The Microsoft 365 agent catalog collector. Records follow Microsoft's reference example."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from prismor.runtime.inventory import runner
from prismor.runtime.inventory.collectors import cloud_entra, cloud_m365
from prismor.runtime.inventory.context import HttpResult, ScanContext

TOKEN = "not-a-real-token"
PACKAGE = {
    "id": "P_8ebf26a5-2b7d-4cae-d356-7a9b1c3d4e55",
    "displayName": "Fabrikam Document Uploader",
    "type": "external",
    "isBlocked": False,
    "supportedHosts": ["outlook", "word"],
    "lastModifiedDateTime": "2023-11-20T19:02:02.241Z",
    "publisher": "Fabrikam, Inc.",
    "availableTo": "all",
    "deployedTo": "none",
    "elementTypes": ["declarativeAgent"],
    "platform": "web",
    "version": "1.0.0",
    "appId": "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb",
    "agentIdentityId": "11111111-2222-3333-4444-555555555555",
}


@pytest.fixture()
def scan(tmp_path, monkeypatch):
    monkeypatch.setenv("GRAPH_TOKEN", TOKEN)

    def run(answers, surface="m365", settings=None, **kw):
        calls = []

        def http(method, url, *, headers=None, body=None, timeout=30):
            calls.append((method, url, headers))
            status, payload = answers(url) if callable(answers) else answers[len(calls) - 1]
            return HttpResult(status, {}, json.dumps(payload).encode())

        section = {"token_env": "GRAPH_TOKEN", "tenant_id": "tenant-1"}
        cloud = {"m365": section, "entra": section} if settings is None else settings
        ctx = ScanContext(os_name="linux", workspace=tmp_path, http=http, hostname="h", machine_id="m",
                          now=datetime(2026, 12, 2, tzinfo=timezone.utc), settings={"cloud": cloud}, **kw)
        return runner.run([surface], ctx), calls

    return run


def _code(records):
    (record,) = records
    assert record.kind == "diagnostic"
    assert TOKEN not in json.dumps(record.to_dict())
    return record.attributes["error_code"]


def test_reads_every_page_and_sends_the_token_only_in_the_header(scan):
    second = cloud_m365._FIRST + "?$skiptoken=opaque"
    built_here = {**PACKAGE, "id": "T_2", "type": "custom", "publisher": "Some Person",
                  "owners": [{"displayName": "Some Person"}]}
    records, calls = scan([
        (200, {"value": [PACKAGE], "@odata.nextLink": second}),
        (200, {"value": [built_here]}),
    ])
    assert [c[1] for c in calls] == [cloud_m365._FIRST, second]
    assert all(c[0] == "GET" and c[2]["Authorization"] == f"Bearer {TOKEN}" for c in calls)
    store, custom = records
    assert store.kind == "lowcode_agent" and store.vendor == "Fabrikam, Inc."
    assert store.name == "Fabrikam Document Uploader"
    assert store.location.tenant_id == "tenant-1"
    assert store.attributes["element_types"] == ["declarativeAgent"]
    assert "Some Person" not in json.dumps(custom.to_dict())


@pytest.mark.parametrize("status,code", [(401, "auth"), (403, "auth"), (429, "unavailable"), (500, "unavailable")])
def test_a_refusal_is_one_diagnostic(scan, status, code):
    records, _ = scan([(status, {"error": {"message": TOKEN}})])
    assert _code(records) == code


def test_an_unexpected_body_is_malformed(scan):
    records, _ = scan([(200, ["not", "an", "object"])])
    assert _code(records) == "malformed"


@pytest.mark.parametrize("link", ["https://evil.example/next", "http://graph.microsoft.com/next"])
def test_the_token_never_follows_a_link_off_graph(scan, link):
    records, calls = scan([(200, {"value": [], "@odata.nextLink": link})])
    assert len(calls) == 1
    assert _code(records) == "truncated"


def test_an_endless_list_stops_and_says_so(scan):
    records, calls = scan(lambda url: (200, {"value": [], "@odata.nextLink": cloud_m365._FIRST}))
    assert len(calls) == cloud_m365._MAX_PAGES
    assert _code(records) == "truncated"


def test_nothing_is_called_until_configured(scan, monkeypatch):
    assert _code(scan([], settings={})[0]) == "not_configured"
    assert _code(scan([], dry_run=True)[0]) == "dry_run"
    monkeypatch.delenv("GRAPH_TOKEN")
    assert _code(scan([])[0]) == "auth"
    assert cloud_m365.SURFACE in runner.SURFACES["cloud"]
    assert cloud_m365.SURFACE not in runner.SURFACES["endpoint"]


def test_an_agent_is_linked_to_its_entra_identity(scan):
    def answer(url):
        if url == cloud_entra._FIRST:
            return 200, {"value": [{"id": PACKAGE["agentIdentityId"], "displayName": "identity"}]}
        return 200, {"value": [PACKAGE]}

    records, _ = scan(answer, surface="cloud")
    agent = next(r for r in records if r.kind == "lowcode_agent")
    assert [link["kind"] for link in agent.related] == ["agent_identity"]
