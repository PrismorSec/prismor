"""The feed publisher Worker (deploy/assets/src/worker.js) must classify, merge
and sign exactly as the Python pipeline does, or clients reject what it publishes."""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKER = ROOT / "deploy" / "assets" / "src"
sys.path.insert(0, str(ROOT / "pipeline"))

node = shutil.which("node")
pytestmark = pytest.mark.skipif(not node, reason="node is not installed")

VULNS = [
    {"cve": {"id": "CVE-2026-0001", "published": "2026-01-02T03:04:05.000",
             "descriptions": [{"lang": "es", "value": "no"},
                              {"lang": "en", "value": "LangChain before 0.3.1 allows remote code execution via a crafted prompt."}],
             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
             "weaknesses": [{"description": [{"lang": "en", "value": "CWE-94"}]}],
             "configurations": [{"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:langchain:langchain:*"},
                                                         {"criteria": "cpe:2.3:a:langchain:langchain:*"}]}]}],
             "references": [{"url": "https://example.com/a"}, {"url": "https://example.com/a"}, {}]}},
    {"cve": {"id": "CVE-2026-0002", "published": "2026-02-02T00:00:00.000",
             "descriptions": [{"lang": "en", "value": "An issue in Flowise. It lets a user read files, through path traversal in the upload handler, which is long enough to need a fallback title for the component."}],
             "metrics": {"cvssMetricV2": [{"cvssData": {"baseScore": 5.0}}]},
             "weaknesses": [{"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]}]}},
    {"cve": {"id": "CVE-2026-0003", "published": "2026-03-02T00:00:00.000",
             "descriptions": [{"lang": "en", "value": "Improper handling of a hard-coded credential leads to privilege escalation."}]}},
    {"cve": {"id": "CVE-2026-0004", "published": "2026-04-02T00:00:00.000",
             "descriptions": [{"lang": "en", "value": "x" * 140}],
             "metrics": {"cvssMetricV30": [{"cvssData": {"baseScore": 0}}]}}},
    {"cve": {"id": "CVE-2026-0005", "published": "2026-05-02T00:00:00.000"}},
]

SCRIPT = """
import { processVulnerability, merge, sign } from "./worker.js";
let input = ""; for await (const chunk of process.stdin) input += chunk;
const { vulns, feed, key } = JSON.parse(input);
const threats = vulns.map(processVulnerability);
const text = JSON.stringify(merge(feed, threats), null, 2);
console.log(JSON.stringify({ threats, text, sig: await sign(text, key) }));
"""


def run_worker(tmp_path, feed, key_pem):
    for name in ("worker.js", "rules.json"):
        shutil.copy(WORKER / name, tmp_path / name)
    (tmp_path / "run.mjs").write_text(SCRIPT)
    out = subprocess.run([node, "run.mjs"], cwd=tmp_path, capture_output=True, text=True, timeout=60,
                         input=json.dumps({"vulns": VULNS, "feed": feed, "key": key_pem}))
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_rules_match_the_python_pipeline():
    import fetch_nvd_intel as p
    schema = json.loads((ROOT / "pipeline/schemas/threat-object.schema.json").read_text())
    rules = json.loads((WORKER / "rules.json").read_text())
    assert rules == {
        "keywords": p.KEYWORDS,
        "cweTypes": p.CWE_TYPE_MAP,
        "descriptionTypes": [list(pair) for pair in p.DESCRIPTION_TYPE_PATTERNS],
        "actions": p.TYPE_ACTION_MAP,
        "types": schema["properties"]["advisories"]["items"]["properties"]["type"]["enum"],
    }, "deploy/assets/src/rules.json is out of date with pipeline/fetch_nvd_intel.py"


def test_worker_output_matches_the_pipeline_and_verifies(tmp_path):
    pytest.importorskip("cryptography")
    import fetch_nvd_intel as p
    import jsonschema
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from prismor.runtime.feed_signature import verify_bytes

    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption()).decode()
    pub = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    old = dict(p.process_vulnerability(VULNS[0]), title="stale title")
    kept = dict(old, id="CVE-2020-9999")
    out = run_worker(tmp_path, {"version": "1.1.0", "updated": "2026-10-22T00:00:00Z",
                                "description": "d", "advisories": [kept, old]}, pem)

    expected = [p.process_vulnerability(v) for v in VULNS]
    for got, want in zip(out["threats"], expected):
        got["affected"].sort(), want["affected"].sort()
        if want["id"] == "CVE-2026-0005":  # no publish date: both sides use "now"
            got.pop("published"), want.pop("published")
        assert got == want

    feed = json.loads(out["text"])
    jsonschema.validate(feed, json.loads((ROOT / "pipeline/schemas/threat-object.schema.json").read_text()))
    assert [a["id"] for a in feed["advisories"]][:2] == ["CVE-2020-9999", "CVE-2026-0001"]
    assert feed["advisories"][1]["title"] != "stale title"
    assert len(feed["advisories"]) == 6
    assert feed["updated"] > "2026-10-22T00:00:00Z"

    assert verify_bytes(out["text"].encode(), out["sig"].encode(), pub).ok
    assert not verify_bytes(out["text"].encode() + b" ", out["sig"].encode(), pub).ok
