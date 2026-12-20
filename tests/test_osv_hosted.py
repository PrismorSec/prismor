"""OSV lookups try Prismor's hosted cache first and fall back to api.osv.dev."""
from supplychain.scoring import osv_lookup


def reset(monkeypatch):
    monkeypatch.setattr(osv_lookup, "_hosted_down", False)


def test_hosted_answers_first_and_osv_is_not_called(monkeypatch):
    reset(monkeypatch)
    seen = []
    monkeypatch.setattr(osv_lookup, "_post_raw", lambda url, timeout, body: seen.append((url, timeout)) or {})
    assert osv_lookup._post_json(osv_lookup.OSV_QUERY_URL, {"package": {}}) == {}  # {} is a clean answer
    assert seen == [("https://assets.prismor.dev/osv/v1/query", 2)]


def test_failed_hosted_falls_back_once_then_stays_on_osv(monkeypatch):
    reset(monkeypatch)
    seen = []
    def fake(url, timeout, body):
        seen.append(url)
        return None if "assets.prismor.dev" in url else {"vulns": []}
    monkeypatch.setattr(osv_lookup, "_post_raw", fake)
    assert osv_lookup._post_json(osv_lookup.OSV_QUERY_URL, {}) == {"vulns": []}
    assert osv_lookup._post_json(osv_lookup.OSV_QUERY_URL, {}) == {"vulns": []}
    assert seen == ["https://assets.prismor.dev/osv/v1/query", "https://api.osv.dev/v1/query", "https://api.osv.dev/v1/query"]


def test_get_goes_through_the_same_path(monkeypatch):
    reset(monkeypatch)
    seen = []
    monkeypatch.setattr(osv_lookup, "_get_raw", lambda url, timeout: seen.append(url) or {"id": "GHSA-x"})
    assert osv_lookup._get_json(osv_lookup.OSV_VULN_URL_TEMPLATE.format(id="GHSA-x"))["id"] == "GHSA-x"
    assert seen == ["https://assets.prismor.dev/osv/v1/vulns/GHSA-x"]
