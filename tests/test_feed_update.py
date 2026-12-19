"""The daily advisory feed refresh: download, verify, store, prefer.

A downloaded feed is used only when its signature verifies against the bundled
key and it is newer than the bundled feed. Nothing is fetched when offline or
opted out, and the background refresh starts at most once in 24 hours.
"""
from __future__ import annotations

import base64
import json
import os
import time

import pytest

pytest.importorskip("cryptography")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

from prismor.runtime import feed as feed_mod  # noqa: E402
from prismor.runtime import feed_signature as fs  # noqa: E402
from prismor.runtime import feed_update as fu  # noqa: E402

URL = "https://feed.test/immunity-feed.json"
BUNDLED = "2026-10-22T00:00:00Z"
NEWER = "2026-12-18T06:00:00.123456Z"
OLDER = "2026-09-01T00:00:00Z"


def _feed_bytes(updated, ids=("T-1",)):
    return json.dumps({"version": "9.9.9", "updated": updated, "advisories": [
        {"id": i, "type": "dependency_vulnerability", "severity": "high"} for i in ids]}, indent=2).encode()


def _sig(key, data):
    return base64.b64encode(key.sign(data)) + b"\n"


@pytest.fixture
def env(tmp_path, monkeypatch):
    """A Prismor home with a signed bundled feed, and a server that signs with the same key."""
    key = Ed25519PrivateKey.generate()
    (tmp_path / "keys").mkdir()
    (tmp_path / "keys" / "public.pub").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    (tmp_path / "advisories").mkdir()
    bundled = _feed_bytes(BUNDLED)
    (tmp_path / "advisories" / "immunity-feed.json").write_bytes(bundled)
    (tmp_path / "advisories" / "immunity-feed.json.sig").write_bytes(_sig(key, bundled))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    for var in ("PRISMOR_FEED_ALLOW_UNSIGNED", "PRISMOR_FEED_URL", *fu._OFF_VARS):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setattr(feed_mod, "_WARNED", set())
    monkeypatch.setattr(fs, "_MEMO", {})

    class Env:
        home = tmp_path
        cache = tmp_path / "cache" / "feed" / "immunity-feed.json"
        calls = []

        def serve(self, updated, ids=("T-1", "T-2"), signer=key):
            data = _feed_bytes(updated, ids)
            files = {URL: data, URL + ".sig": _sig(signer, data)}

            def fetch(url):
                self.calls.append(url)
                return files[url]
            return fetch

    e = Env()
    e.calls = []
    return e


# ── download ────────────────────────────────────────────────────────────

def test_verified_download_is_stored_and_preferred(env):
    result = fu.update(URL, fetch=env.serve(NEWER))
    assert result["status"] == "updated" and result["updated"] == NEWER
    assert env.calls == [URL, URL + ".sig"]
    assert env.cache.exists() and env.cache.with_name(env.cache.name + ".sig").exists()
    assert not [p for p in env.cache.parent.iterdir() if p.name.startswith(".incoming-")]

    feed = feed_mod.load_feed()
    assert feed["_source"] == "downloaded" and feed["updated"] == NEWER
    assert feed["_signature"]["status"] == fs.VERIFIED and feed["_signature"]["trusted"]
    assert [a["id"] for a in feed["advisories"]] == ["T-1", "T-2"]


def test_bad_signature_is_refused(env):
    result = fu.update(URL, fetch=env.serve(NEWER, signer=Ed25519PrivateKey.generate()))
    assert result["status"] == "refused" and "signature" in result["detail"]
    assert not env.cache.exists()
    assert feed_mod.load_feed()["_source"] == "bundled"


def test_garbled_signature_is_refused(env):
    fetch = env.serve(NEWER)
    result = fu.update(URL, fetch=lambda url: b"not base64!" if url.endswith(".sig") else fetch(url))
    assert result["status"] == "refused"
    assert not env.cache.exists()


def test_feed_older_than_bundled_is_refused(env):
    result = fu.update(URL, fetch=env.serve(OLDER))
    assert result["status"] == "refused" and "older" in result["detail"]
    assert not env.cache.exists()


def test_feed_older_than_the_downloaded_one_is_refused(env):
    assert fu.update(URL, fetch=env.serve(NEWER))["status"] == "updated"
    held = env.cache.read_bytes()
    # Newer than the bundled feed, older than the one held: a replayed old download.
    result = fu.update(URL, fetch=env.serve("2026-11-15T00:00:00Z", ids=("OLD",)))
    assert result["status"] == "refused" and "older" in result["detail"]
    assert env.cache.read_bytes() == held


def test_same_feed_again_is_current(env):
    assert fu.update(URL, fetch=env.serve(NEWER))["status"] == "updated"
    before = env.cache.stat().st_mtime_ns
    assert fu.update(URL, fetch=env.serve(NEWER))["status"] == "current"
    assert env.cache.stat().st_mtime_ns == before


def test_feed_without_updated_is_refused(env):
    assert fu.update(URL, fetch=env.serve(None))["status"] == "refused"
    assert not env.cache.exists()


def test_download_failure_keeps_the_feed_and_retries_in_an_hour(env):
    def down(url):
        raise OSError("no route to host")

    result = fu.update(URL, fetch=down)
    assert result["status"] == "error" and "no route" in result["detail"]
    assert feed_mod.load_feed()["_source"] == "bundled"
    now = time.time()
    assert not fu.refresh_due(now)
    assert fu.refresh_due(now + fu.RETRY_AFTER_FAILURE_SECONDS + 5)


def test_plain_http_url_is_refused():
    with pytest.raises(ValueError):
        fu._http_get("http://feed.test/immunity-feed.json")


# ── offline and opt-out ─────────────────────────────────────────────────

@pytest.mark.parametrize("var", ["PRISMOR_NO_FEED_UPDATE", "PRISMOR_PRICING_OFFLINE"])
def test_offline_or_opted_out_does_nothing(env, monkeypatch, var):
    monkeypatch.setenv(var, "1")
    result = fu.update(URL, fetch=env.serve(NEWER))
    assert result == {"status": "skipped", "detail": f"{var} is set"}
    spawned = []
    assert fu.refresh_in_background(spawn=lambda: spawned.append(1)) is False
    assert env.calls == [] and spawned == []
    assert not env.cache.parent.exists()


# ── 24 hour throttle ────────────────────────────────────────────────────

def test_background_refresh_starts_once_in_24_hours(env):
    spawned = []
    spawn = lambda: spawned.append(1)  # noqa: E731
    assert fu.refresh_in_background(spawn=spawn) is True
    assert fu.refresh_in_background(spawn=spawn) is False
    assert fu.refresh_in_background(spawn=spawn) is False
    assert spawned == [1]

    almost = time.time() - (fu.REFRESH_INTERVAL_SECONDS - 60)
    os.utime(fu._stamp(), (almost, almost))
    assert fu.refresh_in_background(spawn=spawn) is False

    day_ago = time.time() - fu.REFRESH_INTERVAL_SECONDS - 1
    os.utime(fu._stamp(), (day_ago, day_ago))
    assert fu.refresh_in_background(spawn=spawn) is True
    assert spawned == [1, 1]


def test_explicit_update_counts_as_the_daily_attempt(env):
    assert fu.update(URL, fetch=env.serve(NEWER))["status"] == "updated"
    assert fu.refresh_in_background(spawn=lambda: pytest.fail("spawned")) is False


def test_spawn_failure_never_raises(env):
    def boom():
        raise OSError("fork failed")
    assert fu.refresh_in_background(spawn=boom) is False


# ── load_feed fallback ──────────────────────────────────────────────────

def test_tampered_download_falls_back_to_bundled(env):
    fu.update(URL, fetch=env.serve(NEWER))
    data = json.loads(env.cache.read_text())
    data["advisories"] = []
    env.cache.write_text(json.dumps(data, indent=2))
    feed = feed_mod.load_feed()
    assert feed["_source"] == "bundled" and feed["updated"] == BUNDLED
    assert feed["_signature"]["status"] == fs.VERIFIED


def test_download_without_signature_falls_back_to_bundled(env, monkeypatch):
    fu.update(URL, fetch=env.serve(NEWER))
    env.cache.with_name(env.cache.name + ".sig").unlink()
    monkeypatch.setenv("PRISMOR_FEED_ALLOW_UNSIGNED", "1")  # covers the bundled feed only
    assert feed_mod.load_feed()["_source"] == "bundled"


def test_newer_bundled_feed_wins_after_an_upgrade(env):
    fu.update(URL, fetch=env.serve("2026-11-15T00:00:00Z"))
    assert feed_mod.load_feed()["_source"] == "downloaded"
    # A release ships a feed newer than the download.
    key = Ed25519PrivateKey.generate()
    (env.home / "keys" / "public.pub").write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    bundled = _feed_bytes(NEWER, ids=("REL",))
    (env.home / "advisories" / "immunity-feed.json").write_bytes(bundled)
    (env.home / "advisories" / "immunity-feed.json.sig").write_bytes(_sig(key, bundled))
    feed = feed_mod.load_feed()
    assert feed["_source"] == "bundled" and feed["advisories"][0]["id"] == "REL"


def test_steady_state_verifies_once(env, monkeypatch):
    """The winner's verification is cached on disk; the loser is never verified."""
    fu.update(URL, fetch=env.serve(NEWER))
    calls = []

    def counting(data, sig, pub):
        calls.append(1)
        return fs._verify_cryptography(data, sig, pub)

    monkeypatch.setattr(fs, "_BACKENDS", (counting,))
    for _ in range(3):
        monkeypatch.setattr(fs, "_MEMO", {})  # a new process each time
        assert feed_mod.load_feed()["_source"] == "downloaded"
    assert len(calls) == 1


# ── status and audit ────────────────────────────────────────────────────

def test_feed_info_reports_date_source_and_staleness(env):
    info = feed_mod.feed_info()
    assert info["source"] == "bundled" and info["updated"] == BUNDLED and info["stale"]

    fresh = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 86400))
    fu.update(URL, fetch=env.serve(fresh))
    info = feed_mod.feed_info()
    assert info["source"] == "downloaded" and info["age_days"] == 1 and not info["stale"]

    eight = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 8 * 86400 - 60))
    assert feed_mod.updated_ts(eight) and int((time.time() - feed_mod.updated_ts(eight)) // 86400) == 8


def test_audit_reports_date_source_and_stale_feed(env):
    from prismor.runtime.audit import _check_feed_freshness
    stale = _check_feed_freshness()
    assert [f.severity for f in stale] == ["LOW"]
    assert "2026-10-22 (bundled)" in stale[0].message and "prismor feed update" in stale[0].message

    fresh = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 3600))
    fu.update(URL, fetch=env.serve(fresh))
    ok = _check_feed_freshness()
    assert [f.severity for f in ok] == ["PASS"] and "(downloaded)" in ok[0].message

    env.cache.write_text(env.cache.read_text().replace("T-1", "T-X"))
    bad = _check_feed_freshness()
    assert bad[0].severity == "HIGH" and "does not verify" in bad[0].message
    assert bad[1].severity == "LOW" and "(bundled)" in bad[1].message


def test_status_shows_the_feed_and_starts_the_refresh(env, monkeypatch, capsys):
    from prismor.runtime import cli
    started = []
    monkeypatch.setattr(fu, "refresh_in_background", lambda: started.append(1))
    cli._print_status_overview(env.home)
    out = capsys.readouterr().out
    assert "Advisories:" in out and "2026-10-22 (bundled)" in out and "prismor feed update" in out
    assert started == [1]


def test_feed_update_command(env, monkeypatch, capsys):
    from prismor.runtime import cli
    monkeypatch.setenv("PRISMOR_FEED_URL", URL)
    monkeypatch.setattr(fu, "_http_get", env.serve(NEWER))
    monkeypatch.setattr(fu.update, "__defaults__", (None, fu._http_get))
    with pytest.raises(SystemExit) as done:
        cli.main(["feed", "update"])
    assert done.value.code == 0
    assert "2026-12-18 (downloaded)" in capsys.readouterr().out
    cli.main(["feed", "--json"])
    assert json.loads(capsys.readouterr().out)["source"] == "downloaded"
