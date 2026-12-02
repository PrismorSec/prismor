"""Desktop AI apps and AI browser extensions (endpoint.apps, endpoint.browser)."""
from __future__ import annotations

import json
import plistlib
from datetime import datetime, timezone
from pathlib import Path

from prismor.runtime.inventory import runner
from prismor.runtime.inventory.context import ScanContext


def _ctx(tmp_path: Path, **kw) -> ScanContext:
    base = dict(os_name="darwin", workspace=tmp_path, profiles_root=tmp_path / "profiles",
                all_users=True, org_salt="s", hostname="h", machine_id="m",
                now=datetime(2026, 12, 2, tzinfo=timezone.utc))
    base.update(kw)
    return ScanContext(**base)


def _home(tmp_path: Path) -> Path:
    home = tmp_path / "profiles" / "dev"
    home.mkdir(parents=True)
    return home


def _extension(home: Path, profile: str, ext_id: str, manifest, *, version="1.0_0", locale=None):
    base = home / "Library/Application Support/Google/Chrome" / profile / "Extensions" / ext_id / version
    base.mkdir(parents=True)
    (base / "manifest.json").write_text(
        manifest if isinstance(manifest, str) else json.dumps(manifest), encoding="utf-8")
    if locale:
        (base / "_locales/en").mkdir(parents=True)
        (base / "_locales/en/messages.json").write_text(json.dumps(locale), encoding="utf-8")


def test_apps_found_by_install_path_with_bundle_version(tmp_path):
    home = _home(tmp_path)
    app = home / "Applications/Claude.app/Contents"
    app.mkdir(parents=True)
    (app / "Info.plist").write_bytes(plistlib.dumps({"CFBundleShortVersionString": "6.1.2"}))
    (home / "AppData/Local/Programs/cursor").mkdir(parents=True)
    rows = {r.product: r for r in runner.run(["apps"], _ctx(tmp_path))}
    assert rows["claude-desktop"].version == "6.1.2"
    assert rows["claude-desktop"].attributes["path_verified"] is True
    assert rows["cursor"].attributes["path_verified"] is False  # windows path, not seen on an install
    assert not rows["cursor"].governance.coverable  # its agent record carries governance


def test_a_fleet_or_fixture_scan_never_reads_the_scanners_applications_folder(tmp_path):
    _home(tmp_path)
    rows = list(runner.run(["apps"], _ctx(tmp_path)))
    assert rows == []  # whatever is installed on this machine must not leak in


def test_browser_extension_found_by_catalog_id_and_by_ai_site_reach(tmp_path):
    home = _home(tmp_path)
    claude = "fcoeoabgfenejglbffodgkkbkcdhcgfn"
    _extension(home, "Default", claude, {"name": "x", "version": "1.2", "permissions": ["tabs"],
                                         "host_permissions": ["<all_urls>"]})
    _extension(home, "Profile 1", claude, {"name": "x", "version": "1.2"})
    _extension(home, "Default", "a" * 32, {"name": "__MSG_title__", "default_locale": "en", "version": "3",
                                           "content_scripts": [{"matches": ["https://chatgpt.com/*"]}]},
               locale={"title": {"message": "GPT Helper"}})
    _extension(home, "Default", "b" * 32, {"name": "Dark Mode", "host_permissions": ["<all_urls>"]})
    _extension(home, "Default", "c" * 32, "{not json")
    rows = list(runner.run(["browser"], _ctx(tmp_path)))
    rows = [r for r in rows if r.kind == "browser_extension"]
    by_id = {}
    for r in rows:
        by_id.setdefault(r.attributes["extension_id"], []).append(r)

    assert set(by_id) == {claude, "a" * 32}               # Dark Mode and the broken one are ignored
    assert len(by_id[claude]) == 2                        # one record per profile
    known = next(r for r in by_id[claude] if r.attributes["profile"] == "Default")
    assert known.attributes["unknown_publisher"] is False and known.attributes["all_urls"] is True
    assert [s["id"] for s in known.risk.signals] == ["BROAD_PAGE_ACCESS"]

    guess = by_id["a" * 32][0]
    assert guess.name == "GPT Helper"                     # __MSG_ title resolved from the locale file
    assert guess.attributes["confidence"] == "heuristic" and guess.attributes["ai_sites"] == ["chatgpt.com"]
    assert [s["id"] for s in guess.risk.signals] == ["UNKNOWN_PUBLISHER"]


def test_latest_version_directory_wins(tmp_path):
    home = _home(tmp_path)
    ext = "d" * 32
    for version in ("1.0.109_0", "1.0.9_0"):
        _extension(home, "Default", ext, {"name": "AI", "version": version.split("_")[0],
                                          "host_permissions": ["https://claude.ai/*"]}, version=version)
    (row,) = [r for r in runner.run(["browser"], _ctx(tmp_path)) if r.kind == "browser_extension"]
    assert row.version == "1.0.109"


def test_lookalike_hosts_and_message_only_sites_are_not_overstated(tmp_path):
    home = _home(tmp_path)
    _extension(home, "Default", "e" * 32, {"name": "Tunnel", "host_permissions": ["https://*.ngrok.com/*"]})
    _extension(home, "Default", "f" * 32, {"name": "Helper", "host_permissions": ["https://*.claude.ai/*"],
                                           "externally_connectable": {"matches": ["*://*/*"]}})
    (row,) = [r for r in runner.run(["browser"], _ctx(tmp_path)) if r.kind == "browser_extension"]
    assert row.name == "Helper"                           # ngrok.com is not grok.com
    assert row.attributes["all_urls"] is False            # being messageable is not page access


def test_new_surfaces_are_part_of_endpoint_and_have_aliases():
    assert {"endpoint.apps", "endpoint.browser"} <= set(runner.SURFACES["endpoint"])
    assert runner.SURFACES["apps"] == ["endpoint.apps"] and runner.SURFACES["browser"] == ["endpoint.browser"]
