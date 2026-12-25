"""A bare install (`npm install`, `npm ci`) takes its packages from the manifest
and the lockfile, so those are checked for known malware before it runs."""
import json
import re
import time

import pytest

from prismor.runtime.deps import scan_workspace
from prismor.runtime.policy_engine import PolicyEngine
from supplychain import cli
from supplychain.ecosystems import metadata
from supplychain.scoring import osv_lookup

CROSSENV = "GHSA-c2m4-w5hm-vqjw"  # reviewed by GitHub: affects <= 1.0.1, npm's placeholder 0.0.2-security included
LODASH_CVE = "GHSA-35jh-r3h4-6jhm"
# name -> [(advisory, does it affect this version?)]; no version asks for every advisory, as OSV does.
OSV = {
    "crossenv": [(CROSSENV, lambda v: v[0] in "01")],
    "chalk": [("MAL-2025-46969", lambda v: v == "5.6.1")],
    "lodash": [(LODASH_CVE, lambda v: v == "4.17.4")],
    "fs": [("MAL-2025-21003", lambda v: True)],
    "evil-holder": [("MAL-2025-1", lambda v: True)],
    "acme-internal": [("MAL-2025-2", lambda v: True)],
    "acme-held": [("MAL-2025-5", lambda v: True)],
    "string-width-cjs": [("MAL-2025-6", lambda v: True)],
    "late": [("MAL-2025-7", lambda v: v == "1.0.0")],
    "zz-evil": [("MAL-2025-3", lambda v: True)],
    "@metamask/sdk": [("GHSA-qj3p-xc97-xw74", lambda v: True)],
    "evilpy": [("MAL-2025-4", lambda v: True)],
}
NPM = [{"name": "npm"}]
REGISTRY = {
    "crossenv": (NPM, ["1.0.0", "0.0.2-security"], "0.0.2-security"),
    "chalk": ([{"name": "sindre"}], ["4.1.2", "5.3.0", "5.6.2"], "5.6.2"),
    "fs": (NPM, ["0.0.1-security"], "0.0.1-security"),
    "evil-holder": ([{"name": "mallory"}], ["0.0.1-security"], "0.0.1-security"),
    "zz-evil": ([{"name": "mallory"}], ["1.0.0"], "1.0.0"),
    "late": ([{"name": "mallory"}], ["0.9.0", "1.0.0"], "1.0.0"),
    "acme-held": (NPM, ["0.0.1-security"], "0.0.1-security"),
}
REMOVED = {"chalk": ["5.6.1"], "acme-held": ["99.0.0"]}  # npm took these down, `time` still lists them


@pytest.fixture(autouse=True)
def net(monkeypatch):
    """OSV and the npm registry, answered from the tables above. ``net.up = False`` cuts the wire."""
    class Net:
        up, delay, posts = True, 0.0, 0

    def vulns(query):
        version = query.get("version", "")
        rows = OSV.get(query["package"]["name"], [])
        return [{"id": i, "summary": "bad", "database_specific": {
            "severity": "HIGH", "cwe_ids": ["CWE-506"] if i in (CROSSENV, "GHSA-qj3p-xc97-xw74") else []}}
            for i, hit in rows if not version or hit(version)]

    def post(url, timeout, body):
        Net.posts += 1
        time.sleep(min(Net.delay, timeout))
        if not Net.up or Net.delay > timeout:
            return None
        if url.endswith("querybatch"):
            return {"results": [{"vulns": [{"id": v["id"]} for v in vulns(q)]} for q in body["queries"]]}
        return {"vulns": vulns(body)}

    def get(url, timeout=3, not_found=None):
        found = REGISTRY.get(url.rsplit("/", 1)[-1].replace("%2F", "/"))
        if not Net.up:
            return None
        if url == "https://pypi.org/pypi/evilpy/json":
            return {"info": {"version": "1.0.0"}, "releases": {"1.0.0": []}}
        if not found:
            return not_found
        gone = REMOVED.get(url.rsplit("/", 1)[-1], [])
        return {"maintainers": found[0], "versions": {v: {} for v in found[1]}, "dist-tags": {"latest": found[2]},
                "time": {v: "2025-01-01" for v in ["created", *found[1], *gone]}}

    monkeypatch.setattr(osv_lookup, "_post_raw", post)
    monkeypatch.setattr(osv_lookup, "_get_raw", lambda url, timeout: None)
    monkeypatch.setattr(metadata, "_http_get", get)
    osv_lookup._CACHE.clear()
    metadata._CACHE.clear()
    try:
        from supplychain import manifest
        manifest._SEEN.clear()
    except ImportError:
        pass  # the check is not there yet
    return Net


def project(folder, deps=None, lock=None, **sections):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "package.json").write_text(json.dumps({"name": "shop", "dependencies": deps or {}, **sections}))
    if lock is not None:
        packages = {"": {"name": "shop"}}
        packages.update({f"node_modules/{k}": v if isinstance(v, dict) else {"version": v} for k, v in lock.items()})
        (folder / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": packages}))
    return folder


def hook(folder, command="npm install", event="PreToolUse", cwd=None):
    found = PolicyEngine(workspace=folder).evaluate(
        {"type": "shell", "command": command, "agent_event": event, "metadata": {"cwd": str(cwd or folder)}}, 0)
    return [f for f in found if f["ruleId"] == "pkg-install-vulnerable-version"]


def blocks(findings):
    return [f for f in findings if f["action"] == "block" and f["mode"] == "enforce"]


# ── the three reported cases ──

@pytest.mark.parametrize("command", [
    "npm install", "npm i", "npm ci", "npm clean-install", "npm install-ci-test", "npm update", "npm install --ignore-scripts",
    "pnpm install", "pnpm i --frozen-lockfile", "yarn", "yarn install", "yarn --frozen-lockfile", "bun install", "bun ci",
    "npm install express", "CI=1 npm ci && npm test",
])
def test_hook_blocks_a_bare_install_of_known_malware(tmp_path, command):
    [found] = blocks(hook(project(tmp_path, {"crossenv": "*"}), command))
    assert "crossenv" in found["title"] and CROSSENV in found["title"] and found["severity"] == "CRITICAL"


def test_wrapper_refuses_a_bare_install_of_known_malware(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(project(tmp_path, {"crossenv": "*"}))
    ran = []
    monkeypatch.setattr(cli, "_exec", lambda argv, scored=False: ran.append(argv))
    with pytest.raises(SystemExit) as stop:
        cli.run_supply(["npm", "install"])
    assert stop.value.code == 1 and not ran and "crossenv" in capsys.readouterr().out


def test_deps_reports_unpinned_and_transitive_malware(tmp_path):
    project(tmp_path, {"crossenv": "*", "a": "1.0.0"}, {"a": "1.0.0", "a/node_modules/chalk": "5.6.1"})
    found = scan_workspace(tmp_path, {"advisories": []}, osv=True)["feed_matches"]
    assert {(m["affected"], m["severity"]) for m in found} == {
        ("crossenv@0.0.2-security", "critical"), ("chalk@5.6.1", "critical")}


# ── what else an install reads ──

@pytest.mark.parametrize("deps,lock,extra", [
    ({"a": "1.0.0"}, {"a": "1.0.0", "a/node_modules/chalk": "5.6.1", "chalk": "5.3.0"}, {}),  # two versions of one name
    ({"crossenv": "*", "a": "1.0.0"}, {"a": "1.0.0"}, {}),  # the lockfile is older than the manifest
    ({"chalk": "5.6.1"}, {"chalk": "5.3.0"}, {}),
    ({"safe": "npm:crossenv@1.0.0"}, None, {}),
    ({"safe": "npm:crossenv@*"}, None, {}),
    ({}, {"safe": {"name": "crossenv", "version": "1.0.0"}}, {}),
    ({}, {"safe": {"version": "9.9.9", "resolved": "https://registry.npmjs.org/crossenv/-/crossenv-1.0.0.tgz"}}, {}),
    ({}, None, {"optionalDependencies": {"crossenv": "^1.0.0"}}),
    ({}, None, {"devDependencies": {"crossenv": "latest"}}),
    ({}, {"acme-held": "99.0.0"}, {}),  # npm took this version down, a company mirror may still have it
    ({}, {"evil-holder": "0.0.1-security"}, {}),  # the placeholder's version number, but npm did not publish it
])
def test_blocks(tmp_path, deps, lock, extra):
    assert len(blocks(hook(project(tmp_path, deps, lock, **extra)))) == 1


@pytest.mark.parametrize("name,text", [
    ("package-lock.json", '{"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", '
                          '"dependencies": {"chalk": {"version": "5.6.1"}}}}}'),
    ("npm-shrinkwrap.json", '{"packages": {"node_modules/chalk": {"version": "5.6.1"}}}'),
    ("yarn.lock", '# yarn lockfile v1\n\n"@a/b@^1":\n  version "1.0.0"\n\nchalk@^5.0.0, chalk@^5.6.0:\n  version "5.6.1"\n'),
    ("yarn.lock", '"c@npm:chalk@^5.0.0", "chalk@^5.0.0":\n  version "5.6.1"\n'),
    ("yarn.lock", '__metadata:\n  version: 8\n\n"chalk@npm:^5.0.0":\n  version: 5.6.1\n  resolution: "chalk@npm:5.6.1"\n'),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n\n  '@a/b@1.0.0':\n    x: 1\n\n  chalk@5.6.1:\n    x: 1\n"),
    ("pnpm-lock.yaml", "lockfileVersion: '6.0'\npackages:\n\n  /chalk@5.6.1(peer@1.0.0):\n    x: 1\n"),
    ("pnpm-lock.yaml", "lockfileVersion: 5.4\npackages:\n\n  /chalk/5.6.1_peer@1.0.0:\n    x: 1\n"),
    ("bun.lock", '{"packages": {\n    "chalk": ["chalk@5.6.1", "", {}, "sha512-x"],\n}}'),
])
def test_every_lockfile_format(tmp_path, name, text):
    project(tmp_path)
    (tmp_path / name).write_text(text)
    [found] = blocks(hook(tmp_path))
    assert "chalk@5.6.1" in found["title"] and name in found["title"]


@pytest.mark.parametrize("command", [
    "cd app && npm ci", "npm --prefix app ci", "npm ci --prefix=app", "npm install -C app", "pnpm --dir app install",
    "yarn --cwd app", "yarn --cwd app install", "bun install --cwd app"])
def test_the_folder_the_install_runs_in(tmp_path, command):
    project(tmp_path / "app", {"crossenv": "*"})
    assert blocks(hook(tmp_path, command))


def test_from_a_subfolder_and_through_workspaces(tmp_path):
    project(tmp_path, workspaces=["packages/*"])
    project(tmp_path / "packages" / "a", {"b": "workspace:*", "crossenv": "*"})
    project(tmp_path / "packages" / "a" / "fixtures", {"chalk": "5.6.1"})  # not a member
    (tmp_path / "packages" / "a" / "src").mkdir()
    for cwd in (tmp_path, tmp_path / "packages" / "a" / "src"):
        [found] = blocks(hook(tmp_path, cwd=cwd))
        assert "crossenv" in found["title"]


@pytest.mark.parametrize("command", ["pip install -r requirements.txt", "pip install -rrequirements.txt",
                                     "python3 -m pip install --requirement=requirements.txt", "uv pip install -r requirements.txt"])
def test_requirements_files(tmp_path, command):
    (tmp_path / "requirements.txt").write_text("flask>=2\n-r more.txt\n")
    (tmp_path / "more.txt").write_text("-r requirements.txt\nevilpy==1.0.0  # note\n")
    [found] = blocks(hook(tmp_path, command))
    assert "evilpy@1.0.0" in found["title"]


def test_an_update_ignores_the_locked_version(tmp_path):
    project(tmp_path, {"late": ">=0.9.0"}, {"late": "0.9.0"})  # 1.0.0 is the bad one
    assert not hook(tmp_path, "npm install")
    assert blocks(hook(tmp_path, "npm update"))


@pytest.mark.parametrize("before,verb", [
    ("npm --prefix ci", "install"), ("npm -w ci", "install"), ("pnpm --filter ci", "add"),
    ("yarn --cwd install", "add"), ("yarn workspace install", "add")])
def test_a_folder_called_ci_does_not_hide_the_package_named_after_it(before, verb):
    from supplychain.ecosystems.detector import detect_install
    assert [p.name for p in detect_install([*before.split(), verb, "express"]).packages] == ["express"]


# ── what must not be blocked ──

@pytest.mark.parametrize("name,text", [
    ("yarn.lock", '"string-width-cjs@npm:string-width@^4.2.0", "string-width@^4.1.0":\n  version "4.2.3"\n'),
    ("pnpm-lock.yaml", "lockfileVersion: '9.0'\n\noverrides:\n  chalk@5.6.1: 5.6.2\n\npackages:\n\n  chalk@5.6.2:\n    x: 1\n"),
])
def test_a_lockfile_may_name_what_it_does_not_install(tmp_path, name, text):
    project(tmp_path)
    (tmp_path / name).write_text(text)
    assert hook(tmp_path) == []


@pytest.mark.parametrize("deps,lock", [
    ({"chalk": "^5.0.0"}, None),  # one release was bad, npm would install 5.6.2
    ({"chalk": "^5.0.0"}, {"chalk": "5.3.0"}),
    ({"@tanstack/react-query": "^5.0.0"}, {"@tanstack/react-query": "5.59.0"}),  # not the whole namespace
    ({"lodash": "4.17.4"}, {"lodash": "4.17.4"}),  # vulnerable, not malware
    ({"fs": "0.0.1-security"}, {"fs": "0.0.1-security"}),  # npm's own empty placeholder
    ({"@metamask/sdk": "0.32.0"}, None),  # tagged as malware for a dependency it had for a day
    ({"a": "file:../a", "b": "git+https://x/y.git", "c": "user/repo", "d": "workspace:*"}, None),
])
def test_ordinary_projects_install(tmp_path, deps, lock):
    assert hook(project(tmp_path, deps, lock)) == []


@pytest.mark.parametrize("command", ["npm install -g express", "yarn global add express", "npm run build", "yarn build",
                                     "yarn --version", "npx tsc", "npm ls"])
def test_commands_that_do_not_install_the_project(tmp_path, net, command):
    project(tmp_path, {"zz-evil": "1.0.0"})
    assert not [f for f in hook(tmp_path, command) if "zz-evil" in f["title"]]


def test_only_before_the_install_runs(tmp_path):
    assert hook(project(tmp_path, {"crossenv": "*"}), event="PostToolUse") == []


def test_a_name_npm_does_not_have_only_warns(tmp_path):
    """Researchers register company-internal names, so a private package can share a name with a malware record."""
    [found] = hook(project(tmp_path, {"acme-internal": "^1.0.0"}))
    assert found["action"] == "warn" and "acme-internal" in found["title"]
    [found] = hook(project(tmp_path, {"acme-held": "2.4.0"}))  # npm holds the name, and never had this version
    assert found["action"] == "warn" and "acme-held@2.4.0" in found["title"]


# ── time and network ──

def test_offline_warns_and_does_not_block(tmp_path, net):
    net.up = False
    [found] = hook(project(tmp_path, {"crossenv": "*"}, {"a": "1.0.0"}))
    assert found["action"] == "warn" and "not checked" in found["title"]


def test_slow_osv_stays_inside_the_hook_budget(tmp_path, net):
    from prismor.runtime import policy_engine
    net.delay = 30
    project(tmp_path, {}, {f"p{i}": "1.0.0" for i in range(3000)})
    started = time.monotonic()
    first, second = hook(tmp_path), hook(tmp_path)  # the hook judges each command twice
    assert time.monotonic() - started < policy_engine._MANIFEST_CHECK_S + 1.5
    assert [f["action"] for f in first + second] == ["warn", "warn"]


def test_a_batch_that_hangs_is_asked_again(tmp_path, monkeypatch):
    fast, asked = osv_lookup._post_raw, []

    def post(url, timeout, body):
        asked.append(url)
        return time.sleep(timeout) if len(asked) == 1 else fast(url, timeout, body)

    monkeypatch.setattr(osv_lookup, "_post_raw", post)
    [found] = hook(project(tmp_path, {}, {"chalk": "5.6.1"}))
    assert found["action"] == "block"


def test_malware_found_before_the_time_ran_out_still_blocks(tmp_path, net, monkeypatch):
    fast = osv_lookup._post_raw
    monkeypatch.setattr(osv_lookup, "_post_raw", lambda url, timeout, body: fast(url, timeout, body)
                        if "chalk" in json.dumps(body) else time.sleep(timeout))
    project(tmp_path, {}, {"chalk": "5.6.1", **{f"p{i}": "1.0.0" for i in range(2000)}})
    assert {f["action"] for f in hook(tmp_path)} == {"block", "warn"}


def test_a_lockfile_batch_that_always_hangs_does_not_hide_an_open_range(tmp_path, monkeypatch):
    fast = osv_lookup._post_raw
    monkeypatch.setattr(osv_lookup, "_post_raw", lambda url, timeout, body: time.sleep(timeout)
                        if "p1" in json.dumps(body) else fast(url, timeout, body))
    project(tmp_path, {"crossenv": "*"}, {f"p{i}": "1.0.0" for i in range(20)})
    assert {f["action"] for f in hook(tmp_path)} == {"block", "warn"}


def test_a_broken_manifest_is_the_package_managers_problem(tmp_path):
    (tmp_path / "package.json").write_text("{not json")
    (tmp_path / "package-lock.json").write_text("[1, 2]")
    assert blocks(hook(tmp_path)) == []


def test_a_crafted_manifest_cannot_switch_the_check_off(tmp_path, monkeypatch):
    project(tmp_path, {"bomb": f"^1.{'9' * 5000}.0", "crossenv": "*"}, {"bomb": f"1.{'9' * 5000}.0"})
    assert blocks(hook(tmp_path))
    from supplychain import manifest
    monkeypatch.setattr(manifest, "files_for", lambda *a: 1 / 0)
    assert "zz-evil" in blocks(hook(tmp_path, "npm install zz-evil@1.0.0"))[0]["title"]


def test_a_failed_batch_is_not_remembered_as_clean(monkeypatch):
    answers = [None, {"results": [{"vulns": [{"id": "MAL-2025-9"}]}]}]
    monkeypatch.setattr(osv_lookup, "_post_json", lambda url, body, timeout=0: answers.pop(0))
    monkeypatch.setattr(osv_lookup, "_get_json", lambda url, timeout=0: None)
    asked = [("p", "npm", "1.0.0")]
    assert osv_lookup.fetch_vulns_batch(asked) == {asked[0]: []}
    assert osv_lookup.fetch_vulns_batch(asked)[asked[0]][0]["malicious"]


def test_batch_details_never_hide_a_malware_record(monkeypatch):
    """`GHSA-` sorts before `MAL-`, so with over 60 advisories every malware record fell off the end of the list."""
    many = [(f"p{i}", "npm", "1.0.0") for i in range(80)]
    monkeypatch.setattr(osv_lookup, "_post_json", lambda url, body, timeout=0: {"results": [
        {"vulns": [{"id": "MAL-2025-9" if i == 79 else f"GHSA-{i:04}"}]} for i in range(80)]})
    monkeypatch.setattr(osv_lookup, "_get_json", lambda url, timeout=0: None)
    assert osv_lookup.fetch_vulns_batch(many)[("p79", "npm", "1.0.0")][0]["malicious"] is True


def test_every_bundled_id_is_well_formed():
    from supplychain.malware_ids import REVIEWED_MALWARE
    assert CROSSENV in REVIEWED_MALWARE and all(re.fullmatch(r"GHSA(-[0-9a-z]{4}){3}", i) for i in REVIEWED_MALWARE)
