"""Aliases, updates and run-once commands (npx, dlx, create, uvx) reach the install check."""
from __future__ import annotations

import gzip
import io
import threading
import time

import pytest

from prismor.runtime.policy_engine import _is_completed_npm_install, _iter_install_argvs
from prismor.runtime.runtime import evaluate_tool_call
from supplychain.ecosystems.detector import detect_install

BAD = "@mistralai/mistralai@2.2.0"  # on the bundled malware list
LISTED = "size-sensor"  # on it too, for a range of versions


def _names(command):
    events = [detect_install(a) for a in _iter_install_argvs(command)]
    return [p.name for e in events if e for p in e.packages]


@pytest.fixture
def offline(tmp_path, monkeypatch):
    """No network; every registry lookup is recorded and finds an old, clean 1.0.0."""
    asked = []

    def registry(url, *a, **k):
        asked.append(url)
        if "pypi.org" in url:
            return {"info": {"version": "1.0.0"}, "releases": {
                "1.0.0": [{"upload_time": "2015-01-01T00:00:00", "packagetype": "bdist_wheel"}]}}
        return {"dist-tags": {"latest": "1.0.0"}, "versions": {"1.0.0": {}},
                "maintainers": [{}, {}], "time": {"created": "2015-01-01T00:00:00Z", "1.0.0": "2015-01-01T00:00:00Z"}}
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setattr("supplychain.ecosystems.metadata._CACHE", {})
    monkeypatch.setattr("prismor.runtime.policy_engine._RUN_ONCE_GAVE_UP", {})
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda *a, **k: [])
    monkeypatch.setattr("supplychain.ecosystems.metadata._http_get", registry)
    monkeypatch.setattr("supplychain.scoring.safe_version.recommend_safe_version", lambda *a, **k: None)
    return asked


def _decide(command, workspace):
    event = {"type": "shell", "command": command, "agent": "claude", "agent_event": "PreToolUse",
             "session_id": "s", "metadata": {"tool_name": "Bash", "cwd": str(workspace)}}
    decision = evaluate_tool_call(event=event, workspace=workspace, agent="claude", mode="enforce",
                                  session_id="s", persist=False)
    return decision, [f for f in decision.findings if f["ruleId"] == "pkg-install-vulnerable-version"]


@pytest.mark.parametrize("command", [
    # npm's alias table (lib/utils/cmd-list.js) and the short forms it accepts
    *(f"npm {w} foo" for w in (
        "in ins inst insta instal isnt isnta isntal isntall it install-test install-tes installTest "
        "update up upd upgrade udpate").split()),
    "npm -g in foo", "bun a foo", "bun i foo", "bun update foo", "bun up foo",
    "pnpm update foo", "pnpm up foo", "pnpm upgrade foo", "pnpm up --latest foo", "pnpm up --depth 2 foo",
    "yarn upgrade foo", "yarn up foo", "yarn global upgrade foo", "yarn upgrade --latest foo",
    "yarnpkg add foo", "pn add foo", "bun update foo@*", "pnpm up @babel/* foo@*",
    "corepack pnpm add foo", "corepack pnpm@9 add foo", "corepack yarn@1.22.22 add foo", "corepack npm install foo",
])
def test_alias_and_update_spellings_are_found(command):
    assert _names(command) == ["foo"]


@pytest.mark.parametrize("command", [
    "npx foo", "npx -y foo", "npx --yes foo install bar --package baz", "npx foo -- bar", "npx -- foo bar",
    "npx --no-install foo src/x.ts", "npx -w web foo", "npx --registry https://r.example foo x",
    "npx --prefix=web foo", "/usr/local/bin/npx foo", "npx.cmd foo", "sudo npx foo", "CI=1 npx foo bar",
    "npx -p foo bar", "npx -p=foo bar", "npx --package foo bar baz", "npx --package=foo -- bar",
    "npx -p foo -c 'bar baz'", "npx --unknown-flag foo bar",
    "npm exec foo", "npm x foo", "npm exec -- foo bar", "npm exec bar --package=foo", "npm exec bar --package foo",
    "npm --yes exec foo bar", "npm --package=foo exec bar",
    "bunx foo bar", "bunx --bun foo bar", "bun x foo", "bunx -p foo bar", "corepack npx foo bar",
    "pnpx foo bar", "pnx foo bar", "pnpm dlx foo bar", "pnpm -s dlx foo", "pnpm --package=foo dlx bar",
    "pnpm dlx -c foo", "pnpm dlx --package foo bar",
    "yarn dlx foo bar", "yarn dlx -q foo", "yarn dlx -p foo bar",
])
def test_only_the_package_of_a_run_once_command_is_checked(command):
    assert _names(command) == ["foo"]


def test_every_named_package_is_checked():
    assert _names("npx -p foo -p bar baz") == ["foo", "bar"]
    assert _names("yarn dlx --package foo -p bar baz") == ["foo", "bar"]


def test_a_flag_npm_may_read_differently_never_hides_the_package():
    assert "foo" in _names("npx --script-shell zsh foo")
    assert "foo" in _names("npx --script-shell --registry foo")


@pytest.mark.parametrize("command", [
    "npm --prefix x install foo", "npm -w exec install foo", "npm --script-shell x install foo",
    "pnpm --dir dlx add foo", "yarn --cwd dlx add foo", "bun --cwd x add foo", "npm --registry x install foo",
    "npm update --prefix 'a*' foo", "pnpm up --dir '@a/' foo",
    # npm and yarn read the word after a switch's "=" as an argument of its own
    "npm install -g=foo", "npm in --json=foo", "npm exec -p=foo bar", "npx --yes=foo bar", "yarn add --json=foo",
    # npm reads --package after the tool, but not after "--"; npx stops at the tool unless a flag may take it
    "npm exec -- foo --package=bar", "npx --no-fund bar -p foo",
])
def test_a_flag_value_that_looks_like_a_subcommand_hides_nothing(command):
    assert "foo" in _names(command)


@pytest.mark.parametrize("command,expected", [
    ("npx pnpm add foo", ["pnpm", "foo"]), ("npx -y npm@10 install foo", ["npm", "foo"]),
    ("npm exec -- yarn add foo", ["yarn", "foo"]), ("pnpm dlx npm in foo", ["npm", "foo"]),
    ("npx -p pnpm pnpm add foo", ["pnpm", "foo"]), ("npx npx foo", ["npx", "foo"]),
    # the tool npx starts can be a wrapper around the install
    ("npx -p semver env npm install foo", ["semver", "foo"]), ("npx env A=1 pip install foo", ["env", "foo"]),
    ("npm exec --package=semver -- sudo -u me npm install foo", ["semver", "foo"]),
    ("pnpm dlx timeout 60 npx foo", ["timeout", "foo"]), ("bunx xargs -n 1 cargo add foo", ["xargs", "foo"]),
    ("npx -p a env npx -p b nohup npm add foo", ["a", "b", "foo"]),
    ("npx env", ["env"]), ("npx -p semver env A=1", ["semver"]),
])
def test_an_install_run_through_npx_is_checked_too(command, expected):
    assert _names(command) == expected


@pytest.mark.parametrize("command", [
    "npx", "npx --version", "npx -c 'eslint .'", "npm exec", "npm run in foo", "npm run npx", "npm ls foo",
    "pnpm exec foo", "yarn exec foo", "yarn dlx", "bun run x", "bun upgrade", "corepack enable", "corepack", "corepack use pnpm@9",
    "npm update", "npm install-test", "pnpm update --latest", "pnpm up '@babel/*' '!webpack' 'types-*'",
    "yarn upgrade --scope @angular", "pnpm install --color=never", "pnpm install --link-workspace-packages=deep", "yarn upgrade --pattern types", "echo npx foo", "which npx",
])
def test_nothing_is_checked(command):
    assert _names(command) == []


@pytest.mark.parametrize("command", [
    f"npm in {BAD}", f"npm it {BAD}", f"bun a {BAD}", f"pnpm update {BAD}", f"yarn upgrade {BAD}",
    f"corepack pnpm add {BAD}", f"npx {BAD}", f"npx -y {BAD} --port 3000", f"npx -p {BAD} tool",
    f"bunx {BAD}", f"pnpm dlx {BAD}", f"yarn dlx {BAD}", f"npm exec -- {BAD}", f"npx pnpm add {BAD}",
    f"npx -c 'npm install {BAD}'", f"npx --yes --call='npm install {BAD}'", f"npx -p semver env npm install {BAD}",
])
def test_known_malware_is_blocked(command, tmp_path, offline):
    decision, _ = _decide(command, tmp_path)
    assert decision.blocking, decision.findings


@pytest.mark.parametrize("vulns", [None, [{"id": "CVE-1", "severity": "high", "title": "t"}]])
@pytest.mark.parametrize("tool", ["tsc", "npm@10", "eslint@^8", "@scope/tool"])
def test_a_tool_run_once_is_not_refused_for_an_unverified_version_or_a_cve(tool, vulns, tmp_path, offline, monkeypatch):
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda *a, **k: vulns)
    decision, found = _decide(f"npx {tool} --noEmit", tmp_path)
    assert not decision.blocking and [f["action"] for f in found] == ["warn"]
    decision, _ = _decide(f"npm install {tool}", tmp_path)
    assert decision.blocking


def test_a_failed_lookup_does_not_refuse_a_tool_run_once(tmp_path, offline, monkeypatch):
    def broken(*a, **k):
        raise RuntimeError("down")
    monkeypatch.setattr("supplychain.ecosystems.metadata.fetch_metadata", broken)
    assert not _decide("npx tsc", tmp_path)[0].blocking
    assert _decide("npm install tsc", tmp_path)[0].blocking


@pytest.mark.parametrize("spec", [
    "github:user/repo", "user/repo", "git+https://h.example/r.git", "https://h.example/x.tgz", "foo@npm:bar@1.0.0",
])
def test_code_from_outside_the_registry_is_refused_for_npx_too(spec, tmp_path, offline):
    assert _decide(f"npx {spec}", tmp_path)[0].blocking


def _project(folder, *tools):
    for tool in tools:
        path = folder / "node_modules" / ".bin" / tool
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n")
    return folder


@pytest.mark.parametrize("command", [
    "npx tsc --noEmit", "npm exec tsc", "bunx tsc", "cd web && npx tsc", "cd web/src; npx tsc | head",
    "cd web && npx tsc && cd .. && npx tsc", "/bin/ls && cd web && npx tsc",
    "npx -y tsc", "npx --no-install tsc", "npx --no tsc", "bunx --bun tsc", "npx tsc --project x",
])
def test_a_tool_the_project_has_is_not_looked_up(command, tmp_path, offline):
    (_project(tmp_path, "tsc") / "web" / "src").mkdir(parents=True)
    _project(tmp_path / "web", "tsc")
    decision, found = _decide(command, tmp_path)
    assert not decision.blocking and not found and offline == []


@pytest.mark.parametrize("command", [
    "npx other", "npx tsc@1.0.0", "npx -p tsc other", "pnpm dlx tsc", "yarn dlx tsc", "npm install tsc",
    "npx --prefix ../out tsc", "npx --prefix=../out tsc", "npx -C ../out tsc", "npm --prefix ../out exec tsc",
    "npm exec tsc --prefix ../out", "bunx --cwd ../out tsc", "bun --cwd=../out x tsc",
    "cd elsewhere && npx tsc", "npx installed", "cd ../out && npx tsc", "cd ../out && npx tsc && cd ../ws",
])
def test_everything_else_is_looked_up(command, tmp_path, offline):
    ws = _project(tmp_path / "ws", "tsc")
    (tmp_path / "out").mkdir()
    # npx looks for a package without a command of that name in the project root only
    (tmp_path / "node_modules" / "installed").mkdir(parents=True)
    (tmp_path / "node_modules" / "installed" / "package.json").write_text("{}")
    _decide(command, ws)
    assert offline


def test_running_a_tool_is_not_a_finished_install():
    assert _is_completed_npm_install("npm in foo") and _is_completed_npm_install("pnpm update")
    assert not _is_completed_npm_install("npx tsc") and not _is_completed_npm_install("pnpm dlx foo")


def test_the_dependency_view_counts_installs_only():
    from prismor.runtime.store import _installed_packages

    assert _installed_packages("npm in foo && npx jest") == [("npm", "foo", "")]


@pytest.mark.parametrize("argv,blocked", [
    (["npx", BAD], True), (["npm", "in", BAD], True), (["corepack", "pnpm", "add", BAD], True),
    (["npx", "pnpm", "add", BAD], True), (["npx", "-p", "semver", "env", "npm", "install", BAD], True),
    (["npx", "tsc"], False), (["npx", "other@^1"], False),
])
def test_the_wrapper_checks_the_same_commands(argv, blocked, monkeypatch, tmp_path, offline):
    from supplychain import cli

    ran = []
    monkeypatch.chdir(_project(tmp_path, "tsc"))
    monkeypatch.setattr(cli, "_exec", lambda a, **k: ran.append(a))
    if blocked:
        with pytest.raises(SystemExit) as stop:
            cli.run_supply(argv)
        assert stop.value.code == 1 and not ran
    else:
        cli.run_supply(argv)
        assert ran == [argv]
    assert argv != ["npx", "tsc"] or offline == []


def test_a_package_named_many_times_is_checked_once(tmp_path, offline):
    script = "cat > run.sh <<'EOF'\n" + "npx tsc -p a\nnpx jest a\n" * 40 + "EOF"
    decision, found = _decide(script, tmp_path)
    assert not decision.blocking and not found and len(offline) == 2


def test_an_install_is_judged_as_one_even_when_the_tool_is_also_run(tmp_path, offline, monkeypatch):
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda *a, **k: None)
    for command in ("npx tsc; npm install tsc", "npm install tsc; npx tsc"):
        assert _decide(command, tmp_path)[0].blocking


@pytest.mark.parametrize("folder", ["locked/app", "a" * 300, "missing", "-", "$X"])
@pytest.mark.parametrize("run", ["npm install", "npx"])
def test_an_odd_cd_does_not_switch_the_check_off(folder, run, tmp_path, offline):
    (tmp_path / "locked").mkdir()
    (tmp_path / "locked").chmod(0)
    try:
        assert _decide(f"cd {folder}; {run} {BAD}", tmp_path)[0].blocking
    finally:
        (tmp_path / "locked").chmod(0o700)


def test_a_network_that_never_answers_does_not_hold_up_a_tool_run_once(tmp_path, offline, monkeypatch):
    from prismor.runtime import policy_engine

    over, asked, advice = threading.Event(), [], []
    monkeypatch.setattr(policy_engine, "_RUN_ONCE_LOOKUP_S", 0.5)
    monkeypatch.setattr("supplychain.ecosystems.metadata._http_get", lambda *a, **k: asked.append(a) or over.wait(300))
    monkeypatch.setattr("supplychain.scoring.safe_version.recommend_safe_version", lambda *a, **k: advice.append(a))
    many = "; ".join(f"npx tool{n}" for n in range(30))
    started = time.monotonic()
    try:
        decision, found = _decide(many, tmp_path)
        assert asked and not advice and not decision.blocking and len(found) == 30
        # the session analysis judges the same command again in the same hook
        monkeypatch.setattr(policy_engine, "_RUN_ONCE_LOOKUP_S", 300)
        before = len(asked)
        assert len(_decide(many, tmp_path)[1]) == 30 and len(asked) == before
        monkeypatch.setattr(policy_engine, "_RUN_ONCE_LOOKUP_S", 0)  # other tools used the time up
        for spec in (LISTED, "github:user/repo", "https://h.example/x.tgz", "foo@npm:bar@1.0.0"):
            assert _decide(f"npx {spec}", tmp_path)[0].blocking, spec
        assert time.monotonic() - started < 200
    finally:
        over.set()


def test_listed_malware_is_checked_even_when_the_project_has_a_tool_of_that_name(tmp_path, offline):
    _decide(f"npx {LISTED}", _project(tmp_path, LISTED))
    assert offline


@pytest.mark.parametrize("pack", [gzip.compress, bytes])
def test_registry_records_are_read_compressed_or_not(pack, monkeypatch):
    from supplychain.ecosystems import metadata

    sent = []
    monkeypatch.setattr("urllib.request.urlopen",
                        lambda req, timeout: sent.append(req) or io.BytesIO(pack(b'{"name": "foo"}')))
    assert metadata._http_get("https://registry.example/foo") == {"name": "foo"}
    assert sent[0].get_header("Accept-encoding") == "gzip"


@pytest.mark.parametrize("spec", ["foo", "foo@latest", "foo@^1", "foo@1", "foo@1.0.0", "foo@v1.0.0", "foo@=1.0.0"])
@pytest.mark.parametrize("run", ["npx", "npx -y -p", "pnpm dlx", "bunx"])
def test_malware_is_refused_however_its_version_is_written(run, spec, tmp_path, offline, monkeypatch):
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda name, eco, version: [
        {"id": "MAL-1", "title": "t", "severity": "critical", "malicious": True}] if version == "1.0.0" else [])
    assert _decide(f"{run} {spec}", tmp_path)[0].blocking


@pytest.mark.parametrize("spec", [BAD.replace("@2", "@v2"), BAD.replace("@2", "@=2"), f"{LISTED}@^1", f"{LISTED}@next"])
def test_a_listed_version_is_refused_however_it_is_written(spec, tmp_path, offline):
    assert _decide(f"npx {spec}", tmp_path)[0].blocking


def test_an_exact_version_with_a_prefix_is_an_exact_version(tmp_path, offline):
    assert not _decide("npm install foo@v1.0.0 bar@=1.0.0", tmp_path)[1]


@pytest.mark.parametrize("command,fetched", [
    # npm (lib/commands/init.js) and bun always add the prefix
    ("npm init foo", "create-foo"), ("npm create foo@latest my-app -- --template x", "create-foo"),
    ("npm create create-foo", "create-create-foo"), ("npm init @scope", "@scope/create"),
    ("npm init @scope@1.2.3", "@scope/create"), ("npm init @scope/foo@next", "@scope/create-foo"),
    *((f"npm {w} foo", "create-foo") for w in "ini inn inni innit cr cre crea creat create".split()),
    ("npm -y init foo", "create-foo"), ("npm init -y foo", "create-foo"), ("npm init -w web foo", "create-foo"),
    ("npm init --init-license MIT foo", "create-foo"), ("npm init --package bar foo", "create-foo"),
    ("bun create foo my-app", "create-foo"), ("bun c foo", "create-foo"), ("bun create --bun foo x", "create-foo"),
    ("bun create create-foo", "create-create-foo"), ("bun create @scope@2", "@scope/create"),
    # pnpm keeps a prefix that is there
    ("pnpm create foo", "create-foo"), ("pnpm create create-foo", "create-foo"),
    ("pnpm create @scope/create-foo@1.0.0", "@scope/create-foo"), ("pnpm create @scope", "@scope/create"),
    ("pnpm --package=foo create bar", "foo"), ("pn create foo", "create-foo"), ("corepack pnpm create foo", "create-foo"),
    ("yarn create foo --template x", "create-foo"), ("yarn create @scope/foo", "@scope/create-foo"),
    ("yarn create -p foo bar", "foo"), ("yarn create -q foo", "create-foo"),
])
def test_create_checks_the_package_it_downloads(command, fetched):
    assert _names(command) == [fetched]


def test_a_starter_that_can_be_read_two_ways_is_checked_as_both():
    # yarn 1 adds the prefix again, later versions do not
    assert _names("yarn create create-foo") == ["create-foo", "create-create-foo"]
    assert _names("yarn create @scope/create@1") == ["@scope/create", "@scope/create-create"]
    assert {"create-foo", "create-bar"} <= set(_names("pnpm create --allow-build bar foo"))
    assert {"foo", "bar"} <= set(_names("pnpm dlx --allow-build bar foo"))
    assert {"create-foo", "create-bar"} <= set(_names("bun create --cwd bar foo"))


def test_the_version_of_a_starter_is_kept():
    [spec] = detect_install(["npm", "create", "foo@1.2.3"]).packages
    assert (spec.raw, spec.version) == ("create-foo@1.2.3", "1.2.3")
    [spec] = detect_install(["npm", "init", "@scope@2.0.0"]).packages
    assert (spec.raw, spec.version) == ("@scope/create@2.0.0", "2.0.0")


@pytest.mark.parametrize("command,expected", [
    ("npm link foo", ["foo"]), ("npm ln foo @scope/bar", ["foo", "@scope/bar"]), ("npm lin --save foo", ["foo"]),
    ("npm link foo@1.2.3", ["foo"]),
    # a flag's value that looks like the subcommand
    ("npm --prefix link install foo", ["foo"]), ("npm --message link install foo", ["foo"]),
    ("npm --prefix create install foo", ["foo"]), ("npm --message init install foo", ["foo"]),
    ("uv --directory run add foo", ["foo"]), ("uv --directory tool add foo", ["foo"]),
])
def test_link_and_flag_values(command, expected):
    assert _names(command) == expected


@pytest.mark.parametrize("command", [
    "uvx foo", "uvx foo x.py --with bar", "uvx -q foo", "uvx --python 3.12 foo", "uvx -p 3.12 foo", "uvx -p3.12 foo",
    "uvx --refresh foo", "uvx --index-url https://i.example foo", "uvx -- foo --help", "uvx --cache-dir /tmp/c foo",
    "uvx 'foo[extra]>=1,<2'", "uvx foo@latest", "uvx foo@1.2", "uvx --from foo bar", "uvx --from=foo@1.0 bar",
    "uvx --from 'foo[cli]' bar baz", "/opt/bin/uvx foo", "uv tool run foo", "uv -q tool run foo",
    "uv --directory d tool run foo", "uv tool run --from foo bar", "uvx --with-editable . foo",
    "uvx --with ./lib foo", "uvx --with-requirements r.txt foo", "uvx --config-file c.toml foo",
    "pipx run foo", "pipx run foo --spec bar", "pipx run --spec foo bar", "pipx run --spec=foo bar",
    "pipx run --python 3.12 foo", "pipx run -- foo", "pipx run --no-cache foo==1.2", "pipx -q run foo",
    "uv run --with foo x.py", "uv run --with=foo -- pytest", "uv run -w foo python -m pytest", "uv run -wfoo x.py",
    "uv run -qw foo x.py", "uv run --with 'foo>=1,<2' x.py", "uv run --with 'foo[a,b]' x.py", "uv -q run --with foo x",
    "uv run --package web --extra dev --group test --with foo pytest", "uv run --with foo -m pytest",
    "uv run --with foo --with-editable . --with dist/bar-1.0-py3-none-any.whl python - ",
])
def test_the_package_of_a_python_run_once_command_is_checked(command):
    assert _names(command) == ["foo"]


@pytest.mark.parametrize("command,expected", [
    ("uvx --with foo,bar baz", ["baz", "foo", "bar"]), ("uvx -w foo -w bar --from baz x", ["baz", "foo", "bar"]),
    ("uv run --with foo --with 'bar[a,b]>=1,<2,baz' x.py", ["foo", "bar", "baz"]),
    ("pipx run --with foo bar", ["bar", "foo"]), ("uvx --unknown-flag foo bar", ["bar", "foo"]),
    # what the tool runs is a command of its own
    ("uvx pip install foo", ["pip", "foo"]), ("uvx poetry@1.8.0 add foo", ["poetry", "foo"]),
    ("uv run pip install foo", ["foo"]), ("uv run python -m pip install foo", ["foo"]),
    ("uv run --with bar -m pip install foo", ["bar", "foo"]), ("uv run npx foo", ["foo"]),
    ("pipx run uv add foo", ["uv", "foo"]), ("uvx python -m pip install foo", ["foo"]),
])
def test_every_package_of_a_python_run_once_command_is_checked(command, expected):
    assert _names(command) == expected


@pytest.mark.parametrize("command", [
    "npm init", "npm init -y", "npm init --yes --scope @foo", "npm --prefix web init -y", "npm init -y -w packages/a",
    "npm init --init-type module -y", "npm create", "npm link", "npm link --help", "yarn init foo", "yarn create", "pnpm init",
    "pnpm link foo", "bun init foo", "bun create", "npm run create foo", "yarn run create foo", "pnpm run init foo",
    "uvx", "uvx --version", "uvx python", "uvx python3.12 x.py", "uvx python@3.13 -c pass", "uv run pytest -q",
    "uv run app.py --with foo", "uv run --extra dev pytest", "uv run python -m http.server", "uv run --package foo x",
    "uv run --with-editable . python", "uvx --from . tool", "uvx ./tool", "uv tool list", "uv tool run --help",
    "pipx list", "pipx run", "uv python install 3.12", "uv sync",
])
def test_commands_that_fetch_no_named_package(command):
    assert [name for name in _names(command) if not name.startswith(".")] == []


@pytest.mark.parametrize("command", [
    "npm create @antv", "npm init @antv/app@latest", "yarn create @antv/app", "pnpm create @antv", "bun create @antv/app",
    f"npm link {BAD}", f"npm ln foo {BAD}", f"uv run npx {BAD}", f"uvx --with foo npm install {BAD}",
    "uvx guardrails-ai@0.10.1", "uvx --from guardrails-ai==0.10.1 x", "pipx run --spec mistralai==2.4.6 x",
    "uv run --with foo,guardrails-ai==0.10.1 x.py",
])
def test_known_malware_is_blocked_for_the_other_commands_too(command, tmp_path, offline):
    assert _decide(command, tmp_path)[0].blocking


@pytest.mark.parametrize("command", [
    "npm create {}", "yarn create {}", "pnpm create {}", "bun create {}", "npm link {}", "uvx {}", "uvx --from {} x",
    "uvx --with {} x", "uv tool run {}", "uv run --with {} x.py", "pipx run {}", "pipx run --spec {} x",
])
def test_malware_that_only_osv_knows_is_refused(command, tmp_path, offline, monkeypatch):
    listed = {"foo", "create-foo"}
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda name, eco, version: [
        {"id": "MAL-1", "title": "t", "severity": "critical", "malicious": True}] if name in listed else [])
    assert _decide(command.format("foo"), tmp_path)[0].blocking
    assert not _decide(command.format("other"), tmp_path)[1]


def test_the_version_uvx_runs_is_the_one_checked(tmp_path, offline, monkeypatch):
    asked = []
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda *a: asked.append(a[2]) or [])
    for spec in ("foo@0.9.1", "foo==0.9.1", "'foo[x]@v0.9.1'"):
        assert not _decide(f"uvx {spec}", tmp_path)[1]
    assert set(asked) == {"0.9.1"}


@pytest.mark.parametrize("vulns", [None, [{"id": "CVE-1", "severity": "high", "title": "t"}]])
@pytest.mark.parametrize("command", [
    "npm create vite@latest", "npm init playwright", "yarn create next-app", "npm link my-lib", "uvx ruff check .",
    "uvx --from build pyproject-build", "uv run --with 'pytest>=8' python -m pytest", "pipx run black .",
])
def test_an_everyday_command_only_warns_for_a_cve_or_a_failed_lookup(command, vulns, tmp_path, offline, monkeypatch):
    monkeypatch.setattr("supplychain.scoring.engine.fetch_vulns", lambda *a, **k: vulns)
    decision, found = _decide(command, tmp_path)
    assert not decision.blocking and [f["action"] for f in found] == ["warn"]


@pytest.mark.parametrize("command", ["npm link my-private-lib", "npm create my-private-lib", "uvx my-private-tool"])
def test_a_name_the_registry_does_not_have_only_warns(command, tmp_path, offline, monkeypatch):
    monkeypatch.setattr("supplychain.ecosystems.metadata._http_get", lambda *a, not_found=None, **k: not_found)
    decision, found = _decide(command, tmp_path)
    assert not decision.blocking and [f["action"] for f in found] == ["warn"]


@pytest.mark.parametrize("command", [
    "npm create user/repo", "npm init git+https://h.example/r.git", "npm create foo@npm:bar@1.0.0", "bun create user/repo",
    "bun create https://github.com/user/repo", "bun create github.com/user/repo", "npm link user/repo",
    "npm link https://h.example/x.tgz", "uvx git+https://h.example/r", "uvx --from git+https://h.example/r tool",
    "uvx https://h.example/x-1.0-py3-none-any.whl", "uvx --from 'foo @ https://h.example/x.whl' foo",
    "uvx --with git+ssh://git@h.example/r tool", "uv run --with git+https://h.example/r x.py",
    "uv run --with-editable git+https://h.example/r x.py", "pipx run --spec git+https://h.example/r tool",
    "pipx run https://h.example/x.py",
])
def test_code_from_outside_the_registry_is_refused_for_create_and_uvx_too(command, tmp_path, offline):
    assert _decide(command, tmp_path)[0].blocking


def test_the_dependency_view_leaves_out_what_is_only_run():
    from prismor.runtime.store import _installed_packages

    assert _installed_packages("npm create foo; npm link foo; uvx foo; uv run --with foo x; uv add bar") == [("uv", "bar", "")]


@pytest.mark.parametrize("argv,blocked", [
    (["npm", "create", "@antv"], True), (["npm", "link", BAD], True), (["uvx", "git+https://h.example/r"], True),
    (["uvx", "ruff", "check"], False), (["pipx", "run", "black"], False), (["npm", "create", "vite@latest"], False),
])
def test_the_wrapper_checks_create_and_uvx(argv, blocked, monkeypatch, tmp_path, offline):
    test_the_wrapper_checks_the_same_commands(argv, blocked, monkeypatch, tmp_path, offline)
