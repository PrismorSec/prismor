"""Supply-chain coverage: expanded typosquat lists and gem/composer/maven installs."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from supplychain.ecosystems.detector import detect_install
from supplychain.scoring import osv_lookup
from supplychain.scoring.typosquat import (
    ECOSYSTEM_REGISTRY,
    POPULAR_PACKAGES,
    _REGISTRY_LISTS,
    check_typosquat,
)


# ── typosquat: lists ────────────────────────────────────────────────────

def test_lists_are_meaningfully_sized():
    sizes = {reg: len(set(names)) for reg, names in _REGISTRY_LISTS.items()}
    assert sizes["npm"] >= 250
    assert sizes["pypi"] >= 250
    assert sizes["crates"] >= 200
    assert sizes["go"] >= 150
    assert min(sizes["rubygems"], sizes["packagist"], sizes["maven"]) >= 60


@pytest.mark.parametrize("registry", sorted(_REGISTRY_LISTS))
def test_no_popular_package_flags_itself_or_a_sibling(registry):
    eco = next(e for e, r in ECOSYSTEM_REGISTRY.items() if r == registry)
    flagged = [n for n in _REGISTRY_LISTS[registry] if check_typosquat(n, eco)]
    assert flagged == []


def test_every_ecosystem_label_has_a_list():
    for eco in ("npm", "pnpm", "yarn", "bun", "pip", "uv", "pypi", "cargo", "go",
                "gem", "composer", "maven"):
        assert POPULAR_PACKAGES[eco], eco


# ── typosquat: known squats are caught ──────────────────────────────────

@pytest.mark.parametrize("name,eco,target", [
    ("reqeusts", "pip", "requests"),
    ("requets", "pypi", "requests"),
    ("colourama", "pip", "colorama"),
    ("urlib3", "pip", "urllib3"),
    ("python3-dateutil", "pip", "python-dateutil"),   # 2019 PyPI squat
    ("pythondateutil", "pip", "python-dateutil"),
    ("beautifulsoup", "pip", "beautifulsoup4"),
    ("djanga", "pip", "django"),
    ("lodahs", "npm", "lodash"),
    ("loadsh", "npm", "lodash"),
    ("crossenv", "npm", "cross-env"),                 # 2017 npm squat
    ("cross-env.js", "npm", "cross-env"),
    ("electorn", "npm", "electron"),
    ("mongose", "npm", "mongoose"),
    ("jquerry", "yarn", "jquery"),
    ("axois", "pnpm", "axios"),
    ("tokioo", "cargo", "tokio"),
    ("serde-jsom", "cargo", "serde_json"),
    ("github.com/strechr/testify", "go", "github.com/stretchr/testify"),
    ("github.com/boltdb-go/bolt", "go", "github.com/boltdb/bolt"),   # 2025 Go squat
    ("github.com/gin-gonik/gin", "go", "github.com/gin-gonic/gin"),
    ("nokogirl", "gem", "nokogiri"),
    ("rspec-rials", "gem", "rspec-rails"),
    ("laravell/framework", "composer", "laravel/framework"),
    ("guzzelhttp/guzzle", "composer", "guzzlehttp/guzzle"),
    ("com.fasterxm1.jackson.core:jackson-databind", "maven",
     "com.fasterxml.jackson.core:jackson-databind"),
])
def test_known_typosquats_flagged(name, eco, target):
    assert check_typosquat(name, eco) == target


# ── typosquat: legit packages are not flagged ───────────────────────────

@pytest.mark.parametrize("name,eco", [
    # popular packages themselves, and PEP 503 / crates.io spellings of them
    ("requests", "pip"), ("Django", "pip"), ("python_dateutil", "pip"),
    ("PyYAML", "pip"), ("serde-json", "cargo"), ("react", "npm"),
    ("cross-env", "npm"), ("colorama", "pip"),
    # one edit from a popular name, but popular in their own right
    ("chai", "npm"), ("preact", "npm"), ("safer-buffer", "npm"), ("bowser", "npm"),
    ("pypdf2", "pip"), ("tomli-w", "pip"), ("authlib", "pip"), ("mysql", "gem"),
    # short names have too many real neighbours to judge
    ("vuex", "npm"), ("six", "pip"), ("pgx", "npm"), ("rack", "gem"),
    # legit packages near popular ones
    ("numba", "pip"), ("aiofiles", "pip"), ("requests-mock", "pip"),
    ("react-dom-factories", "npm"), ("tokio-postgres", "cargo"),
    ("regex-syntax", "cargo"),
    # trusted npm scopes
    ("@radix-ui/react-id", "npm"), ("@types/babel__core", "npm"),
    # go: same-owner siblings and major-version suffixes
    ("golang.org/x/image", "go"), ("golang.org/x/vuln", "go"),
    ("github.com/redis/go-redis/v9", "go"), ("github.com/gin-contrib/cors", "go"),
    ("github.com/google/uuid@v1.6.0", "go"),
    # namespaced siblings
    ("symfony/http-client", "composer"), ("laravel/breeze", "composer"),
    ("org.springframework:spring-beans", "maven"),
    ("org.slf4j:slf4j-simple", "maven"),
    ("my-custom-xyz-lib", "npm"),
])
def test_legit_packages_not_flagged(name, eco):
    assert check_typosquat(name, eco) is None


def test_bounded_distance_matches_full_distance():
    import random

    from supplychain.scoring.typosquat import _bounded_distance, _edit_distance

    rng = random.Random(555)
    for _ in range(3000):
        a = "".join(rng.choice("abcd") for _ in range(rng.randint(0, 9)))
        b = "".join(rng.choice("abcd") for _ in range(rng.randint(0, 9)))
        for limit in (0, 1, 2, 3):
            full = _edit_distance(a, b)
            assert _bounded_distance(a, b, limit) == min(full, limit + 1), (a, b, limit)


def test_unknown_ecosystem_is_ignored():
    assert check_typosquat("reqeusts", "nuget") is None


# ── install detection: RubyGems ─────────────────────────────────────────

def test_gem_install():
    ev = detect_install(["gem", "install", "rails"])
    assert ev.ecosystem == "gem"
    assert [(p.name, p.version) for p in ev.packages] == [("rails", "")]


def test_gem_install_with_version_flag():
    ev = detect_install(["gem", "install", "nokogiri", "-v", "1.15.4"])
    assert [(p.name, p.version) for p in ev.packages] == [("nokogiri", "1.15.4")]
    ev = detect_install(["gem", "install", "nokogiri", "--version=1.15.4"])
    assert ev.packages[0].version == "1.15.4"


def test_gem_install_colon_version_and_range():
    ev = detect_install(["gem", "install", "rails:7.1.3"])
    assert [(p.name, p.version) for p in ev.packages] == [("rails", "7.1.3")]
    ev = detect_install(["gem", "install", "rails", "-v", "~> 7.1"])
    assert ev.packages[0].version == ""


def test_gem_remote_flag_does_not_eat_package():
    # gem's -r is --remote (no value) -- unlike pip's -r FILE.
    ev = detect_install(["gem", "install", "-r", "rails"])
    assert [p.name for p in ev.packages] == ["rails"]


def test_gem_custom_source():
    ev = detect_install(["gem", "install", "rails", "--source", "https://gems.evil.example"])
    assert ev.custom_registry == "https://gems.evil.example"
    assert [p.name for p in ev.packages] == ["rails"]


def test_bundle_add():
    ev = detect_install(["bundle", "add", "sidekiq", "--version", "7.2.0", "--group", "dev"])
    assert ev.ecosystem == "gem"
    assert [(p.name, p.version) for p in ev.packages] == [("sidekiq", "7.2.0")]


def test_bundle_add_from_vcs_is_not_registry():
    ev = detect_install(["bundle", "add", "mygem", "--github", "someone/mygem"])
    assert [(p.name, p.source) for p in ev.packages] == [("mygem", "git")]


@pytest.mark.parametrize("args, expected", [
    # Without a crate name the URL or path is all there is to report: an empty
    # list would run the install unchecked.
    (["install", "--git", "https://github.com/x/y"], [("https://github.com/x/y", "git")]),
    (["install", "--git=https://github.com/x/y"], [("https://github.com/x/y", "git")]),
    (["add", "y", "--git", "https://github.com/x/y", "--branch", "main"], [("y", "git")]),
    (["install", "--bin", "--git", "https://github.com/x/y", "y"], [("y", "git")]),
    (["install", "--path", "crates/foo"], [("crates/foo", "local")]),
    (["install", "--path=crates/foo"], [("crates/foo", "local")]),
    (["add", "foo", "--path", "../foo"], [("foo", "local")]),
])
def test_cargo_git_and_path_are_reported_as_sources(args, expected):
    ev = detect_install(["cargo", *args])
    assert [(p.name, p.source) for p in ev.packages] == expected


@pytest.mark.parametrize("args", [
    ["add", "foo", "--registry", "corp"],
    ["install", "--index", "corp", "foo"],
    ["install", "--index=corp", "foo"],
])
def test_cargo_custom_registry(args):
    ev = detect_install(["cargo", *args])
    assert ev.custom_registry == "corp"
    assert [p.name for p in ev.packages] == ["foo"]


def test_cargo_config_value_is_not_skipped():
    # `--config` can point crates.io somewhere else, so its value is still checked.
    ev = detect_install(["cargo", "install", "foo", "--config", "source.crates-io.replace-with='x'"])
    assert [p.name for p in ev.packages] == ["foo", "source.crates-io.replace-with='x'"]


def test_cargo_install_version_flag_pins_every_crate():
    ev = detect_install(["cargo", "install", "ripgrep", "--version", "13.0.0"])
    assert [(p.name, p.version) for p in ev.packages] == [("ripgrep", "13.0.0")]
    ev = detect_install(["cargo", "install", "a", "b", "--vers=1.0.0"])
    assert [(p.name, p.version) for p in ev.packages] == [("a", "1.0.0"), ("b", "1.0.0")]
    # A range stays on raw, so the scorer still sees that no exact version was asked for.
    ev = detect_install(["cargo", "install", "ripgrep", "--version", "~13"])
    assert [(p.raw, p.version) for p in ev.packages] == [("ripgrep@~13", "")]


@pytest.mark.parametrize("argv", [
    # These change what code is fetched or run, so their value is not skipped.
    ["go", "install", "-toolexec", "VALUE", "ex.com/x"],
    ["go", "get", "-modfile", "VALUE", "ex.com/x"],
    ["go", "install", "-overlay", "VALUE", "ex.com/x"],
    ["npm", "install", "--globalconfig", "VALUE", "x"],
    ["npm", "install", "--proxy", "VALUE", "x"],
    ["npm", "install", "--script-shell", "VALUE", "x"],
    ["pnpm", "add", "--pnpmfile", "VALUE", "x"],
    ["yarn", "add", "--use-yarnrc", "VALUE", "x"],
    ["bun", "add", "--config", "VALUE", "x"],
])
def test_values_that_change_the_code_are_still_checked(argv):
    assert [p.name for p in detect_install(argv).packages] == ["VALUE", argv[-1]]


@pytest.mark.parametrize("argv", [
    # The second flag can be the value of the first, so the last word is checked.
    ["npm", "install", "--script-shell", "--omit", "x"],
    ["npm", "install", "--omit", "--omit", "x"],
    ["npm", "install", "--save-prefix", "--script-shell", "--omit", "x"],
    ["npm", "install", "--unlisted", "--registry", "x"],
    ["npm", "install", "--no-cpu", "--omit", "x"],
    ["pnpm", "add", "--allow-build", "--filter", "x"],
    ["yarn", "add", "--use-yarnrc", "--cwd", "x"],
    ["bun", "add", "--env-file", "--cwd", "x"],
    ["go", "install", "-toolexec", "-tags", "x"],
    # Everything after `--` is a package.
    ["npm", "install", "--", "y", "--omit", "x"],
])
def test_word_after_two_flags_is_still_checked(argv):
    assert detect_install(argv).packages[-1].name == "x"


@pytest.mark.parametrize("args, raw", [
    # npm picks the version: --tag for a bare name, --before for any name without
    # an exact version. Neither is an exact version, even when it looks like one.
    ("--tag beta x", "x@beta"),
    ("x --tag=1.2.3", "x@1.2.3"),
    ("--tag beta x@latest", "x@latest"),
    ("--tag beta x@1.2.3", "x@1.2.3"),
    ("--before 2024-01-01 x", "x@before 2024-01-01"),
    ("--before=2024-01-01 x@latest", "x@before 2024-01-01"),
    ("--before 2024-01-01 --tag latest x", "x@before 2024-01-01"),
    ("--tag=latest --before=2024-01-01 x", "x@before 2024-01-01"),
    ("--before 2024-01-01 x@1.2.3", "x@1.2.3"),
])
def test_npm_tag_and_before(args, raw):
    (spec,) = detect_install(["npm", "install", *args.split()]).packages
    exact = "x@1.2.3" in args.split()
    assert (spec.raw, spec.name, spec.version) == (raw, "x", "1.2.3" if exact else "")


@pytest.mark.parametrize("argv", [
    ["npm", "install", "--reg", "https://r.example", "x"],
    ["npm", "install", "--ignore-scripts", "--registry", "https://r.example", "x"],
    ["pnpm", "add", "-D", "--registry", "https://r.example", "x"],
    ["yarn", "add", "--exact", "--registry", "https://r.example", "x"],
    ["bun", "add", "--dev", "--registry", "https://r.example", "x"],
])
def test_js_custom_registry(argv):
    ev = detect_install(argv)
    assert ev.custom_registry == "https://r.example"
    assert [p.name for p in ev.packages] == ["x"]


def test_bundle_install_is_not_a_package_install():
    assert detect_install(["bundle", "install"]) is None


# ── install detection: Composer ─────────────────────────────────────────

def test_composer_require():
    ev = detect_install(["composer", "require", "monolog/monolog"])
    assert ev.ecosystem == "composer"
    assert [(p.name, p.version) for p in ev.packages] == [("monolog/monolog", "")]


@pytest.mark.parametrize("argv,version", [
    (["composer", "require", "monolog/monolog:3.5.0"], "3.5.0"),
    (["composer", "require", "monolog/monolog=3.5.0"], "3.5.0"),
    (["composer", "require", "monolog/monolog", "3.5.0"], "3.5.0"),
    (["composer", "require", "monolog/monolog:v3.5.0"], "3.5.0"),
    (["composer", "require", "monolog/monolog:^3.5"], ""),
])
def test_composer_versions(argv, version):
    ev = detect_install(argv)
    assert [(p.name, p.version) for p in ev.packages] == [("monolog/monolog", version)]


def test_composer_global_dev_and_platform_packages():
    ev = detect_install(["composer", "global", "require", "--dev", "phpunit/phpunit", "ext-json"])
    assert [p.name for p in ev.packages] == ["phpunit/phpunit"]
    ev = detect_install(["composer", "require", "-d", "app", "Laravel/Sanctum"])
    assert [p.name for p in ev.packages] == ["laravel/sanctum"]


def test_composer_install_is_not_a_package_install():
    assert detect_install(["composer", "install"]) is None


# ── install detection: Maven ────────────────────────────────────────────

def test_mvn_dependency_get():
    ev = detect_install(["mvn", "-q", "dependency:get",
                         "-Dartifact=org.apache.logging.log4j:log4j-core:2.14.1"])
    assert ev.ecosystem == "maven"
    assert [(p.name, p.version) for p in ev.packages] == [
        ("org.apache.logging.log4j:log4j-core", "2.14.1")]


def test_mvn_dependency_get_split_coordinates_and_repo():
    ev = detect_install(["./mvnw", "dependency:get", "-DgroupId=com.google.guava",
                         "-DartifactId=guava", "-Dversion=33.0-jre",
                         "-DremoteRepositories=https://repo.evil.example/maven2"])
    assert [(p.name, p.version) for p in ev.packages] == [("com.google.guava:guava", "33.0-jre")]
    assert ev.custom_registry == "https://repo.evil.example/maven2"


def test_mvn_build_is_not_an_install():
    assert detect_install(["mvn", "clean", "install"]) is None
    assert detect_install(["gradle", "build"]) is None


# ── existing ecosystems unchanged ───────────────────────────────────────

def test_pip_requirement_flag_still_consumes_value():
    ev = detect_install(["pip", "install", "-r", "requirements.txt", "flask"])
    assert [p.name for p in ev.packages] == ["flask"]


def test_iter_install_argvs_strips_shell_redirections():
    from prismor.runtime.policy_engine import _iter_install_argvs

    # Bare `npm install 2>&1` must not treat `2>&1` as an npm package (#1069).
    argvs = _iter_install_argvs("npm install 2>&1")
    assert argvs == [["npm", "install"]]
    ev = detect_install(argvs[0])
    assert ev is None or ev.packages == []

    # Package install with multiple redirection forms keeps only real packages.
    argvs2 = _iter_install_argvs("npm install lodash >/dev/null 2>&1 && pip install 'requests>=2.31.0' > /tmp/out.log 2>&1")
    assert argvs2 == [["npm", "install", "lodash"], ["pip", "install", "requests>=2.31.0"]]
    assert [p.name for p in detect_install(argvs2[0]).packages] == ["lodash"]
    assert [p.name for p in detect_install(argvs2[1]).packages] == ["requests"]


# ── OSV wiring ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("eco,osv", [
    ("gem", "RubyGems"), ("composer", "Packagist"), ("maven", "Maven"),
    ("npm", "npm"), ("pip", "PyPI"), ("cargo", "crates.io"), ("go", "Go"),
])
def test_osv_ecosystem_names(eco, osv):
    assert osv_lookup._osv_ecosystem(eco) == osv


def test_osv_query_uses_packagist_name():
    captured = {}

    def fake_post(url, body, timeout=4):
        captured.update(body)
        return {"vulns": []}

    osv_lookup._CACHE.clear()
    with patch.object(osv_lookup, "_post_json", fake_post):
        osv_lookup.fetch_vulns("monolog/monolog", "composer", "1.0.0")
    assert captured["package"] == {"name": "monolog/monolog", "ecosystem": "Packagist"}
    osv_lookup._CACHE.clear()


# ── end to end through the hook policy engine ──────────────────────────

@pytest.mark.parametrize("command,needle", [
    ("gem install nokogirl", "nokogiri"),
    ("composer require laravell/framework", "laravel/framework"),
    ("pip install colourama", "colorama"),
])
def test_policy_engine_flags_typosquat_installs(tmp_path, command, needle):
    from prismor.runtime.policy_engine import PolicyEngine

    engine = PolicyEngine(workspace=tmp_path)
    engine.supply_chain_install_check = True
    with patch("supplychain.scoring.engine.fetch_vulns", return_value=[]), \
         patch("supplychain.ecosystems.metadata._http_get", return_value=None), \
         patch("supplychain.scoring.safe_version.recommend_safe_version", return_value=None):
        findings = engine._check_supply_chain(command, 0, "")
    assert findings, command
    assert any(needle in (f.get("remediation") or "") for f in findings)
