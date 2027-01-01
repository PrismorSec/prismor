"""`prismor deps` checks what the lockfile resolved, also when a manifest is next to it."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from prismor.runtime.deps import read_lockfile_deps, scan_workspace

CRATES = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
PYPI = 'source = { registry = "https://pypi.org/simple" }\n'
OWN = '[[package]]\nname = "app"\nversion = "0.1.0"\n'


def _package(name: str, version: str, source: str = "") -> str:
    return f'[[package]]\nname = "{name}"\nversion = "{version}"\n{source}'


def _scan(root: Path, files: dict[str, str]) -> dict:
    for name, body in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body, encoding="utf-8")
    return scan_workspace(root, {"advisories": []})


@pytest.mark.parametrize("lock, body", [
    ("poetry.lock", _package("mistralai", "2.4.6")),
    ("uv.lock", _package("mistralai", "2.4.6", PYPI)),
])
def test_locked_version_is_checked_beside_a_manifest(tmp_path: Path, lock: str, body: str) -> None:
    """The range alone gives a name-only warning. The locked version is the known bad one."""
    result = _scan(tmp_path, {"pyproject.toml": '[project]\ndependencies = ["MistralAI>=2"]\n', lock: body})
    assert [(m["severity"], m["affected"]) for m in result["feed_matches"]] == [("critical", "mistralai@2.4.6")]
    assert result["dependencies"] == 1


def test_a_safe_locked_version_answers_the_range(tmp_path: Path) -> None:
    result = _scan(tmp_path, {
        "pyproject.toml": '[project]\ndependencies = ["mistralai>=2"]\n',
        "uv.lock": _package("mistralai", "2.4.5", PYPI),
    })
    assert result["feed_matches"] == []


def test_an_exact_pin_the_lockfile_does_not_have_is_still_checked(tmp_path: Path) -> None:
    """The lockfile is out of date; the next install takes the pin."""
    result = _scan(tmp_path, {
        "pyproject.toml": '[project]\ndependencies = ["mistralai==2.4.6"]\n',
        "uv.lock": _package("mistralai", "2.4.5", PYPI),
    })
    assert [m["severity"] for m in result["feed_matches"]] == ["critical"]


def test_requirements_file_is_not_answered_by_the_lockfile(tmp_path: Path) -> None:
    """pip does not read uv.lock."""
    result = _scan(tmp_path, {
        "requirements.txt": "mistralai>=2\n", "pyproject.toml": "[project]\n",
        "uv.lock": _package("mistralai", "2.4.5", PYPI),
    })
    assert [m["severity"] for m in result["feed_matches"]] == ["high"]


def test_workspace_member_uses_the_lockfile_at_the_root(tmp_path: Path) -> None:
    result = _scan(tmp_path, {
        "Cargo.toml": '[workspace]\nmembers = ["a"]\n',
        "a/Cargo.toml": '[dependencies]\ntime = "0.1"\n',
        "Cargo.lock": OWN + _package("time", "0.1.42", CRATES),
    })
    assert result["dependencies"] == 1


def test_every_locked_version_counts_and_only_registry_packages(tmp_path: Path) -> None:
    lock = tmp_path / "Cargo.lock"
    lock.write_text(
        OWN + _package("rand", "0.7.3", CRATES) + _package("rand", "0.8.5", CRATES)
        + _package("forked", "1.0.0", 'source = "git+https://example.com/x#abc"\n'), encoding="utf-8")
    assert [(d["name"], d["version"]) for d in read_lockfile_deps(lock)] == [("rand", "=0.7.3"), ("rand", "=0.8.5")]
    lock = tmp_path / "uv.lock"
    lock.write_text(OWN + 'source = { editable = "." }\n' + _package("idna", "3.7", PYPI), encoding="utf-8")
    assert [d["name"] for d in read_lockfile_deps(lock)] == ["idna"]
    lock = tmp_path / "poetry.lock"
    lock.write_text(
        _package("idna", "3.7") + _package("inner", "1.0", '[package.source]\ntype = "legacy"\nurl = "https://x"\n')
        + _package("local", "1.0", '[package.source]\ntype = "directory"\nurl = "../local"\n'), encoding="utf-8")
    assert [d["name"] for d in read_lockfile_deps(lock)] == ["idna", "inner"]


def test_broken_lockfile_is_reported_and_the_manifest_still_read(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"Cargo.toml": '[dependencies]\ntime = "0.1"\n', "Cargo.lock": '[[package]]\nname = "x\n'})
    assert result["dependencies"] == 1
    assert [Path(e["path"]).name for e in result["parse_errors"]] == ["Cargo.lock"]


# @mistralai/mistralai 2.2.4 is on the bundled IOC list, 2.2.5 is not.
BAD, RANGE = "@mistralai/mistralai", '{"dependencies": {"@mistralai/mistralai": "^2.0.0"}}'


def _js_lock(name: str, *versions: str) -> str:
    if name.endswith(".json"):
        return json.dumps({"packages": {"": {}, **{
            "node_modules/" + "x/node_modules/" * i + BAD: {"version": v} for i, v in enumerate(versions)}}})
    entry = {
        "yarn.lock": '"{0}@^{1}":\n  version "{1}"\n',
        "pnpm-lock.yaml": "  '{0}@{1}':\n    resolution: {{integrity: sha512-x}}\n",
        "bun.lock": '    "k{1}": ["{0}@{1}", "", {{}}, "sha512-x"],\n',
    }[name]
    return ("packages:\n" if name == "pnpm-lock.yaml" else "") + "".join(entry.format(BAD, v) for v in versions)


JS_LOCKS = ["npm-shrinkwrap.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"]


@pytest.mark.parametrize("lock", JS_LOCKS)
def test_js_lockfile_answers_the_range(tmp_path: Path, lock: str) -> None:
    bad = _scan(tmp_path, {"package.json": RANGE, lock: _js_lock(lock, "2.2.4")})
    assert [(m["severity"], m["affected"]) for m in bad["feed_matches"]] == [("critical", f"{BAD}@2.2.4")]
    assert bad["dependencies"] == 1
    assert _scan(tmp_path, {lock: _js_lock(lock, "2.2.5")})["feed_matches"] == []


@pytest.mark.parametrize("lock", JS_LOCKS)
def test_transitive_js_package_and_second_version_are_checked(tmp_path: Path, lock: str) -> None:
    result = _scan(tmp_path, {"package.json": "{}", lock: _js_lock(lock, "2.2.4", "2.2.5")})
    assert [m["affected"] for m in result["feed_matches"]] == [f"{BAD}@2.2.4"]
    assert result["dependencies"] == 2


def test_a_project_is_not_given_the_version_another_one_locked(tmp_path: Path) -> None:
    result = _scan(tmp_path, {
        "a/package.json": RANGE, "a/package-lock.json": _js_lock("package-lock.json", "2.2.5"),
        "b/package.json": RANGE, "b/package-lock.json": _js_lock("package-lock.json", "2.2.4"),
    })
    assert [m["affected"] for m in result["feed_matches"]] == [f"{BAD}@2.2.4"]
    assert result["dependencies"] == 2
