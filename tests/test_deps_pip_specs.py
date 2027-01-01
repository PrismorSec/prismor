"""PEP 508 extras and PEP 440 specifiers in pip manifests (issue #391).

A dependency declared with extras must still reach vulnerability and
supply-chain scanning, and its version specifier must survive intact: an
advisory range like ``== 41.0.0rc1`` cannot be matched against a version that
was silently truncated to ``41.0.0``.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from prismor.runtime.deps import ManifestParseError, check_against_ioc, parse_dependencies


def _write(ws: Path, name: str, body: str) -> Path:
    path = ws / name
    path.write_text(body, encoding="utf-8")
    return path


def _by_name(deps: list[dict[str, str]]) -> dict[str, str]:
    return {d["name"]: d["version"] for d in deps}


# --- pyproject.toml ---------------------------------------------------------


def test_pyproject_extras_dependency_is_not_dropped(tmp_path: Path) -> None:
    """A package declared with extras must still be reported."""
    manifest = _write(
        tmp_path,
        "pyproject.toml",
        '[project]\ndependencies = [\n'
        '    "requests[security]>=2.28",\n'
        '    "urllib3[socks,brotli]>=1.26.5",\n'
        ']\n',
    )
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {"requests": ">=2.28", "urllib3": ">=1.26.5"}


def test_pyproject_plain_dependency_still_parses(tmp_path: Path) -> None:
    """The benign lookalike: no extras, unchanged behaviour."""
    manifest = _write(
        tmp_path,
        "pyproject.toml",
        '[project]\ndependencies = [\n    "flask",\n    "cryptography==41.0.0rc1",\n]\n',
    )
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {"flask": "", "cryptography": "==41.0.0rc1"}


@pytest.mark.parametrize("body", [
    'dependencies = ["requests==2.19.0", "flask==0.5"]\n',
    'dependencies = ["requests==2.19.0",\n  "flask==0.5"]\n[tool.x]\nk = [\n  "not-a-dep",\n]\n',
    'dependencies = [\n  "requests==2.19.0", "flask==0.5",\n]\n',
    'dependencies = [\n  "requests==2.19.0; python_version < \'4\'",\n  "flask (==0.5)",\n]\n',
    'dependencies = ["requests==2.19.0"]\n[project.optional-dependencies]\nweb = ["flask==0.5"]\n',
    'dependencies = ["requests==2.19.0"]\n[dependency-groups]\n'
    'web = ["flask==0.5", {include-group = "x"}]\nx = []\n',
], ids=["one-line", "bracket-on-item-line", "two-per-line", "marker-and-parens", "extras", "groups"])
def test_pyproject_finds_every_pin_however_it_is_laid_out(tmp_path: Path, body: str) -> None:
    manifest = _write(tmp_path, "pyproject.toml", "[project]\n" + body)
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {"requests": "==2.19.0", "flask": "==0.5"}


def test_pyproject_one_line_malicious_pin_is_reported(tmp_path: Path) -> None:
    """The scan said a project with this pin had no dependencies at all."""
    manifest = _write(tmp_path, "pyproject.toml", '[project]\ndependencies = ["mistralai==2.4.6"]\n')
    matches = check_against_ioc(parse_dependencies(manifest, "pip"))
    assert [m["severity"] for m in matches] == ["critical"]


def test_pyproject_tool_environment_dependencies_still_parse(tmp_path: Path) -> None:
    """Unchanged behaviour: a Hatch environment's own ``dependencies`` array is read."""
    manifest = _write(
        tmp_path, "pyproject.toml", '[tool.hatch.envs.test]\ndependencies = [\n  "flask==0.5",\n]\n')
    assert _by_name(parse_dependencies(manifest, "pip")) == {"flask": "==0.5"}


def test_pyproject_dependencies_in_an_array_of_tables_still_parse(tmp_path: Path) -> None:
    manifest = _write(tmp_path, "pyproject.toml", '[[tool.x.env]]\ndependencies = [\n  "flask==0.5",\n]\n')
    assert _by_name(parse_dependencies(manifest, "pip")) == {"flask": "==0.5"}


@pytest.mark.parametrize("body", [
    'dependencies = ["flask==0.5"\n',
    pytest.param("x = " + "9" * 5000 + "\n", marks=pytest.mark.skipif(
        not hasattr(sys, "get_int_max_str_digits"), reason="this Python has no integer length limit")),
], ids=["unclosed", "huge-integer"])
def test_pyproject_broken_toml_is_an_error_not_zero_dependencies(tmp_path: Path, body: str) -> None:
    """A huge integer raises a bare ValueError, which would stop the whole scan."""
    manifest = _write(tmp_path, "pyproject.toml", "[project]\n" + body)
    with pytest.raises(ManifestParseError):
        parse_dependencies(manifest, "pip")


# --- requirements.txt ------------------------------------------------------


def test_requirements_range_keeps_its_upper_bound(tmp_path: Path) -> None:
    """A space after the comma cut the range down to ``>=2.0,``."""
    manifest = _write(tmp_path, "requirements.txt", "flask >=2.0, <3  # web\nrequests (>=2.32,<3)\n")
    assert _by_name(parse_dependencies(manifest, "pip")) == {"flask": ">=2.0, <3", "requests": ">=2.32,<3"}


def test_requirements_extras_keep_their_version(tmp_path: Path) -> None:
    """Extras must not blank out the specifier, or the range check is skipped."""
    manifest = _write(
        tmp_path,
        "requirements.txt",
        "requests[security]>=2.28\nurllib3[socks]>=1.26.5\n",
    )
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {"requests": ">=2.28", "urllib3": ">=1.26.5"}


def test_requirements_operator_may_have_surrounding_whitespace(tmp_path: Path) -> None:
    """pip accepts a space around the operator: 'name == version' is valid.

    Regression: dropping the \\s* after the operator run made the version
    become the literal "==" for this shape, downgrading an exact-range
    advisory match to a name-only one (review by Ar9av on #391's PR).
    """
    manifest = _write(
        tmp_path,
        "requirements.txt",
        "mistralai == 2.4.6\n",
    )
    found = parse_dependencies(manifest, "pip")
    assert len(found) == 1
    assert found[0]["name"] == "mistralai"
    assert "2.4.6" in found[0]["version"]
    assert found[0]["version"] != "=="


def test_requirements_operator_whitespace_with_extras(tmp_path: Path) -> None:
    """Same spacing case, combined with extras, matching Ar9av's report."""
    manifest = _write(
        tmp_path,
        "requirements.txt",
        "mistralai[agents] == 2.4.6\n",
    )
    found = parse_dependencies(manifest, "pip")
    assert len(found) == 1
    assert found[0]["name"] == "mistralai"
    assert "2.4.6" in found[0]["version"]
    assert found[0]["version"] != "=="


def test_requirements_pep440_prerelease_and_postrelease_survive(tmp_path: Path) -> None:
    """rc/post tags are part of the version; truncating them corrupts matching."""
    manifest = _write(
        tmp_path,
        "requirements.txt",
        "cryptography==41.0.0rc1\ndjango>=4.2.0.post1\n",
    )
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {"cryptography": "==41.0.0rc1", "django": ">=4.2.0.post1"}


def test_requirements_environment_marker_is_not_part_of_the_version(tmp_path: Path) -> None:
    """A marker after ';' must not leak into the version specifier."""
    manifest = _write(
        tmp_path,
        "requirements.txt",
        "tomli>=1.1.0; python_version < '3.11'\n",
    )
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {"tomli": ">=1.1.0"}


def test_requirements_comments_and_flags_are_still_skipped(tmp_path: Path) -> None:
    """Unchanged behaviour: comment lines and '-r'/'-e' flags are not packages."""
    manifest = _write(
        tmp_path,
        "requirements.txt",
        "# pinned for CI\n-r base.txt\n-e .\n\nflask==3.0.0\n",
    )
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {"flask": "==3.0.0"}


def test_requirements_spaced_operator_keeps_its_version(tmp_path: Path) -> None:
    """pip accepts whitespace around the operator; the version must survive it.

    Without the ``\\s*`` after the operator the capture stops at the space and
    the version becomes a bare ``"=="``, which drops an exact IOC match down to
    a name-only verdict.
    """
    manifest = _write(
        tmp_path,
        "requirements.txt",
        "flask == 2.0\nrequests [security] >= 2.28\nnumpy== 1.26.0\n",
    )
    found = _by_name(parse_dependencies(manifest, "pip"))
    assert found == {
        "flask": "== 2.0",
        "requests": ">= 2.28",
        "numpy": "== 1.26.0",
    }
