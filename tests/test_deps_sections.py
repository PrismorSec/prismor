"""`prismor deps` must read every section a package manager installs from."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from prismor.runtime.deps import (
    ManifestParseError, check_floating_ranges, parse_dependencies, scan_workspace,
)


def _cargo(tmp_path: Path, body: str) -> list[tuple[str, str]]:
    manifest = tmp_path / "Cargo.toml"
    manifest.write_text(body, encoding="utf-8")
    return [(d["name"], d["version"]) for d in parse_dependencies(manifest, "cargo")]


@pytest.mark.parametrize("body", [
    '[dependencies]\nserde = "=1.0.1"\n',
    '[dependencies]\nserde = { features = ["derive"], version = "=1.0.1" }\n',
    '[dependencies]\nserde.version = "=1.0.1"\n',
    '[dependencies.serde]\nversion = "=1.0.1"\nfeatures = ["derive"]\n',
    '[dev-dependencies]\nserde = "=1.0.1"\n',
    '[build-dependencies]\nserde = "=1.0.1"\n',
    '[workspace.dependencies]\nserde = "=1.0.1"\n',
    "[target.'cfg(unix)'.dependencies]\nserde = \"=1.0.1\"\n",
    "[target.'cfg(unix)'.dev-dependencies.serde]\nversion = \"=1.0.1\"\n",
    '[dependencies]\nshort = { package = "serde", version = "=1.0.1" }\n',
])
def test_cargo_reads_every_section_and_spelling(tmp_path: Path, body: str) -> None:
    assert _cargo(tmp_path, body) == [("serde", "=1.0.1")]


def test_cargo_leaves_out_what_is_not_a_registry_version(tmp_path: Path) -> None:
    """A path, git or inherited dependency has no version to check, and other
    tables that hold a ``version`` are not dependencies."""
    assert _cargo(
        tmp_path,
        '[package]\nname = "app"\nversion = "0.1.0"\n'
        '[dependencies]\nlocal = { path = "../local" }\nforked = { git = "https://example.com/x" }\n'
        'shared = { workspace = true }\n'
        '[package.metadata.tool]\nversion = "9"\n'
        '[features]\ndefault = ["local"]\n',
    ) == []


def test_cargo_reads_an_inline_table_over_several_lines(tmp_path: Path) -> None:
    """TOML 1.1, which Cargo 1.94 accepts: newlines and a trailing comma."""
    if sys.version_info < (3, 15):
        pytest.importorskip("tomli", minversion="2.4.0")
    body = '[dependencies]\ntime = "=0.1.42"\nserde = {\n    version = "=1.0.1",\n}\n'
    assert _cargo(tmp_path, body) == [("time", "=0.1.42"), ("serde", "=1.0.1")]


def test_invalid_cargo_toml_is_reported(tmp_path: Path) -> None:
    with pytest.raises(ManifestParseError):
        _cargo(tmp_path, '[dependencies]\nserde = "1\n')
    assert scan_workspace(tmp_path, {})["parse_errors"]


def test_npm_optional_dependencies_are_read(tmp_path: Path) -> None:
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({
        "dependencies": {"a": "1.0.0"},
        "optionalDependencies": {"fsevents": "^2.3.3"},
        "peerDependencies": {"react": ">=16"},
    }), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    found = {d["name"]: d["version"] for d in parse_dependencies(manifest, "npm")}
    assert found == {"a": "1.0.0", "fsevents": "^2.3.3"}
    assert [f["name"] for f in check_floating_ranges(tmp_path)] == ["fsevents"]
