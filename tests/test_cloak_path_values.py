"""A filesystem path registered with cloak (`~/.claude` from an env file) is
config: it was masked in every command output and blocked reads of files that
mention it. Every copy of the classifier must agree."""
from __future__ import annotations

import importlib.util
import shutil
import subprocess
from pathlib import Path

import pytest

from prismor.runtime.cloaking import encoded
from prismor.runtime.cloaking.runtime import is_scrubbable_secret

HOOKS = Path(__file__).resolve().parents[1] / "prismor" / "runtime" / "cloaking" / "hooks"


def _hermes():
    path = HOOKS.parent / "hermes_plugin_entry.py"
    spec = importlib.util.spec_from_file_location("hermes_path_check", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod._is_scrubbable_secret


def _bash(fn: str, src: str):
    def check(v: str) -> bool:
        script = (f"source {src} >/dev/null 2>&1; {fn} \"$1\"" if src.endswith("_patterns.sh") else
                  f"eval \"$(sed -n '/^{fn}() {{/,/^}}/p' {src})\"; {fn} \"$1\"")
        return subprocess.run(["bash", "-c", script, "_", v]).returncode == 0
    return check


def _perl(v: str) -> bool:
    # The recloak hook's inline rule, run the same way: skip -> not masked.
    src = (HOOKS / "recloak-mcp.sh").read_text()
    rule = next(line for line in src.splitlines() if "filesystem path is config" in line)
    pattern = rule.split("m{", 1)[1].rsplit("};", 1)[0]
    out = subprocess.run(["perl", "-e", f'print(($ARGV[0] =~ m{{{pattern}}}) ? 0 : 1)', v],
                         capture_output=True, text=True).stdout
    return out == "1"


CHECKS = [is_scrubbable_secret, encoded._scrubbable, _hermes(),
          _bash("prismor_scrubbable", str(HOOKS / "_patterns.sh")),
          _bash("_prismor_scrubbable", str(HOOKS / "scrub-stream.sh"))]

PATHS = ["~/.claude", "~/.config/gh/hosts.yml", "./data/cache", "../shared/x.db",
         "/Users/me/.claude/settings.json", "/home/ubuntu/.ssh/id_ed25519", "/etc/ssl/key.pem",
         "C:\\tools\\bin", "D:/work/agent"]
SECRETS = ["sk-abcdefghijklmnop1234", "ghp_aBcD1234eFgH5678iJkL",
           "/AbCd+ef9GhIjKlMnOpQrStUvWxYz012345/678=",   # base64 key starting with /
           "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
           "/api/v1/hooks/T000B000XXXXXXXXXXXX"]           # token-bearing route, unknown root


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("value", PATHS)
def test_path_values_are_config(check, value):
    assert not check(value)


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("value", SECRETS)
def test_secrets_still_masked(check, value):
    assert check(value)


@pytest.mark.skipif(not shutil.which("perl"), reason="perl not installed")
def test_recloak_perl_rule_matches():
    assert [_perl(v) for v in PATHS] == [False] * len(PATHS)
    assert [_perl(v) for v in SECRETS] == [True] * len(SECRETS)
