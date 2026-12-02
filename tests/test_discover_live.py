"""`prismor discover live`: agents running now, and agents in containers."""
from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace

import pytest

from prismor.runtime import discover, discover_cli


def _rows(*commands):
    return [(str(100 + i), "1", 1000, c) for i, c in enumerate(commands)]


@pytest.fixture()
def known(monkeypatch, tmp_path):
    agents = [
        SimpleNamespace(id="claude", name="Claude Code", managed=True, coverable=True),
        SimpleNamespace(id="gemini", name="Gemini CLI", managed=False, coverable=True),
    ]
    monkeypatch.setattr(discover, "discover_agents", lambda ws, **kw: agents)
    monkeypatch.setattr(discover, "_ps_exes", lambda: {})
    return tmp_path


def test_matches_program_names_including_behind_an_interpreter(monkeypatch, known):
    monkeypatch.setattr(discover, "_ps_rows", lambda: _rows(
        "/Users/a/.local/bin/claude --resume",
        "node /usr/lib/node_modules/@google/gemini-cli/bin/gemini",
        "node --inspect /opt/x/gemini.js",
        "vim notes-about-claude.md",              # mentions it, is not it
        "grep claude",                            # so does grep
        "python -m prismor.runtime.cli discover",
    ))
    found = {a.id: a for a in discover.live_agents(known)}
    assert set(found) == {"claude", "gemini"}
    assert found["claude"].processes == 1 and found["claude"].managed
    assert found["gemini"].processes == 2 and found["gemini"].shadow


def test_executable_paths_with_spaces(monkeypatch, known):
    code = "/Users/a/Library/Application Support/Claude/claude-code/2.1/claude.app/Contents/MacOS/claude"
    helper = "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper"
    bot = "/Applications/Gemini Bot.app/Contents/MacOS/Gemini Bot"
    monkeypatch.setattr(discover, "_ps_rows", lambda: _rows(
        code + " --output-format stream-json", helper + " --type=gpu",
        "/Applications/Claude.app/Contents/MacOS/Claude", bot))
    monkeypatch.setattr(discover, "_ps_exes", lambda: {
        "100": code, "101": helper, "102": "/Applications/Claude.app/Contents/MacOS/Claude", "103": bot})
    # Claude Code run by the desktop app counts; the chat app, its helpers and a lookalike do not.
    assert [(a.id, a.processes) for a in discover.live_agents(known)] == [("claude", 1)]


def test_an_interpreter_under_a_path_with_spaces_still_names_its_script():
    node = "/Users/a/Library/Application Support/x/node"
    assert discover._program(node + " /opt/bin/gemini", node) == "gemini"


def test_nothing_running_is_empty(monkeypatch, known):
    monkeypatch.setattr(discover, "_ps_rows", lambda: _rows("/bin/zsh", "vim x"))
    assert discover.live_agents(known) == []


def _docker(monkeypatch, stdout=None, error=None):
    monkeypatch.setattr(discover.shutil, "which", lambda name: "/usr/bin/docker")

    def run(cmd, **kw):
        if error:
            raise error
        return SimpleNamespace(stdout=stdout)

    monkeypatch.setattr(subprocess, "run", run)


def test_containers_match_whole_words_only(monkeypatch):
    _docker(monkeypatch, "dev\tghcr.io/acme/aider:latest\t\"aider --model x\"\n"
                         "scan\talpine:3\t\"/bin/scan --all\"\n"      # `cn` must not match `scan`
                         "pg\tpostgres:16\t\"postgres -c cursor_tuple_fraction=1\"\n"
                         "reg\tlocalhost:5000/claude-code:1\t\"sh\"\n"
                         "web\tnginx\t\"nginx -g daemon\"\n")
    found = discover.container_agents()
    assert [(c.container, c.agent) for c in found] == [("dev", "aider"), ("reg", "claude")]


def test_docker_missing_or_failing_is_quiet(monkeypatch):
    monkeypatch.setattr(discover.shutil, "which", lambda name: None)
    assert discover.container_agents() == []
    _docker(monkeypatch, error=subprocess.TimeoutExpired("docker", 5))
    assert discover.container_agents() == []


def test_live_is_not_part_of_the_report_or_the_signed_inventory(monkeypatch, tmp_path):
    monkeypatch.setattr(discover, "_ps_rows", lambda: pytest.fail("report must not probe processes"))
    monkeypatch.setattr(discover, "_gateway_servers", lambda: {})
    report = discover.build_report(tmp_path, scan_files=False)
    assert "live_agents" not in json.dumps(report)


def test_cli_json_marks_shadow(monkeypatch, known, capsys):
    monkeypatch.setattr(discover, "_ps_rows", lambda: _rows("gemini"))
    monkeypatch.setattr(discover, "container_agents", lambda: [])
    discover_cli.discover_live(known, as_json=True)
    out = json.loads(capsys.readouterr().out)
    assert out["live_agents"][0]["id"] == "gemini" and out["live_agents"][0]["shadow"] is True
