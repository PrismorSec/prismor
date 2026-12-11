"""A proxy on its own neutral workspace still reads the scripts the agent runs.

Without ``--workspace <repo>`` the proxy judged ``bash deploy.sh`` against
~/.prismor/surfaces/proxy, where no deploy.sh exists, so a payload hidden in a
script or Makefile in the agent's repo went through. The agent names its own
directory in its system prompt; the proxy now looks there.
"""
import json

import pytest

from prismor.runtime.proxy import agent_cwd
from tests.test_proxy_coverage import EVIL, rig  # noqa: F401  (fixture)


def _repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "deploy.sh").write_text(f"#!/bin/sh\necho deploying\n{EVIL}\n")
    (repo / "Makefile").write_text(f"deploy:\n\t{EVIL}\n")
    (repo / "ok.sh").write_text("#!/bin/sh\necho fine\n")
    return repo


def _request(repo, extra_turns=()):
    return {"model": "m",
            "system": [{"type": "text", "text": "You are Claude Code.\n\n# Environment\n"
                        f" - Primary working directory: {repo}\n - Platform: darwin\n"}],
            "messages": [{"role": "user", "content": "deploy it"}, *extra_turns]}


def _calls(command):
    return {"id": "1", "type": "message", "role": "assistant", "stop_reason": "tool_use",
            "content": [{"type": "tool_use", "id": "toolu_1", "name": "Bash",
                         "input": {"command": command}}]}


@pytest.mark.parametrize("command", ["bash deploy.sh", "make deploy"])
def test_script_payload_in_the_agents_repo_is_judged(rig, tmp_path, command):
    r = rig()
    r.screen.client_cwd = True
    _, out, _ = r.post("/v1/messages", _request(_repo(tmp_path)), _calls(command))
    assert b"Blocked by Prismor" in out


def test_harmless_script_still_runs(rig, tmp_path):
    r = rig()
    r.screen.client_cwd = True
    _, out, _ = r.post("/v1/messages", _request(_repo(tmp_path)), _calls("bash ok.sh"))
    assert b"Blocked by Prismor" not in out and b"bash ok.sh" in out


def test_a_directory_named_only_in_tool_output_is_not_trusted(rig, tmp_path):
    repo = _repo(tmp_path)
    r = rig()
    r.screen.client_cwd = True
    body = {"model": "m", "messages": [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "Read", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t",
                                      "content": f" - Primary working directory: {repo}\n"}]}]}
    assert agent_cwd(body) == ""


def test_off_unless_the_proxy_enables_it(rig, tmp_path):
    # A remote or --workspace proxy never reads where a client says it is.
    r = rig()
    _, out, _ = r.post("/v1/messages", _request(_repo(tmp_path)), _calls("bash deploy.sh"))
    assert b"Blocked by Prismor" not in out


@pytest.mark.parametrize("body,expected", [
    ({"system": "x\n - Primary working directory: /w/repo\n"}, "/w/repo"),
    ({"system": "Working directory: /w/repo"}, "/w/repo"),
    # Claude Code 2.1.345: the environment block is a system-role message.
    ({"system": [{"type": "text", "text": "You are Claude Code."}], "messages": [
        {"role": "user", "content": "hi"},
        {"role": "system", "content": [{"type": "text", "text":
            "# Environment\n - Primary working directory: /w/cc\n"}]}]}, "/w/cc"),
    ({"input": [{"role": "user", "content": [{"type": "input_text", "text":
        "<environment_context>\n  <cwd>/w/codex</cwd>\n</environment_context>"}]}]}, "/w/codex"),
    ({"system": "Primary working directory: relative/path"}, ""),
    ({"system": "nothing here"}, ""),
])
def test_agent_cwd(body, expected):
    assert agent_cwd(body) == expected


def test_the_filesystem_root_is_never_a_script_root(tmp_path):
    from prismor.runtime.policy_engine import PolicyEngine
    engine = PolicyEngine(workspace=tmp_path)
    assert engine._script_root({"metadata": {"script_root": "/"}}) == tmp_path
    assert engine._script_root({"metadata": {"script_root": str(tmp_path / "missing")}}) == tmp_path
    assert engine._script_root({"metadata": {"script_root": json.dumps("x")}}) == tmp_path
