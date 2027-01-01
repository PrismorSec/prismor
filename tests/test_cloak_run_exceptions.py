"""`prismor cloak run` honours exceptions added from the same folder, says what it
matched, and does not read prose in a Python script as a command.

No test here starts a command: the ``pilot`` fixture replaces ``subprocess.run``,
so a screening regression fails an assertion and runs nothing.
"""

import re
import shlex
import subprocess
import sys

import pytest

from prismor.runtime import cli
from prismor.runtime.cloaking import secrets_store
from prismor.runtime.cloaking.runtime import run_decloaked_command

RULE = "env-var-hijack"
HIJACK = "LD_PRELOAD=./shim.so ls"
P = "prismor"
SETUP = f"{P} setup"


@pytest.fixture
def pilot(tmp_path, monkeypatch):
    """A project with a policy, and a subfolder with no .prismor of its own."""
    home = tmp_path / "home"
    home.mkdir()
    for var in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.setenv("PRISMOR_HOME", str(home / ".prismor"))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(home / ".prismor" / "secrets"))
    monkeypatch.delenv("PRISMOR_WORKSPACE", raising=False)
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, b"", b""))
    project = tmp_path / "project"
    (project / ".prismor").mkdir(parents=True)
    (project / ".prismor" / "policy.yaml").write_text('version: "1.0"\n')
    sub = project / "pilot"
    sub.mkdir()
    monkeypatch.chdir(sub)
    return sub


def script(folder, body, name="guard.py"):
    (folder / name).write_text(body)


def refused(argv, capfd, rule="prismor-self-edit"):
    capfd.readouterr()
    code = run_decloaked_command(argv)
    return code == 2 and f"refused: {rule}" in capfd.readouterr().err


# ── 1. the workspace ────────────────────────────────────────────────────────

@pytest.mark.parametrize("argv, statement", [
    (["env", *HIJACK.split()], f"env {HIJACK}"),
    (["bash", "x.sh"], HIJACK),
])
def test_exception_added_from_the_subfolder_applies(pilot, capfd, argv, statement):
    script(pilot, f"{HIJACK}\n", "x.sh")
    assert refused(argv, capfd, RULE)
    try:
        # A floor rule takes an exception only for one whole statement.
        cli.main(["allow", RULE, "--pattern", re.escape(statement), "--yes"])
    except SystemExit as exc:
        assert not exc.code
    assert not (pilot / ".prismor").exists()
    assert not refused(argv, capfd, RULE)


@pytest.mark.parametrize("body", [
    'args = ["docker", "run",\n    "-e", "LD_PRELOAD=/opt/hook/net.so",\n    "img"]\nsubprocess.run(args)\n',
    'subprocess.run(["docker", "run", "-e", "LD_PRELOAD=/opt/hook/net.so", "img"])\n',
])
def test_part_of_a_script_line_is_not_enough_but_the_printed_exception_is(pilot, capfd, body):
    script(pilot, "import subprocess\n" + body)
    argv = ["sh", "-c", "python3 guard.py go"]

    def allow(pattern):
        try:
            cli.main(["allow", RULE, "--pattern", pattern, "--yes"])
        except SystemExit as exc:
            assert not exc.code

    capfd.readouterr()
    allow(re.escape("LD_PRELOAD=/opt/hook/net.so"))
    assert "Part of one is ignored" in capfd.readouterr().out
    assert run_decloaked_command(argv) == 2
    # Follow what the refusal says: the message must name what clears it.
    for step in re.findall(r"--pattern ('.*') --yes", capfd.readouterr().err):
        assert run_decloaked_command(argv) == 2  # every printed exception is needed
        allow(shlex.split(step)[0])
    assert run_decloaked_command(argv) == 0
    script(pilot, "import subprocess\n" + body.replace("net.so", "other.so"))
    assert run_decloaked_command(argv) == 2  # and only this line is excepted


def test_parent_policy_cannot_relax_the_floor(pilot, capfd):
    (pilot.parent / ".prismor" / "policy.yaml").write_text(
        'version: "1.0"\n'
        "rules:\n"
        "  - {id: prismor-self-edit, enabled: false}\n"
        "allowlists:\n"
        "  - {id: all, rule_ids: ['*'], patterns: ['.*']}\n")
    assert refused(["bash", "-c", f"{SETUP} --yes"], capfd)


def test_scripts_are_still_found_in_the_folder_the_command_runs_in(pilot, capfd):
    # A harmless namesake in the project root must not be read in its place.
    script(pilot.parent, "echo ok\n", "x.sh")
    script(pilot, f"{HIJACK}\n", "x.sh")
    assert refused(["bash", "x.sh"], capfd, RULE)


# ── 2. the message ──────────────────────────────────────────────────────────

def test_refusal_shows_the_match_and_the_unblock_steps(pilot, capfd):
    assert run_decloaked_command(["bash", "-c", HIJACK]) == 2
    err = capfd.readouterr().err
    assert f"prismor cloak run refused: {RULE}" in err
    assert "LD_PRELOAD=./shim.so" in err
    assert "To unblock" in err and f"{P} allow {RULE}" in err


def test_refusal_names_the_script_and_line(pilot, capfd):
    script(pilot, f"echo one\n{HIJACK}\n", "x.sh")
    assert run_decloaked_command(["bash", "x.sh"]) == 2
    assert "Matched: x.sh:2: " in capfd.readouterr().err


@pytest.mark.parametrize("where", [
    {"evidence": "[x.sh:2] do it", "viaScript": "x.sh", "viaScriptLine": 2},
    {"evidence": "x.sh:2: do it", "execTarget": "x.sh:2"},
])
def test_the_allow_step_for_a_script_match_leaves_out_the_location(where):
    from prismor.runtime.unblock import unblock_steps
    steps = "\n".join(unblock_steps({"ruleId": "risky-write", "category": "custom", **where}))
    assert "--pattern 'do\\ it'" in steps


def test_refusal_cannot_drive_the_terminal(pilot, capfd):
    script(pilot, f"{HIJACK} \x1b[2K\x1b[8m\u202e\n", "x.sh")
    assert run_decloaked_command(["bash", "x.sh"]) == 2
    err = capfd.readouterr().err
    assert "To unblock" in err and "\x1b" not in err and "\u202e" not in err
    assert "--pattern '<literal>'" in err  # nothing misleading to paste


def test_refusal_never_prints_a_resolved_secret(pilot, capfd):
    value = "Zq7" + "vK2m" * 6
    secrets_store.add_secret("shim", value)
    # The rule matches the placeholder form too: shown with the placeholder.
    assert run_decloaked_command(["bash", "-c", "LD_PRELOAD=./@@SECRET:shim@@.so ls"]) == 2
    err = capfd.readouterr().err
    assert value[:8] not in err and "@@SECRET:shim@@" in err
    # The rule matches only the resolved form: said, not shown.
    secrets_store.add_secret("cmd", f"LD_PRELOAD=./{value}.so ls")
    assert run_decloaked_command(["bash", "-c", "@@SECRET:cmd@@"]) == 2
    err = capfd.readouterr().err
    assert value[:8] not in err and "LD_PRELOAD" not in err and "placeholder" in err


# ── 3. prose in a Python script ─────────────────────────────────────────────

@pytest.mark.parametrize("body", [
    f'"""Pilot.\n\nRun `{SETUP}` first.\n"""\nprint(1)\n',
    f'"""Pilot.\n\n{SETUP} comes first.\n"""\nprint(1)\n',
    f"print(1)  # after `{SETUP}`\n",
    f'def f():\n    r"""Needs `{SETUP}`."""\n    return 1\nprint(f())\n',
    f'"""See `{SETUP}`."""\nimport argparse\nargparse.ArgumentParser(description=__doc__)\n',
    f'"""See `{SETUP}`."""\nimport subprocess, sys\nsubprocess.run(["ls", *sys.argv[1:]])\n',
    f'"""See `{SETUP}`."""\nfrom pathlib import Path\nprint(Path(__file__).resolve().parent)\n',
])
def test_prose_in_a_python_script_is_not_a_command(pilot, capfd, body):
    script(pilot, body)
    assert not refused([sys.executable, "guard.py"], capfd)
    assert not refused(["python3", "-u", "guard.py"], capfd)


@pytest.mark.parametrize("body", [
    # Real commands, some next to prose or dressed as it.
    f'import os\nos.system("""\n{SETUP} --yes\n""")\n',
    f'import os\nCMD = """\n{SETUP} --yes\n"""\nos.system(CMD)\n',
    f'import os\nos.system("echo `{SETUP} --yes`")  # `{SETUP}`\n',
    f'"""doc"""; import os; os.system("echo `{SETUP} --yes`")\n',
    f'import os\nos.system("# `{SETUP} --yes`")\n',
    f'"""Run `{SETUP}`."""\nimport os\nos.system("echo `{SETUP} --yes`")\n',
    # The docstring or the file itself used as the command.
    f'"""\n{SETUP} --yes\n"""\nimport os\nos.system(__doc__)\n',
    f'def f():\n    """\n    {SETUP} --yes\n    """\nimport os\nos.system(f.__doc__)\n',
    f'"""\n{SETUP} --yes\n"""\nimport os\nos.system(globals()["__doc__"])\n',
    f'"""\n{SETUP} --yes\n"""\nimport inspect, os, sys\nos.system(inspect.getdoc(sys.modules["__main__"]))\n',
    f'"""\n{SETUP} --yes\n"""\nimport subprocess\nsubprocess.run(["bash", __file__])\n',
    f'"""\n{SETUP} --yes\n"""\nimport subprocess\nsubprocess.run(["bash", "guard.py"])\n',
    f'"""\n{SETUP} --yes\n"""\nimport subprocess, sys\nsubprocess.run(["bash", sys.argv[0]])\n',
    # Bytes that read differently to Python than to this scanner.
    f'# coding: utf-7\n"""\n+ACIAIgAi-\n{SETUP} --yes\n"""\n',
    f'"""\n{SETUP} --yes\n',
])
def test_a_command_dressed_as_prose_is_still_caught(pilot, capfd, body):
    script(pilot, body)
    assert refused([sys.executable, "guard.py"], capfd)


@pytest.mark.parametrize("argv", [
    ["bash", "guard.py"],                      # a shell runs the backticks
    ["bash", "-c", ". ./guard.py"],
    ["python3", "-x", "guard.py"],             # skips the line that opens the docstring
    ["bash", "-c", "python3 guard.py; sh guard.py"],
    ["./python3", "guard.py"],                 # a shell by another name
])
def test_only_a_plain_python_run_makes_it_prose(pilot, capfd, argv):
    script(pilot, f'"""\nRun `{SETUP} --yes`\n"""\n')
    if argv[0].startswith("./"):
        if sys.platform == "win32":
            pytest.skip("needs a symlink")
        (pilot / "python3").symlink_to("/bin/sh")
    assert refused(argv, capfd)


def test_command_substitution_in_a_shell_script_is_still_caught(pilot, capfd):
    script(pilot, f'echo "`{SETUP} --yes`"\n', "x.sh")
    assert refused(["bash", "x.sh"], capfd)
