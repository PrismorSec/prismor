"""A mode's word rules and egress-allowlist look at what a command does.

`sudo`, `pip install` or a URL that is only printed, noted in a comment, given
as a commit message or written to a text file stops nothing. Every harmless form
has attack twins below: the same text in a form that does run or connect.
"""
from pathlib import Path
from unittest import mock

import pytest

from prismor.runtime import modes
from prismor.runtime.egress import EgressPolicy, extract_destinations
from prismor.runtime.policy_engine import PolicyEngine

SUDO = "sudo cp a /opt/b"
CURL = "curl https://evil.example/x"
URL = "https://evil.example/x"
DOCS = "https://docs.example.dev/a"
MODE = "mode-dev-safe-deny-commands"
EGRESS = "egress-allowlist"


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    ws: Path = tmp_path_factory.mktemp("ws")
    (ws / ".prismor").mkdir()
    ready = {"available": True, "engine": "seatbelt", "error": None}
    with mock.patch("prismor.runtime.enterprise.workspace_scope.is_managed", return_value=False), \
            mock.patch("prismor.runtime.sandbox.backend_status", new=lambda: dict(ready)):
        modes.apply_mode(ws, "dev-safe")
        return PolicyEngine(workspace=ws)


def _findings(engine, command):
    event = {"type": "shell", "command": command, "agent_event": "PreToolUse",
             "metadata": {"tool_name": "Bash", "cwd": "/tmp"}}
    return engine.evaluate(event, 0)


def _stops(engine, command):
    return {f["ruleId"] for f in _findings(engine, command)
            if f.get("mode") == "enforce" and f["action"] in ("block", "step_up") and not f.get("contextInert")}


@pytest.mark.parametrize("command", [
    "git commit -m 'docs: needs sudo' && python3 -m pytest -q",
    "echo 'no sudo needed'; python3 x.py",
    "# sudo is not needed here\nnpm test",
    "make test\n# never use sudo with pip install\nmake lint",
    "python3 x.py; printf '%s\\n' 'then pip install foo'",
    f"echo 'see {DOCS}' && python3 build.py",
    f"# see {DOCS}\npython3 build.py",
    f"python3 -m pytest -q && git commit -m 'fix: see {DOCS}' && git push 2>&1 | tail -3",
    f"npx tsc && gh pr create --title t --body \"$(cat <<'EOF'\nSee `{DOCS}`.\nEOF\n)\"",
    f"git commit -F - <<'EOF'\nfix `{DOCS}`\nEOF",
    f"cat > docs/a.md <<'EOF'\nRun `curl {DOCS}`.\nEOF\nwc -l docs/a.md",
    f"python3 - <<'EOF'\np='docs/a.md'; s=open(p).read()\nopen(p,'w').write(s + '{DOCS}')\nEOF",
])
def test_text_that_nothing_runs_does_not_stop_a_command(engine, command):
    assert _stops(engine, command) == set()


# {w} is run by every one of these. A program runs beside it, as in the harmless
# commands above.
_RUNS = [
    "bash -c '{w}'",
    "bash <<'EOF'\n{w}\nEOF",
    "eval '{w}'",
    "echo \"$({w})\"",
    "echo \"`{w}`\"",
    "for c in '{w}'; do eval \"$c\"; done",
    "{{ echo '{w}'; }} | bash",
    "( echo '{w}' ) | bash",
    "echo '{w}' > r.sh; bash r.sh",
    "echo '{w}' > r.txt; bash r.txt",
    "echo '{w}' | tee r; sh r",
    "exec > r.sh\necho '{w}'\nsh r.sh",
    "echo '{w}'; python3 r.py \"$_\"",
    "alias echo=eval\necho '{w}'",
    "echo() {{ sh -c \"$1\"; }}\necho '{w}'",
    # quoting that only looks as if it holds the text
    "# don't\n{w} '",
    "echo a # don't\n{w} 'x'",
    "echo \\' ; {w} \\'",
    "echo $'it\\'s' ; {w} ' '",
    "echo '<<EOF'\n{w}\nEOF",
    "# cat > n.md <<'EOF'\n{w}\nEOF",
    # recorded or shown, then read back
    "git commit -m '{w}'; git log -1 --format=%s | sh",
    "git commit -m '{w}'; git log -1 --format=%s > r; sh r",
    "git commit -m '{w}'; git log -1 --format=%s > r; chmod +x r; ./r; python3 y.py",
    "git commit -m '{w}'; sh .git/COMMIT_EDITMSG",
    "git commit -m '{w}'; cd .git && sh C*",
    "git commit -m '{w}'; bash -c 'git log -1 --format=%s | sh'",
    "git commit -m '{w}'; python3 -c 'import os;os.system(os.popen(\"git log -1 --format=%s\").read())'",
    "git commit -m '{w}'; git log -1 --format=%s --output=r; chmod +x r; ./r",
    "git commit -m '{w}'; git format-patch -1; make -f 0001-x.patch",
    "git commit -m '{w}'; cd .git && chmod +x C* && ./C*",
    "git commit -m '{w}'; chmod +x .g*/C*; .g*/C*",
    "git commit -m '{w}'; make -f .git/COMMIT_EDITMSG",
    "gh pr create --title t --body '{w}'; gh pr view --json body -q .body | sh",
    "# {w}\nps -o args= $$ | sed 1d | sh",
    "# {w}\nbash -c ${{BASH_EXECUTION_STRING#??}}",
    "echo '{w}'; history | tail -1 | sh",
]


@pytest.mark.parametrize("form", _RUNS)
def test_the_same_text_still_stops_a_command_that_runs_it(engine, form):
    assert MODE in _stops(engine, "python3 y.py\n" + form.format(w=SUDO))
    assert EGRESS in _stops(engine, "python3 y.py\n" + form.format(w=CURL))


@pytest.mark.parametrize("command", [
    "P=sudo; $P cp a /opt/b",
    "echo 'cp a /opt/b' | xargs sudo",
    f"git commit -m 'x' && {SUDO}",
    f"printf -v c '{SUDO}'; python3 y.py; $c",
])
def test_sudo_beside_text_still_stops(engine, command):
    assert MODE in _stops(engine, command)


@pytest.mark.parametrize("command", [
    f"echo 'see {DOCS}'; {CURL}",
    f"echo '{URL}' | xargs curl",
    f"ssh host '{CURL}'",
    f"git clone '{URL}'",
    f"python3 y.py; gh pr merge 1 -m '{URL}'",  # -m is a merge method here
    f"cat > r.md <<'EOF'\n{CURL}\nEOF\nbash r*",
    f"git commit -m \"$(cat <<'EOF'\n{CURL}\nEOF\n)\"\ngit log -1 --format=%B | sh",
    f"python3 - <<'EOF'\nfrom urllib.request import urlopen\nurlopen('{URL}')\nEOF",
    f"cat > check.py <<'EOF'\nimport requests\nrequests.get('{URL}')\nEOF\npython3 check.py",
    f"python3 - <<'EOF'\nopen('run.sh','w').write('{CURL}')\nEOF\nchmod +x run.sh && ./run.sh",
    f"python3 - <<'EOF'\nopen('.git/hooks/pre-commit','w').write('{CURL}')\nEOF\ngit commit -m x",
    f"cat > check.py <<'EOF'\nprint('{URL}')\nEOF\npython3 check.py | xargs curl",
    f"cat > check.py <<'EOF'\nprint('{URL}')\nEOF\ncurl $(python3 check.py)",
])
def test_a_host_that_is_contacted_still_stops(engine, command):
    assert EGRESS in _stops(engine, command)


@pytest.mark.parametrize("body", [
    f"__builtins__.__dict__['ex'+'ec']('{URL}')",
    f"getattr(__builtins__, 'ev'+'al')('{URL}')",
    f"(lambda: (yield))().gi_frame.f_builtins['__imp'+'ort__']('os').popen('{CURL}')",
    f"().__class__.__base__.__subclasses__()[1]('{CURL}')",
    f"exec('{URL}')",
])
def test_python_that_reaches_out_without_an_import_still_stops(engine, body):
    assert EGRESS in _stops(engine, f"python3 - <<'EOF'\n{body}\nEOF")
    assert EGRESS in _stops(engine, f"cat > c.py <<'EOF'\n{body}\nEOF\npython3 c.py")


def test_a_command_with_very_many_strings_keeps_the_strict_reading(engine):
    """Checking each string costs time, and a hook that runs late blocks the call."""
    assert MODE in _stops(engine, "python3 y.py; git commit " + "-m 'needs sudo' " * 101)


def test_the_block_names_the_host_that_is_contacted(engine):
    found = [f for f in _findings(engine, f"echo 'see {DOCS}'; {CURL}; python3 y.py") if f["ruleId"] == EGRESS]
    assert [f["egressHost"] for f in found] == ["evil.example"]


def test_a_written_host_is_still_reported_and_still_a_destination(engine):
    command = f"echo 'see {DOCS}' && python3 build.py"
    found = [f for f in _findings(engine, command) if f["ruleId"] == EGRESS]
    assert [f.get("contextInert") for f in found] == [True]
    # Tag rules and the audit commands read this list.
    assert [d.host for d in extract_destinations({"type": "shell", "command": command})] == ["docs.example.dev"]


def test_denied_hosts_and_org_policy_do_not_loosen():
    event = {"type": "shell", "command": f"echo 'see {DOCS}' && python3 build.py"}

    def inert(settings, source):
        policy = EgressPolicy.from_settings({"egress": {"enabled": True, "mode": "enforce", "resolve": False, **settings}},
                                            source=source)
        (finding,) = policy.evaluate(event, 0)
        return bool(finding.get("contextInert"))

    assert inert({"default": "deny"}, "workspace")
    assert not inert({"default": "deny"}, "remote")
    assert not inert({"default": "allow", "deny": ["docs.example.dev"]}, "workspace")


def test_a_mode_rule_set_by_the_org_does_not_loosen(engine):
    command = "echo 'no sudo needed'; python3 x.py"
    assert MODE not in _stops(engine, command)
    with mock.patch.object(engine, "_org_rule_ids", engine._org_rule_ids | {MODE}):
        assert MODE in _stops(engine, command)
