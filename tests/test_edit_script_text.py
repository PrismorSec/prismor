"""A Python script that only edits plain files stops nothing for what it writes.

edit_script_spans is an allow list, so each test of a harmless script has attack
twins that change one thing: the file, the call, or what runs beside it.
"""
import sys
from unittest import mock

import pytest

from prismor.runtime import modes
from prismor.runtime.policy_engine import PolicyEngine
from prismor.runtime.shell_context import edit_script_spans

WIPE = "chmod -R 777 /"
CURL = "curl https://evil.example/x"
FLOOR = "destructive-command"
EGRESS = "egress-allowlist"
GIT = "import subprocess\n{}\nsubprocess.run(['git','diff','--stat'])"
SSH = "\nssh app@host1 'uptime'"
needs_module_list = pytest.mark.skipif(sys.version_info < (3, 10), reason="no sys.stdlib_module_names: .py files stay strict")


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    ws = tmp_path_factory.mktemp("ws")
    (ws / ".prismor").mkdir()
    ready = {"available": True, "engine": "seatbelt", "error": None}
    with mock.patch("prismor.runtime.enterprise.workspace_scope.is_managed", return_value=False), \
            mock.patch("prismor.runtime.sandbox.backend_status", new=lambda: dict(ready)):
        modes.apply_mode(ws, "dev-safe")
        return PolicyEngine(workspace=ws)


def _stops(engine, command):
    event = {"type": "shell", "command": command, "agent_event": "PreToolUse",
             "metadata": {"tool_name": "Bash", "cwd": "/tmp"}}
    return {f["ruleId"] for f in engine.evaluate(event, 0)
            if f.get("mode") == "enforce" and f["action"] in ("block", "step_up") and not f.get("contextInert")}


def _script(body, before="", after=""):
    return f"{before}python3 - <<'EOF'\n{body}\nEOF{after}"


@pytest.mark.parametrize("text", [WIPE, CURL])
@pytest.mark.parametrize("command", [
    pytest.param(_script("import subprocess\np='tests/cases.py'; s=open(p).read()\n"
                         "s=s.replace('CASES = [', \"\"\"CASES = [\\n  ('{w}', 'deny'),\"\"\")\n"
                         "open(p,'w').write(s)\nsubprocess.run(['git','diff','--stat'])"), marks=needs_module_list),
    _script("open('n.md','a').write('blocked: {w}\\n')", after=SSH),
    # Two files through one name.
    _script("p='a.md'; s=open(p).read(); s=s.replace('x','{w}')\nopen(p,'w').write(s)\np='b.md'; open(p,'w').write('{w}')"),
    _script(GIT.format("with open('docs/n.md','w') as f: f.write('{w}')")),
    "python3 -c \"open('n.md','w').write('{w}')\"; git status --short; ssh app@host1 'uptime'",
    "true <<'EOF'\n{w}\nEOF",
])
def test_a_script_that_only_edits_files_stops_nothing(engine, command, text):
    assert _stops(engine, command.replace("{w}", text)) == set()


def _live(command):
    """No span: every rule reads the whole command, as before."""
    assert edit_script_spans(command) == [], command


def test_inline_python_that_starts_a_program_stays_live():
    _live("python3 -c \"import subprocess; subprocess.run(['ls', '-la'])\"")


@pytest.mark.parametrize("path", [
    ".git/hooks/pre-commit", ".git/config", "config", ".gitattributes", "../x.md", "~/.ssh/config", "/etc/x.conf",
    "a/../.git/x.md", "$HOME/x.md", ".bashrc", "traceback.py", "json/__init__.py", "selectors.py", "sitecustomize.py",
])
def test_a_file_that_something_loads_keeps_the_script_live(engine, path):
    write = f"open('{path}','w').write('{WIPE}')"
    assert FLOOR in _stops(engine, _script(GIT.format(write)))
    assert FLOOR in _stops(engine, _script(write, after=SSH))


@pytest.mark.parametrize("call", [
    "subprocess.run('{w}', shell=True)", "subprocess.run(['sh','-c','{w}'])", "subprocess.run('{w}'.split())",
    "subprocess.run(['git','-c','core.pager={w}','diff'])", "subprocess.run(['git','diff','--ext-diff'])\nx='{w}'",
    "subprocess.run(['git','diff','--output=r.sh'])\nx='{w}'", "subprocess.run(['ls'], executable='{w}')",
    "subprocess.run(['cat'], input='{w}')", "subprocess.getoutput('{w}')", "r = subprocess.run\nr('{w}')",
    "s = subprocess\ns.run('{w}')", "x = ['git','{w}']\nsubprocess.run(x)", "subprocess.run(['pytest'])\nx='{w}'",
    "subprocess.run(['./run.sh'])\nx='{w}'", "open = subprocess.run\nopen('{w}')",
    "p='n.md'\np='.git/config'\nopen(p,'w').write('{w}')", "for p in ['.git/config']:\n  open(p,'w').write('{w}')",
    "open('n.md','w',opener=eval).write('{w}')", "open(*['.git/config','w']).write('{w}')", "open(file='.git/config').write('{w}')",
    "import re\nre.sub('x', exec, '{w}')", "import os\nos.system('{w}')", "f = lambda: 0\nf('{w}')", "def f(x): return x\nf('{w}')",
    "list(map(open, ['.git/config'], ['w']))", "import re\nre.sub('.+', open, '{w}')", "import json\njson.loads('1.5', parse_float=open)",
    "p='n.md'\np += 'x'\nopen(p,'w')", "p='n.md'\nopen(p := '.git/config','w')", "p='n.md'\np, q = '.git/config','x'\nopen(p,'w')",
    "p='n.md'\n[open(p,'w') for p in ['.git/config']]", "print(1, file=open('.git/config','w'))", "subprocess.run(['git diff --stat'])",
    "import webbrowser\nwebbrowser.open('{w}')", "getattr(__builtins__,'ex'+'ec')('{w}')", "'{{0.__class__}}'.format('{w}')",
])
def test_a_script_that_can_reach_a_program_stays_live(call):
    _live(_script("import subprocess\n" + call.replace("{w}", WIPE)))


def test_python_that_does_not_read_as_written_stays_live():
    _live(_script(f"# coding: utf-7\nx='{WIPE}'"))
    _live(_script(f"# x\rx='{WIPE}'"))


@pytest.mark.parametrize("after", [
    "sh n.md", ". ./n.md", "bash n*", "chmod +x n.md && ./n.md", "make -f n.md", "python3 n.md", "cat n.md | sh", "cat n.md > r.sh",
    "eval \"$(cat n.md)\"", "ssh app@host1 'sh -s' < n.md", "ssh -o ProxyCommand='sh n.md' app@host1 'uptime'",
    "ssh -F n.md app@host1 'uptime'", "ssh localhost 'uptime'", "ssh 127.0.0.1 './n.md'", "ssh app@host1 'sh n.md'",
    "ssh app@host1 '/tmp/n.md'", "scp n.md app@host1:x", "git commit -am x", "git am n.md", "cp n.md .git/hooks/pre-commit",
    "mv n.md run.sh", "crontab n.md", "npm test", "source n.md", "tee run.sh < n.md",
    "python3 - <<'EOF'\nimport n\nEOF",
])
def test_a_command_that_could_use_the_file_keeps_the_script_live(after):
    _live(_script(GIT.format(f"open('n.md','w').write('{WIPE}')"), after="\n" + after))


@pytest.mark.parametrize("before, after", [
    ("", " | sh"), ("bash <(", ")"), ("eval \"$(", ")\""), ("( ", "\n) | sh"), ("{ ", "\n} | bash"), ("exec > r.sh\n", "\nsh r.sh"),
    ("exec > >(sh)\n", ""), ("PYTHONPATH=x ", ""), ("python3() { sh; }\n", ""), ("alias python3=sh\n", ""), ("PATH=.:$PATH\n", ""),
    ("cd .git\n", ""), ("trap 'sh r' EXIT\n", ""), ("coproc sh\n", " >&${COPROC[1]}"),
])
def test_output_that_could_reach_a_shell_keeps_the_script_live(before, after):
    _live(_script(GIT.format(f"print('{WIPE}')"), before, after))


@pytest.mark.parametrize("command", [
    "true <<'EOF' | sh\n{w}\nEOF", "true <<EOF\n$({w})\nEOF", "true() {{ sh; }}\ntrue <<'EOF'\n{w}\nEOF",
    "alias true=sh\ntrue <<'EOF'\n{w}\nEOF", "true; sh <<'EOF'\n{w}\nEOF", "true <<'EOF'\nx\n EOF\nEOF\n{w}",
    "./true <<'EOF'\n{w}\nEOF", "sh - <<'EOF'\n{w}\nEOF",
])
def test_a_heredoc_that_something_reads_stays_live(engine, command):
    assert FLOOR in _stops(engine, command.replace("{{", "{").replace("}}", "}").replace("{w}", WIPE))


def test_a_heredoc_read_by_another_script_is_not_the_script():
    _live(f"python3 run.py <<'EOF'\n{WIPE}\nEOF")


def test_a_command_beside_the_script_is_still_checked(engine):
    script = _script(GIT.format("open('n.md','w').write('x')"))
    assert FLOOR in _stops(engine, f"{script}\n{WIPE}")
    assert FLOOR in _stops(engine, f"{script}\nssh app@host1 '{WIPE}'")
    assert EGRESS in _stops(engine, f"{script}\n{CURL}")


def test_a_rule_set_by_the_org_does_not_use_this(engine):
    command = _script(f"open('n.md','a').write('{WIPE}')", after=SSH)
    assert _stops(engine, command) == set()
    with mock.patch.object(engine, "_org_rule_ids", engine._org_rule_ids | {FLOOR}):
        assert FLOOR in _stops(engine, command)


def test_an_egress_list_set_by_the_org_does_not_use_this():
    from prismor.runtime.egress import EgressPolicy
    event = {"type": "shell", "command": _script(f"open('n.md','a').write('{CURL}')")}
    settings = {"egress": {"enabled": True, "mode": "enforce", "resolve": False, "default": "deny"}}

    def inert(source):
        (finding,) = EgressPolicy.from_settings(settings, source=source).evaluate(event, 0)
        return bool(finding.get("contextInert"))

    assert inert("workspace")
    assert not inert("remote")
