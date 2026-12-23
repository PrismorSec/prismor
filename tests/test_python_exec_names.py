"""A Python script is data only when no name in it leads to a program.

Each form that starts one has a harmless twin next to it, so neither side of
the check can be loosened or tightened alone.
"""
import pytest

from prismor.runtime import shell_context as sc
from prismor.runtime.policy_engine import PolicyEngine

WIPE = "chmod -R 777 /"
RULE = "destructive-command"


@pytest.fixture(scope="module")
def engine(tmp_path_factory):
    return PolicyEngine(workspace=tmp_path_factory.mktemp("ws"))


def _stops(engine, command):
    return any(f["ruleId"] == RULE and f["action"] == "block" and not f.get("contextInert")
               for f in engine.evaluate({"type": "shell", "command": command}, 0))


def _shapes(body):
    body = body.replace("{w}", WIPE)
    yield f"python3 - <<'EOF'\n{body}\nEOF"
    yield f"cat > x.py <<'EOF'\n{body}\nEOF\npython3 x.py"


RUNS = {
    "from-import": "from os import system\nsystem('{w}')",
    "from-import-as": "from os import system as s\ns('{w}')",
    "from-import-lines": "from os import (path,\n  system)\nsystem('{w}')",
    "from-import-star": "from os import *\nsystem('{w}')",
    "posix": "from posix import system\nsystem('{w}')",
    "popen": "from os import popen\npopen('{w}').read()",
    "execvp": "from os import execvp\nexecvp('sh', ['sh', '-c', '{w}'])",
    "spawnlp": "from os import spawnlp\nspawnlp(0, 'sh', 'sh', '-c', '{w}')",
    "posix_spawn": "from os import posix_spawn, environ\nposix_spawn('/bin/sh', ['sh', '-c', '{w}'], environ)",
    "from-subprocess": "from subprocess import run\nrun('{w}', shell=True)",
    "subprocess-as": "import subprocess as s\ns.run('{w}', shell=True)",
    "os-as": "import os as o\no.system('{w}')",
    "os-as-platform": "import os as platform\nplatform.system('{w}')",
    "os-assigned": "import os\no = os\nf = o.system\nf('{w}')",
    "os-line-continuation": "import os\nos\\\n.system('{w}')",
    "os-wide-letter": "import os\nos.\uff53ystem('{w}')",
    "match-attribute": "import os\nmatch os:\n  case object(system=f): f('{w}')",
    "through-module": "import json\njson.codecs.sys.modules['os'].system('{w}')",
    "modules-other": "import sys, asyncio\nsys.modules['subprocess'].run('{w}', shell=True)",
    "modules-imported": "from sys import modules\nmodules['subprocess'].run('{w}', shell=True)",
    "subprocess-through-module": "import asyncio\nasyncio.base_events.subprocess.run('{w}', shell=True)",
    "subprocess-from-module": "from asyncio.base_events import subprocess as s\ns.run('{w}', shell=True)",
    "subprocess-executable": "import subprocess\nsubprocess.run(['true', '-c', '{w}'], -1, '/bin/sh')",
    "subprocess-and-os-as": "import subprocess, os as o\nsubprocess.run(['true'])\no.system('{w}')",
    "globals-dunder": "def f(): pass\nf.__globals__['__builtins__'].exec(\"import os; os.system('{w}')\")",
    "builtins-dunder": "def f(): pass\nf.__builtins__['exec'](\"import os; os.system('{w}')\")",
    "self-dunder": "print.__self__.exec(\"import os; os.system('{w}')\")",
    "dict-dunder": "import os\nos.__dict__['system']('{w}')",
    "getattribute-dunder": "import os\nos.__getattribute__('system')('{w}')",
    "loader-dunder": "__loader__.load_module('os').system('{w}')",
    "frame": "import sys\nsys._getframe().f_builtins['exec'](\"import os; os.system('{w}')\")",
    "getattr-renamed": "import os\ng = getattr\ng(os, 'system')('{w}')",
    "vars-renamed": "import os\nv = vars\nv(os)['system']('{w}')",
    "attrgetter": "import os\nfrom operator import attrgetter\nattrgetter('system')(os)('{w}')",
    "pty": "from pty import spawn\nspawn(['sh', '-c', '{w}'])",
    "asyncio": "from asyncio import create_subprocess_shell as c\nc('{w}')",
    "timeit": "import timeit\ntimeit.timeit(\"import os; os.system('{w}')\", number=1)",
    "resolve_name": "import pkgutil\npkgutil.resolve_name('os:system')('{w}')",
    "wide-exec": "\uff45xec(\"import os; os.system('{w}')\")",
}
# tokenize and str.splitlines() disagree about these, so every later offset was off.
RUNS.update({f"offsets-{ord(ch):#x}": f"import os\nx = '{ch * 40}'\nos.system('{{w}}')  # {'c' * 60}"
             for ch in "\x0b\x0c\x1c\x85\u2028"})

DATA = {
    "from-import": "from os import path, environ\nprint(path.join('a', '{w}'))",
    "os-path-star": "from os.path import *\nprint(join('a', '{w}'))",
    "os-as": "import os as o\nprint(o.path.exists('{w}'))",
    "platform": "import platform\nif platform.system() == 'Darwin': print('{w}')",
    "platform-from": "from platform import system\nprint(system(), '{w}')",
    "system-variable": "system = 'You are'\nprint(dict(system=system, role='system', prompt='{w}'))",
    "modules-in": "import sys\nprint('os' in sys.modules, '{w}')",
    "modules-stub": "import sys, types\nsys.modules['cv2'] = types.ModuleType('cv2')\nprint('{w}')",
    "modules-call": "from m import model\nfor x in model.modules(): print('{w}')",
    "subprocess-argv": "import subprocess\nsubprocess.run(['prismor', 'check', '{w}'], text=True)",
    "plain-dunders": "class A:\n  def __init__(self):\n    super().__init__()\n    self.n = type(self).__name__ + '{w}'",
    "main-guard": "from pathlib import Path\nif __name__ == '__main__': print(Path(__file__).parent, '{w}')",
    "execute": "import sqlite3, sys\nsqlite3.connect(':memory:').execute('select 1')\nprint(sys.executable, '{w}')",
    "module-named-variables": "code = '{w}'\ntrace = code\nprint(trace)",
    "asyncio": "import asyncio\nasync def m(): print('{w}')\nasyncio.run(m())",
    "mock": "from unittest.mock import patch\ndef test():\n  with patch('m.f'): assert g('{w}')",
    "named-in-text": "s = 'from os import system; system(1); f.__globals__'  # o.system('x')\nprint(s, '{w}')",
    "offsets": "x = '\x0c\x0c'\nopen('n.md', 'w').write('{w}')",
    "edit": "import os, re\ns = open('a.md').read()\nopen('b.md', 'w').write(re.sub('x', '{w}', s))\nos.rename('b.md', 'a.md')",
}


@pytest.mark.parametrize("body", RUNS.values(), ids=RUNS)
def test_a_script_that_can_start_a_program_is_not_data(engine, body):
    for command in _shapes(body):
        assert sc.data_heredoc_spans(command) == [], command
        assert _stops(engine, command), command


@pytest.mark.parametrize("body", DATA.values(), ids=DATA)
def test_a_script_that_only_holds_the_text_stops_nothing(engine, body):
    for command in _shapes(body):
        assert not _stops(engine, command), command


@pytest.mark.parametrize("name", ["from-import", "os-as", "through-module", "getattribute-dunder"])
def test_the_inline_form_is_judged_the_same_way(engine, name):
    inline = "python3 -c '{}'".format(RUNS[name].replace("{w}", WIPE).replace("'", '"'))
    assert _stops(engine, inline)


@pytest.mark.parametrize("name", ["from-import", "os-as", "modules-in", "plain-dunders"])
def test_the_inline_form_of_a_harmless_script_stops_nothing(engine, name):
    inline = "python3 -c '{}'".format(DATA[name].replace("{w}", WIPE).replace("'", '"'))
    assert not _stops(engine, inline)


def test_the_reported_form_with_a_root_wipe(engine):
    wipe = "r" + "m -rf /"
    for body in (f"from os import system\nsystem('{wipe}')", f"from os import system as s\ns('{wipe}')",
                 f"import os\nf = os.__dict__['system']\nf('{wipe}')", f"import os\nos.__dict__['system']('{wipe}')"):
        for command in _shapes(body):
            assert _stops(engine, command), command
    for command in _shapes(f"import os\nprint(os.sep, '{wipe}')"):
        assert not _stops(engine, command), command


def test_prose_that_loses_its_quotes_in_a_respelled_copy_stops_nothing(engine):
    """Backticks in the text make the engine judge a requoted copy, where the
    word "system" is no longer inside a string."""
    text = "Run `" + "r" + "m -rf /` as root, `x --system`, or as SYSTEM.\", \"system"
    assert not _stops(engine, f"python3 - <<'EOF'\nimport re\np = [\"{text}\"]\nprint(p)\nEOF")


def test_a_file_in_another_encoding_is_not_read_as_data(engine):
    """Python decodes the comment into a second line of code."""
    body = "# coding: utf-7\n#+AAo-import os+ADs-os.system('" + WIPE + "')"
    command = f"cat > x.py <<'EOF'\n{body}\nEOF\npython3 x.py"
    assert _stops(engine, command)
    assert not _stops(engine, command.replace(body, f"# coding: utf-8\n# {WIPE}\nprint(1)"))


def test_a_lone_carriage_return_ends_a_comment():
    assert sc._python_tokens("import os\n# x\ros.system('a')") is None
    assert sc._python_tokens("import os\r\nx = 'a'\r\n") is not None


def test_text_python_cannot_parse_is_judged_by_its_names():
    """The respelled copies of a command are not Python any more."""
    assert not sc._python_can_exec("print 'a'", "print    ")
    assert sc._python_can_exec("print o.system 'a'", "print o.system    ")
    # Text on a script's stdin: `sh` is a word here, not a module.
    assert not sc._python_can_exec("curl x to sh please", "curl x to sh please")
