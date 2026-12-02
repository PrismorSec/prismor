"""Values inside a quoted argument of an inline handler must use safeJsArg().

``onclick="fn('VALUE')"`` is decoded as HTML and then run as JavaScript, so
``safeAttr()``, which leaves ``'`` alone, lets a name with an apostrophe end the
string and run the rest. Session, folder, agent and tool names are not ours.
"""
import re
import shutil
import subprocess
import unittest
from pathlib import Path

HTML = Path(__file__).resolve().parents[1] / "prismor" / "runtime" / "dashboard.html"
#: ``\'' + safeAttr(`` : an escaped quote opens the argument, then the value.
UNSAFE = re.compile(r"\\''\s*\+\s*(?:safeAttr|safe|String)\(")


class HandlerEscapingTest(unittest.TestCase):
    def setUp(self):
        self.html = HTML.read_text(encoding="utf-8")

    def test_no_handler_argument_uses_html_only_escaping(self):
        bad = [n for n, line in enumerate(self.html.splitlines(), 1) if UNSAFE.search(line)]
        self.assertEqual(bad, [], "use safeJsArg() for these dashboard.html lines")

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_safe_js_arg_round_trips_hostile_names(self):
        funcs = "\n".join(
            re.search(r"function %s\(s\) \{.*?\n\}" % name, self.html, re.S).group(0)
            for name in ("safeAttr", "safeJsArg")
        )
        script = funcs + r"""
const unHtml = s => s.replace(/&lt;/g, '<').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&');
for (const name of ["it's", "');globalThis.pwned=1;('", "a\\');globalThis.pwned=1;//", '"><b>', "&#39;);globalThis.pwned=1;//", "two\nlines"]) {
  let got; const fn = v => { got = v; };
  new Function('fn', unHtml("fn('" + safeJsArg(name) + "')"))(fn);
  if (got !== name || globalThis.pwned) throw new Error('escaped: ' + JSON.stringify(name));
}
"""
        done = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 0, done.stderr)


if __name__ == "__main__":
    unittest.main()
