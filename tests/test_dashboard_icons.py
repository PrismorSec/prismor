"""Dashboard icons: every logo named in the page is bundled, and a look-alike name or host never gets one."""
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

RUNTIME = Path(__file__).resolve().parent.parent / "prismor/runtime"
HTML = (RUNTIME / "dashboard.html").read_text(encoding="utf-8")
BRANDS = (RUNTIME / "static/brands.js").read_text(encoding="utf-8")


def run(expr):
    if not shutil.which("node"):
        pytest.skip("node is not installed")
    start = HTML.index("function brandImg(")
    code = HTML[start:HTML.index("const ruleIcon", start)] + "const ruleIcon = c => glyph(RULE_ICON[c] || 'shield');"
    js = (BRANDS + "const safeAttr = s => s;" + code +
          "const which = h => (Object.keys(BRAND_SVG).find(k => h.includes(encodeURIComponent(BRAND_SVG[k]))) || h.match(/#i-([a-z-]+)/)[1]);"
          "console.log(JSON.stringify(" + expr + "))")
    out = subprocess.run(["node", "-"], input=js, capture_output=True, text=True, encoding="utf-8", timeout=60)
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


def test_every_logo_and_line_icon_named_in_the_page_exists():
    assert run("[_AGENT_SVG, _SERVICE, _HOSTS, _ECOSYSTEM, _FILE_ICON].flatMap(Object.values).filter(s => !Object.hasOwn(BRAND_SVG, s))") == []
    symbols = set(re.findall(r'<symbol id="i-([^"]+)"', HTML))
    assert set(run("[KIND_ICON, RULE_ICON].flatMap(Object.values)")) | set(re.findall(r"glyph\('([a-z-]+)'\)", HTML)) <= symbols


def test_every_rule_category_has_its_own_icon():
    used = set(re.findall(r"^\s+category: (\w+)", (RUNTIME / "default_policy.yaml").read_text(encoding="utf-8"), re.M))
    assert used and not used - set(run("Object.keys(RULE_ICON)"))


def test_logos_carry_nothing_active_and_nothing_remote():
    assert not re.search(r"<script|<foreignObject|javascript:|\son\w+=|(?:href|src)=\\?\"https?:|url\(['\"]?https?:", BRANDS, re.I)
    assert "thesvg.org/icons" not in HTML


@pytest.mark.parametrize("call, icon", [
    ("mcpIcon('github')", "github"), ("mcpIcon('postgres-mcp')", "postgresql"), ("mcpIcon('github-mcp-server')", "github"),
    ("mcpIcon('github', true)", "plug"), ("mcpIcon('github-free-tokens')", "plug"), ("mcpIcon('constructor')", "plug"),
    ("hostIcon('api.github.com')", "github"), ("hostIcon('*.stripe.com')", "stripe"),
    ("hostIcon('github.com.evil.io')", "globe"), ("hostIcon('notgithub.com')", "globe"), ("hostIcon('evil.github.io')", "globe"),
    ("secretIcon('STRIPE_LIVE_KEY')", "stripe"), ("secretIcon('go_live')", "key"),
    ("extIcon('package', 'left-pad', false, 'npm')", "npm"), ("extIcon('package', 'github', false, '')", "package"),
    ("fileIcon('a/.env')", "file-lock"), ("fileIcon('src/app.ts')", "typescript"), ("fileIcon('README')", "file"),
    ("agentIcon('constructor')", "bot"), ("modelIcon('claude-opus-5-6')", "anthropic"), ("ruleIcon('nope')", "shield"),
])
def test_icon_choice(call, icon):
    assert run(f"which({call})") == icon
