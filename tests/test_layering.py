"""Dependency direction inside prismor.runtime.

The CLI sits on top; the entry paths (hooks, runtime, proxy, gateways, server)
sit above the decision, detection and storage modules. A lower module importing
a higher one, even lazily inside a function, is how the package grew one import
cycle spanning most of its modules. This keeps the direction from regressing.
"""
import ast
from pathlib import Path

RUNTIME = Path(__file__).resolve().parent.parent / "prismor" / "runtime"

# The only modules that may import prismor.runtime.cli (they are part of the CLI
# layer, or host it: hookd runs cli.main in a warm process).
CLI_LAYER = {"cli", "immunity_cli", "setup_wizard", "hookd"}

ENTRY_PATHS = {"cli", "hooks", "runtime", "proxy", "mcp_gateway", "acp_proxy", "inference_hook", "server"}

# Decision, detection and storage modules: nothing here may import an entry path.
LOWER = {
    "analysis", "contract", "policy_engine", "store", "feed", "egress", "data_boundary", "shell_context",
    "pii", "redaction", "semantic_guard", "semantic_guard_v2", "principal", "paths", "canary", "provenance",
    "trifecta", "iam", "modes", "token_usage", "memory_guard", "sinks",
    "enterprise.identity", "enterprise.remote_policy", "enterprise.approvals", "enterprise.telemetry_spool",
}

# Known upward imports still to remove. Do not add to this; shrink it.
KNOWN = {
    ("memory_guard", "hooks"),  # strip_prismor_managed, _INVISIBLE_CONTROL_RE
    ("sinks", "proxy"),         # sigv4_headers
}


def _imports():
    out = {}
    for path in RUNTIME.rglob("*.py"):
        mod = ".".join(path.relative_to(RUNTIME).with_suffix("").parts)
        package = ("prismor", "runtime") + path.relative_to(RUNTIME).parent.parts
        found = set()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.ImportFrom):
                target = node.module or ""
                if node.level:  # relative: resolve against this file's package
                    base = package[:len(package) - node.level + 1]
                    target = ".".join(base + ((target,) if target else ()))
                if not target.startswith("prismor.runtime"):
                    continue
                tail = target[len("prismor.runtime"):].lstrip(".")
                found.update([tail] if tail else [a.name for a in node.names])
            elif isinstance(node, ast.Import):
                found.update(a.name[len("prismor.runtime."):] for a in node.names
                             if a.name.startswith("prismor.runtime."))
        out[mod] = found
    return out


def test_only_the_cli_layer_imports_cli():
    offenders = sorted(m for m, deps in _imports().items()
                       if "cli" in deps and m not in CLI_LAYER and not m.endswith("_cli"))
    assert not offenders, f"these modules import prismor.runtime.cli: {offenders}; move the shared code below the CLI"


def test_lower_modules_do_not_import_entry_paths():
    imports = _imports()
    assert LOWER <= set(imports), f"renamed or removed: {sorted(LOWER - set(imports))}"
    found = {(m, dep) for m in LOWER for dep in imports[m] & ENTRY_PATHS}
    assert found - KNOWN == set(), f"new upward imports: {sorted(found - KNOWN)}"
    assert KNOWN - found == set(), f"fixed; remove from KNOWN: {sorted(KNOWN - found)}"
