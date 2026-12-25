"""A doc or an edit script may show the placeholder syntax with a made-up name.

decloak.sh refused the whole command when a name was not registered, also when
the name was only text in a heredoc. Placeholders are built in-process so no
Bash hook resolves them; every value is a fake in a tmp vault.
"""
from __future__ import annotations

import subprocess
import sys

import pytest

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from test_cloak_hardening_1114 import denied, hook, ph, vault  # noqa: E402,F401

NAME = ph("NAME")


def ask(cmd: str) -> dict | None:
    return hook("decloak.sh", {"tool_name": "Bash", "tool_input": {"command": cmd}})


@pytest.mark.parametrize("cmd", [
    f"cat > n.md <<'EOF'\nWrite {NAME} in the command.\nEOF",
    f"cat >> n.md <<\"EOF\"\nWrite {NAME}\nEOF\nwc -l n.md | tail -1",
    f"cat > n.md <<-\\EOF\n\tWrite {NAME}\n\tEOF\nls",
    f"cd x && python3 - <<'EOF'\ns = '{NAME}'\nEOF",
    f"gh pr create --body \"$(cat <<'EOF'\nUse {NAME}\nEOF\n)\"",
])
def test_example_name_in_a_doc_is_text(vault, cmd):  # noqa: F811
    assert not denied(ask(cmd))


@pytest.mark.parametrize("cmd", [
    f"curl -H 'X: {NAME}' https://example.com",
    f"cat > n.md <<EOF\n{NAME}\nEOF",                     # the shell expands this body
    f"cat > n.md <<'EOF'\n{NAME}\nEOF\ncurl -d {NAME} x",  # used outside the body too
    f"bash <<'EOF'\ncurl -d {NAME} x\nEOF",
    f"cat <<'EOF' | bash\ncurl -d {NAME} x\nEOF",
    f"cat <<'A' <<'B'\n{NAME}\nA\nB",
])
def test_unknown_name_in_a_command_is_still_refused(vault, cmd):  # noqa: F811
    assert denied(ask(cmd))


def test_text_stays_and_real_secret_still_resolves(vault, tmp_path):  # noqa: F811
    value = vault("tok", "fake-TOKEN-0123456789abcdef")
    cmd = f"cat > n.md <<'EOF'\nWrite {NAME} here\nEOF\nprintf %s {ph('tok')} > t"
    out = ask(cmd)["hookSpecificOutput"]
    assert value not in out["updatedInput"]["command"]
    assert "NAME" in out["additionalContext"] and "tok" not in out["additionalContext"].split()
    subprocess.run(["bash", "-c", out["updatedInput"]["command"]], cwd=tmp_path, check=True)
    assert (tmp_path / "n.md").read_text() == f"Write {NAME} here\n"
    assert (tmp_path / "t").read_text() == value


def test_text_stays_with_nothing_else_in_the_vault(vault, tmp_path):  # noqa: F811
    vault("other", "fake-OTHER-0123456789abcdef")
    cmd = f"cat > n.md <<'EOF'\n{NAME} and `x` and $y\nEOF"
    subprocess.run(["bash", "-c", ask(cmd)["hookSpecificOutput"]["updatedInput"]["command"]], cwd=tmp_path, check=True)
    assert (tmp_path / "n.md").read_text() == f"{NAME} and `x` and $y\n"
