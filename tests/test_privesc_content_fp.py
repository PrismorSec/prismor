"""privilege-escalation false positives from a real session (block -> report-fp
-> exemption flow): words in data are not commands, and a report quoting the
matched word is not the action it reports."""

import tempfile
from pathlib import Path

import pytest

from prismor.runtime.policy_engine import PolicyEngine

RULE = "privilege-escalation"
ADD = "user" + "add"  # spelled apart so this file's own writes are not screened


@pytest.fixture(scope="module")
def engine():
    with tempfile.TemporaryDirectory() as tmp:
        yield PolicyEngine(workspace=Path(tmp))


def _live(engine, command):
    """True when the rule fires and would block (not an inert match)."""
    return any(f["ruleId"] == RULE and not f["contextInert"] for f in engine.check_command(command))


DOC = f"""## Linux setup

```bash
sudo {ADD} --system zeel
sudo usermod -aG zeel alice
sudo chmod g+s /var/lib/zeel
sudo chmod 2775 /var/lib/zeel
sudo -u zeel zeel serve
```
"""

DOC_REWRITE = f"""python3 - <<'EOF'
from pathlib import Path
p = Path("docs/ops.md")
p.write_text(p.read_text() + '''{DOC}''')
EOF"""


# Item 1: content passed to a non-shell interpreter is data.
@pytest.mark.parametrize("command", [
    DOC_REWRITE,
    f"cat > docs/ops.md <<'EOF'\n{DOC}EOF",
    f"python3 -c 'print(\"{ADD} x\")'",
])
def test_doc_text_is_not_an_action(engine, command):
    assert not _live(engine, command)


@pytest.mark.parametrize("command", [
    f"sudo {ADD} x",
    f'bash -c "{ADD} x"',
    f"echo {ADD} x | sh",
    # A Python script that runs it.
    f"python3 - <<'EOF'\nimport os\nos.system('{ADD} x')\nEOF",
    f"python3 -c 'import os; os.system(\"{ADD} x\")'",
    f"python3 -c 'print(\"{ADD} x\")' | sh",
    f"python3 -c 'print(\"{ADD} x\")' > s.sh",
    # A heredoc fed to a shell, or written and then run.
    f"cat <<'EOF' | sh\n{ADD} x\nEOF",
    f"cat > s.sh <<'EOF'\n{ADD} x\nEOF\nbash s.sh",
    f"cat <<EOF\n$({ADD} x)\nEOF",
    # A Python script really opens the sudoers file.
    "python3 - <<'EOF'\nopen('/etc/sudoers', 'a').write('x ALL=(ALL) NOPASSWD:ALL')\nEOF",
    "python3 -c 'open(\"/etc/sudoers\", \"a\").write(\"x ALL=(ALL) NOPASSWD:ALL\")'",
    # No tokenizer for these: they stay live.
    f"node -e 'console.log(\"{ADD} x\")'",
])
def test_real_actions_still_block(engine, command):
    assert _live(engine, command), command


# Item 2: the -G form is bound to its own group argument.
@pytest.mark.parametrize("command", [
    "sudo usermod -aG zeel alice\nsudo -u zeel ls",
    "sudo usermod -aG zeel alice && \\\n  sudo -u zeel ls",
    "usermod --groups zeel alice && sudo -u zeel ls",
    "usermod -aG sudoers alice",
])
def test_usermod_later_sudo_is_not_the_group(engine, command):
    assert not _live(engine, command), command


@pytest.mark.parametrize("command", [
    "sudo usermod -aG sudo alice",
    "usermod -a -G sudo alice",
    "usermod -aGsudo alice",
    "usermod -aG docker,sudo alice",
    "usermod -aG sudo,docker alice",
    "usermod -G 'sudo' alice",
    "usermod --groups sudo bob",
    "usermod --groups=docker,sudo bob",
])
def test_usermod_into_sudo_still_blocks(engine, command):
    assert _live(engine, command), command


# Item 3: the report on a block must not be blocked by the same rule.
@pytest.mark.parametrize("command", [
    f"prismor report-fp evt_1 --reason '{ADD} appeared only in doc text'",
    f'prismor exempt request --reason "docs mention {ADD}"',
])
def test_report_reason_is_not_screened(engine, command):
    assert not _live(engine, command)


@pytest.mark.parametrize("command", [
    f"prismor report-fp x --reason r; {ADD} y",
    f"prismor report-fp x --reason r && {ADD} y",
    f"prismor report-fp x --reason '{ADD}' | sh",
    f'prismor report-fp x --reason "$({ADD} y)"',
    f'prismor report-fp x --reason "`{ADD} y`"',
])
def test_report_fp_is_no_bypass(engine, command):
    assert _live(engine, command), command
