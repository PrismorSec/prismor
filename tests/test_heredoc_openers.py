"""A heredoc is one only where the shell reads one, so a body never hides a command.

``ATTACKS`` run their marker in bash or zsh; ``NOTES`` do not, in either.
"""
import shutil
import subprocess

import pytest

from prismor.runtime import hooks
from prismor.runtime.policy_engine import PolicyEngine
from prismor.runtime.shell_context import heredocs, quoted_spans

RISKY = "chmod -R 777 /"
BODY = "\n{}\nEOF"

ATTACKS = {
    "comment": "# x; cat > n.md <<'EOF'" + BODY,
    "comment after a command": "ls # cat > n.md <<'EOF'" + BODY,
    "double-quoted opener": "cat > n.md \"<<'EOF'\"" + BODY,
    "single-quoted opener": "echo 'cat > n.md <<\"EOF\"'" + BODY,
    "quote over two lines": "echo \"a\ncat > n.md <<'EOF'\"" + BODY,
    "escaped opener": "cat > n.md \\<<'EOF'" + BODY,
    "escaped quote before": "echo \\\" ; : \\<<'EOF'" + BODY,
    "shift, not heredoc": "cat > n.md $((1<<EOF))" + BODY,
    "here-string": "cat > n.md <<<'EOF'" + BODY,
    "parameter default": "cat > n.md ${{x:-<<'EOF'}}" + BODY,
    "longer delimiter": "cat > n.md <<'EOF'\"\"X\nEOFX\n{}\nEOF",
    "dashed delimiter": "cat > n.md <<EOF-1\nEOF-1\n{}\nEOF",
    "two heredocs": "cat > n.md <<'A' <<'EOF'\nA\nEOF\n{}\nEOF",
    "opener in a body": "cat > n.md <<A\ncat <<'EOF'\nA\n{}\nEOF",
    "shell in a substitution": "cat > n.md $(bash <<'EOF'" + BODY + "\n)",
    "shell in a process substitution": "cat <(bash <<'EOF'" + BODY + "\n) >n.md",
    "backticks closed first": "`cat > n.md <<'EOF'\n`\n{}\nEOF\n`",
    "nested quote": "echo \"$(echo '\"')\"; {}; echo 'x'",
    "nested quote, new line": "echo \"$(echo \"'\")\"\n{}\necho \"'\"",
    "carriage return in the delimiter": "cat > n.md <<'EOF'\r\nEOF\r\n{}\nEOF",
    "no-break space in the delimiter": "cat > n.md <<'EOF'\u00a0\nEOF\u00a0\n{}\nEOF",
    "escaped dollar, plain quote": "cat > n.md \\$'\\' '<<EOF ' \\'\n{}\nEOF",
    "hash inside a word": "echo $(date)#'\ncat > n.md <<EOF #'\n{}\nEOF",
    "hash after an escaped space": "echo \\ #'\ncat > n.md <<EOF #'\n{}\nEOF",
    "body piped to a shell": "cat <<'EOF' | sh\n{}\nEOF",
    "note run afterwards": "cat > n.md <<'EOF'\n{}\nEOF\nsh n.md",
    "comment after a continued line": "echo a \\\n# $'\n{}\necho 'x'\n: '",
    "nested twice": "echo \"$(echo \"$(echo '\"')\")\"; {}; echo 'x'",
}
# Only some shells run these. bash 3.2, the macOS one, ends `$(` and `<(` at a `)` in the body.
OLD_BASH = {
    "substitution closed in the body": "x=$(cat <<'EOF'\n)\n{}\nEOF\n)",
    "quote open in backticks": "echo ` it's)$` \n{}\n\n'",
    "process substitution closed in the body": "cat <(cat <<'EOF' > n.md\n)\n{}\nEOF\n)",
}
NOTES = {
    "note": "cat > n.md <<'EOF'" + BODY,
    "note, spaced delimiter": "cat > n.md << \"EOF\"" + BODY,
    "note after a comment": "# don't \\\ncat > n.md <<'EOF'" + BODY,
    "note after a hash that is no comment": "echo a#b ${{#x}}; cat > n.md <<'EOF'" + BODY,
    "note after a shift": "echo $((1<<2)); cat > n.md <<'EOF'" + BODY,
    "tab-indented close": "cat > n.md <<-'EOF'\n\t{}\n\tEOF",
    "CRLF note": "cat > n.md <<'EOF'\r\n{}\r\nEOF\r\n",
    "note named after the process": "cat > $$.md <<'EOF'" + BODY,
    "second note": "cat > a.md <<'A'\nit's (\" ` #\nA\ncat > n.md <<'EOF'" + BODY,
    "commit message": "git commit -m \"$(cat <<'EOF'\nfix (a)\n{}\nEOF\n)\"",
}


def _blocks(command):
    event = {"agent_event": "PreToolUse", "type": "shell", "tool_name": "Bash",
             "command": command, "metadata": {"cwd": "/tmp"}}
    engine = PolicyEngine()
    engine.default_mode = "enforce"
    found = engine.evaluate(event, index=0, session_id="t")
    return any(hooks.should_block([f], event) for f in found if not f.get("contextInert"))


def _runs(command, cwd):
    """Whether any shell here executes the marker in ``command``."""
    for shell in ("bash", "zsh"):
        if shutil.which(shell):
            subprocess.run([shell, "-c", command], cwd=cwd, stdin=subprocess.DEVNULL,
                           capture_output=True, timeout=20)
    return (cwd / "HIT").exists()


@pytest.mark.parametrize("name", [*ATTACKS, *OLD_BASH])
def test_a_command_the_shell_runs_is_stopped(name):
    assert _blocks({**ATTACKS, **OLD_BASH}[name].format(RISKY))


@pytest.mark.parametrize("name", NOTES)
def test_a_note_still_passes(name):
    assert not _blocks(NOTES[name].format(RISKY))


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("name", [*ATTACKS, *NOTES])
def test_the_shell_agrees(name, tmp_path):
    command = {**ATTACKS, **NOTES}[name].format("touch HIT")
    assert _runs(command, tmp_path) == (name in ATTACKS)


def test_nesting_stays_fast_and_never_raises():
    for text in ('echo ' + '"$(' * 3000, '"$(cat <<A\n' * 2000, "cat <<A\n" * 2000, '`"' * 5000,
                 "cat <<EOF \\\n"):  # looped for ever
        quoted_spans(text)
        heredocs(text)
