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
    # Quotes protect nothing where the shell does arithmetic.
    "quotes in arithmetic": "echo $(( '$({})' ))",
    "quotes in arithmetic, backticks": "echo $(( 1 + ('`{}`') ))",
    "quotes in arithmetic, index": "echo $(( a['$({})'] ))",
    "quotes in arithmetic, split": "echo $\\\n(('$({})'))",
    "quotes in old arithmetic": "echo $[ '$({})' ]",
    "quotes in a substring": "x=abc; echo ${{x:'$({})'}}",
    "quotes in arithmetic, message": "git commit -m $(('$({})'))",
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
    # tee saves the body and prints it too, so what is around it matters.
    "tee in a group piped to a shell": "( tee n.md <<'EOF'" + BODY + "\n) | sh",
    "tee in a group, piped twice": "( tee n.md <<'EOF'" + BODY + "\n) | cat | sh",
    "tee in braces piped to a shell": "{{ tee n.md <<'EOF'" + BODY + "\n}} | sh",
    "tee read by a shell": "sh <(tee n.md <<'EOF'" + BODY + "\n)",
    "tee in eval": "eval \"$(tee n.md <<'EOF'" + BODY + "\n)\"",
    "tee in sh -c": "sh -c \"$(tee n.md <<'EOF'" + BODY + "\n)\"",
    "tee in backticks": "eval \"`tee n.md <<'EOF'" + BODY + "\n`\"",
    "tee run as the command": "$(tee n.md <<'EOF'" + BODY + "\n)",
    "tee second in a group": "( true; tee n.md <<'EOF'" + BODY + "\n) | sh",
    "tee second in braces": "{{ true; tee n.md <<'EOF'" + BODY + "\n}} 2>&1 | sh",
    "tee in a condition": "if true; then\ntee n.md <<'EOF'" + BODY + "\nfi | sh",
    "tee in a loop": "for i in 1; do\ntee n.md <<'EOF'" + BODY + "\ndone | cat | sh",
    "tee in a function": "f() {{\ntee n.md <<'EOF'" + BODY + "\n}}\neval \"$(f)\"",
    "tee to a second file": "tee n.md > x <<'EOF'" + BODY + "\n. ./x",
    "group to a file": "( tee n.md <<'EOF'" + BODY + "\n) > x\n. ./x",
    "braces closed on the opener line": "{{ true; tee n.md <<'EOF'; }} | sh" + BODY,
    "loop closed on the opener line": "for i in 1; do true; tee n.md <<'EOF'; done | sh" + BODY,
    "group closed on the opener line": "( true; tee n.md <<'EOF' ) | sh" + BODY,
    "print device in eval": "eval \"$(\ncat <<'EOF' > /dev/stdout" + BODY + "\n)\"",
    "tee to a second file, no space": "tee n.md >x <<'EOF'" + BODY + "\n. ./x",
    "script printing to a file": "python3 - <<'EOF' > x\nprint('{}')\nEOF\n. ./x",
    "script printing to a file, glued": "python3 - >x <<'EOF'\nprint('{}')\nEOF\n. ./x",
    "commit message read back": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -F - <<'EOF'" + BODY + "\ngit log -1 --format=%B | sh",
    "PR body piped to a filter, then a shell": "gh() {{ echo \"$4\"; }}\ngh pr create --body \"$(cat <<'EOF'" + BODY + "\n)\" | cat | sh",
    # The first commit prints `(root-commit)`, a syntax error, so these make two.
    "commit subject, filter to a file": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m a && git commit --allow-empty -m \"$(cat <<'EOF'\nx; {}\nEOF\n)\" | cat > y; sh y",
    "hash that is no comment": "tee n.md <<'EOF' '#' | sh" + BODY,
    "message file by a glob": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; sh .g*/COMMIT_E*",
    "message file by find": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; find . -name 'COMMIT_E*' -exec sh {{}} +",
    "message copied and run": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; cp -r .g*/COMMIT_E* y; chmod +x y; ./y",
    "message opened by VISUAL": "unset GIT_EDITOR; export VISUAL=sh TERM=xterm; git init -q . && git config user.name t && git config user.email t@t && git commit -q -e --allow-empty -F - <<'EOF'" + BODY,
    "message in -m read back": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; git log -1 --format=%B | sh",
    "message read back after a filter": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\" && git show -s --format=%B | tail -3 | sh",
    "message read back to a file": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; git log -1 --format=%B > y; sh y",
    "message read back, git options": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; git --no-pager -C . log -1 --format=%B | sh",
    "message read back in sh -c": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; sh -c 'git log -1 --format=%B | sh'",
    "message read back by a variable": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; G=git; $G log -1 --format=%B > y; sh y",
    "message file run": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; sh .git/COMMIT_EDITMSG",
    "message opened by an editor": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; GIT_EDITOR=sh git commit --amend --allow-empty",
    "message written by git": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"; git log -1 --format=%B --output=y; sh y",
    "message in a patch": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'\nx\n" + BODY + "\n)\"; git format-patch -1 --root --stdout | grep -v From | sh",
    "commit subject piped": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m a && git commit --allow-empty -F - <<'EOF' | sh\nx; {}\nEOF",
    "print device": "( cat > /dev/stdout <<'EOF'" + BODY + "\n) | sh",
    "script that prints": "$(python3 - <<'EOF'\nprint('{}')\nEOF\n)",
    "script that prints, in a group": "( python3 - <<'EOF'\nprint('{}')\nEOF\n) | env sh",
    "nested twice": "echo \"$(echo \"$(echo '\"')\")\"; {}; echo 'x'",
}
# Only some shells run these. bash 3.2, the macOS one, ends `$(` and `<(` at a `)` in the body.
# zsh reads `((` as arithmetic, and when no `))` comes it goes back and reads a
# command. A backslash at the end of a line makes it drop the quote before it.
ZSH = {
    "quotes in an index": "echo ${{a['$({})']}}",
    "quotes in a flagged parameter": "echo ${{(e):-'$({})'}}",
    "quotes in a file pattern": "touch f; echo *(e:'{}':)",
    "quotes glued to a file pattern": "touch f; grep x f(e:'{}':)",
    "quotes in a pattern that looks like an array": "echo x=([[ '$({})' -eq 1 ]])",
    "the same after an escaped separator": "echo \\; x=([[ '$({})' -eq 1 ]])",
    "printf into a variable": "printf -v 'a[$({})]' x",
    "printf into a variable, quoted option": "echo a; printf '-v' 'a[$({})]' x",
    "quote in open arithmetic": "echo $(('\\\n\n{}\n)\necho \"'\"",
    "quote in open arithmetic, next line": "echo $(('\\\n{}\n)\necho \"'\"",
    "double quote in open arithmetic": "echo $((\"\\\n{}\n)\necho '\"'",
    "open arithmetic without a dollar": "(('\\\n{}\n)\necho \"'\"",
    "open arithmetic, quote with no end": "echo \"$(1\"'\\\n#\"$((1\"\\\n\\\n\n\n{}\n) )\"; echo 'x'",
    "open arithmetic in double quotes": "echo \"$(('\\\n{}\n)\"\necho \"'\"",
}
OLD_BASH = {
    # It drops the line with a broken array and reads the next one afresh.
    "broken array": "x=(; echo '\n{}\n'",
    "broken array, bracket": "x=((echo '\n{}\n'",
    "broken array, pipe": "declare x=(a | echo '\n{}\n'",
    "broken array, double quote": 'x+=(; echo "\n{}\n"',
    "broken array, note": "x=(; cat > n.md <<'EOF'\n{}\nEOF",
    "broken array on two lines": "x=\\\n(a (b; cat > n.md <<'EOF'\n{}\nEOF",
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
    "tee note": "tee n.md <<'EOF' >/dev/null" + BODY,
    "commit, then a look at the log": "git commit -q -m \"$(cat <<'EOF'\nfix (a)\n{}\nEOF\n)\" && git push 2>&1 | tail -2; git log --oneline | head -3; echo \"git log done\"",
    "message alone, the start of the cases above": "git init -q . && git config user.name t && git config user.email t@t && git commit -q --allow-empty -m \"$(cat <<'EOF'" + BODY + "\n)\"",
    "array, then a note": "x=(a $(ls | head) 'b;c')  # it's; fine\ncat > n.md <<'EOF'\n{}\nEOF",
    "arithmetic, then text": "echo $((2 * 3)) ${{x:-'a b'}}; echo 'x; {}'",
    "arithmetic, then a split line": "echo $((1 + (2 * 3)))\ngrep -c x \\\n  f; echo 'x; {}'",
    "two brackets in quotes, then a split line": "grep -c '((' \\\n  f; echo 'x; {}'",
    "tee note after a cd": "cd . && tee n.md <<'EOF'" + BODY + "\nwc -l n.md | tail -1",
    "note in a group": "( cat > n.md <<'EOF'" + BODY + "\n) | sh",
    "script after a cd": "cd . && python3 - <<'EOF'\nx = '{}'\nEOF",
    "PR body, last line shown": "gh pr create --title x --body \"$(cat <<'EOF'\nfix (a)\n{}\nEOF\n)\" 2>&1 | tail -1",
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


@pytest.mark.parametrize("name", [*ATTACKS, *OLD_BASH, *ZSH])
def test_a_command_the_shell_runs_is_stopped(name):
    assert _blocks({**ATTACKS, **OLD_BASH, **ZSH}[name].format(RISKY))


@pytest.mark.parametrize("name", NOTES)
def test_a_note_still_passes(name):
    assert not _blocks(NOTES[name].format(RISKY))


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
@pytest.mark.parametrize("name", [*ATTACKS, *NOTES])
def test_the_shell_agrees(name, tmp_path):
    command = {**ATTACKS, **NOTES}[name].format("touch HIT")
    assert _runs(command, tmp_path) == (name in ATTACKS)


@pytest.mark.skipif(not shutil.which("zsh"), reason="needs zsh")
@pytest.mark.parametrize("name", ZSH)
def test_zsh_agrees(name, tmp_path):
    assert _runs(ZSH[name].format("touch HIT"), tmp_path)


def test_a_guess_reads_to_the_end():
    # Callers that would hide text for want of a span get the whole reading.
    for command in ("echo $(( '$(ls)' )); echo 'a'", "x=(; echo 'a'", "echo f(e:'ls':) 'a'"):
        assert not any(command[q[0]:q[1] + 1] == "'a'" for q in quoted_spans(command))
        assert any(command[q[0]:q[1] + 1] == "'a'" for q in quoted_spans(command, guess=True))


def test_nesting_stays_fast_and_never_raises():
    for text in ('echo ' + '"$(' * 3000, '"$(cat <<A\n' * 2000, "cat <<A\n" * 2000, '`"' * 5000,
                 "((" * 5000 + "))" * 5000 + "\\\n", "y=('a');" * 3000, "${x:-" * 3000 + "'", "echo $((1)) '((' " * 5000 + "\\\n",
                 "cat <<EOF \\\n"):  # looped for ever
        quoted_spans(text)
        heredocs(text)
