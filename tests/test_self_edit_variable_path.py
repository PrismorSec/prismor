"""Prose about Prismor written to a file a variable names, then sent to GitHub.

`S=/tmp; cat > $S/b.md <<'E' .. E; R=$(gh pr create --body-file $S/b.md)` was
refused because the body quoted a guarded subcommand in backticks. The same
body stays live wherever a shell could get it. Evaluated as text, never run."""
import pytest

from prismor.runtime.policy_engine import PolicyEngine
from test_unlock_window_lift import _dispatch, _policy_dir

RUN = "prismor " + "workspace personal"
SENTENCE = f"- docs and the `{RUN}` text changed"
ROW = f"| `cli.py` | `{RUN}` text |"
SCRIPT = RUN  # a line of its own: what a shell would run
S = "S=/tmp/x; "
GH = "gh pr create -R o/r --title 'feat(x): t' --body-file $S/b.md"


def _write(text, target="$S/b.md", word="'E'"):
    return f"cat > {target} <<{word}\n{text}\nE\n"


@pytest.fixture
def blocks(tmp_path):
    (tmp_path / ".git").mkdir()
    engine = PolicyEngine(workspace=tmp_path)

    def check(command):
        event = {"type": "shell", "agent": "claude", "agent_event": "PreToolUse", "command": command,
                 "metadata": {"cwd": str(tmp_path)}}
        return any(f["ruleId"] == "prismor-self-edit" and not f.get("contextInert")
                   for f in engine.evaluate(event, index=0))
    return check


ALLOWED = [
    S + _write("{}") + GH,
    S + _write("{}") + f"R=$({GH})",
    S + _write("{}") + f'R="$({GH} 2>&1)"; echo "$R"',
    S + _write("{}") + f"cd ../w && R=$({GH}) && echo $R",
    S + _write("{}") + "R=$(gh pr create \\\n  --title t \\\n  --body-file $S/b.md) && echo $R",
    # The shape that was refused: two bodies, a captured gh, a sed with escaped backticks.
    S + _write("see `feat/m`", "$S/a.md") + _write("{}") + f"cd ../w && R=$({GH}) && echo $R\n"
    + "sed -i '' \"s#(https://github.com/o/r PR, branch \\`feat/m\\`)#($R)#\" $S/a.md; grep -n one $S/a.md\n"
    + "cd ../v && gh pr create -R o/v --title u --body-file $S/a.md",
    "F=/tmp/b.md; " + _write("{}", "$F") + "gh pr create --body-file $F",
    "F=/tmp/b.md\n" + _write("{}", '"$F"') + 'gh issue comment 3 -F "$F"',
    "S=/tmp; F=$S/b.md; " + _write("{}", "${F}") + "wc -l ${F}",
    _write("{}", "/tmp/b.md") + "R=$(gh pr create --body-file /tmp/b.md) && echo $R",
]


@pytest.mark.parametrize("text", [SENTENCE, ROW])
@pytest.mark.parametrize("command", ALLOWED)
def test_prose_is_allowed(blocks, command, text):
    assert not blocks(command.replace("{}", text))


STILL_BLOCKED = [
    # Really run.
    RUN, f"R=$({RUN})", f"echo `{RUN}`", f"S=/tmp; {RUN}",
    # Written to a variable path, then run.
    S + _write("{}", "$S/b.sh") + "bash $S/b.sh",
    S + _write("{}") + "bash $S/b.md",
    "F=/tmp/b.sh; " + _write("{}", "$F") + "bash $F",
    "F=/tmp/b.md; " + _write("{}", "$F") + "bash $F",
    "F=/tmp/b.md; " + _write("{}", "$F") + "sh -c '. $F'",
    "F=/tmp/b.md; " + _write("{}", "$F") + "chmod +x $F; $F",
    "F=/tmp/b.md; " + _write("{}", "$F") + "cp $F /tmp/run; /tmp/run",
    "F=/tmp/b.md; " + _write("{}", "$F") + "cat $F | sh",
    "F=/tmp/b.md; export F; " + _write("{}", "$F") + "make run",
    # What gh prints is the body, or something else is captured.
    S + _write("{}") + "R=$(gh pr create --dry-run --body-file $S/b.md); bash -c \"$R\"",
    S + _write("{}") + "R=$(gh pr create --dry-run --body-file $S/b.md); python3 x.py \"$R\"",
    S + _write("{}") + "R=$(gh pr create --dry\"-run\" --body-file $S/b.md); python3 x.py \"$R\"",
    "X=--dry-run; F=/tmp/b.md; " + _write("{}", "$F") + "R=$(gh pr create $X --body-file $F); python3 x.py \"$R\"",
    S + _write("{}") + "R=$(cat $S/b.md); bash -c \"$R\"",
    S + _write("{}") + "R=$(gh pr view 3 --json body); python3 x.py \"$R\"; wc $S/b.md; x=$(cat $S/b.md)",
    S + _write("{}") + f"R=$({GH}); bash -c \"$R\"",
    S + _write("{}") + f"R=$({GH} | tee /tmp/x.sh)",
    # The variable is not one plain value, set first.
    "F=/tmp/b.md; F=/tmp/c.sh; " + _write("{}", "$F") + "wc $F",
    "F=/tmp/b; F+=.md; " + _write("{}", "$F") + "wc $F",
    "F=$(mktemp); " + _write("{}", "$F") + "F=x; wc $F",
    "F=/tmp/b.md; read F; " + _write("{}", "$F") + "wc $F",
    "F=/tmp/b.md; printf -vF /tmp/run; " + _write("{}", "$F") + "wc $F",
    "true || F=/tmp/b.md; " + _write("{}", "$F") + "wc $F",
    "F=/tmp/b.md cat > $F <<'E'\n{}\nE\nwc $F",
    "PATH=/tmp/b.md; " + _write("{}", "$PATH") + "wc x",
    # The shell expands this body.
    S + _write("{}", word="E") + f"R=$({GH})",
    "F=/tmp/b.md; " + _write("{}", "$F", word="E") + "wc $F",
]


@pytest.mark.parametrize("command", STILL_BLOCKED)
def test_still_blocked(blocks, command):
    # The sentence alone matches nothing in a few spellings; a bare line always does.
    text = f"{SENTENCE}\n{SCRIPT}"
    assert blocks(command.replace("{}", text))


def test_long_command_is_read_in_time(blocks):
    import time
    start = time.monotonic()
    blocks(S + _write(SENTENCE) + "R=$(gh pr create " + "$abcdefgh 'x y' " * 200 + "(")
    assert time.monotonic() - start < 5


def test_through_the_hook(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    shop = _policy_dir(tmp_path / "shop")
    write = S + _write(f"{SENTENCE}\n{ROW}")
    assert _dispatch(tmp_path, write + f"R=$({GH}) && echo $R", cwd=shop, pinned=False).returncode == 0
    assert _dispatch(tmp_path, write + "bash $S/b.md", cwd=shop, pinned=False).returncode == 2
