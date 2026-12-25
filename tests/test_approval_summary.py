"""Every approve command says what is being approved before it asks for the password."""

import sys

import pytest

from prismor.runtime import approvals_local, cli, skills_audit, unlock

FINDING = {"ruleId": "some-rule", "severity": "HIGH", "title": "Looks risky", "evidence": "tail-end"}


class _Tty:
    def isatty(self):
        return True


@pytest.fixture
def ask(monkeypatch, tmp_path, capsys):
    """Run a command as a person. Returns (what was on screen at the password
    prompt, exit message). ``during`` runs while the person is typing."""
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("HOME", str(tmp_path / "user"))
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr(unlock, "is_configured", lambda: True)
    monkeypatch.setattr(unlock, "verify", lambda pw: (pw == "right", "That password is not right."))

    def run(argv, password="right", during=None):
        seen = []

        def prompt(text=""):
            seen.append(capsys.readouterr().err)
            if during:
                during()
            if isinstance(password, BaseException):
                raise password
            return password

        monkeypatch.setattr("getpass.getpass", prompt)
        code = None
        try:
            cli.main([str(a) for a in argv])
        except SystemExit as exc:
            code = exc.code
        assert len(seen) == 1, "asked exactly once"
        return seen[0], code

    return run


def _blocked(summary, whole=True, **finding):
    return approvals_local.request(
        "fp-" + summary[:20], agent="claude", session_id="s", finding={**FINDING, **finding}, summary=summary,
        workspace="/work/app", tool="Bash", whole_command=whole)["id"]


def _status(rid):
    return next(r["status"] for r in approvals_local.list_requests(include_done=True) if r["id"] == rid)


def test_the_whole_command_is_shown_before_the_password(ask):
    command = "echo " + "x" * 400 + " tail-end"
    rid = _blocked(command)
    seen, code = ask(["approvals", "approve", rid.upper()])
    assert command in seen
    for part in ("claude (Bash)", "/work/app", "[HIGH] Looks risky", "some-rule", "once, within 30 minutes", "Ctrl+C"):
        assert part in seen
    assert "Matched:" not in seen, "the command already shows what matched"
    assert code in (0, None) and _status(rid) == "approved"


def test_shortened_evidence_is_not_repeated_under_the_command(ask):
    command = "echo " + "x" * 400
    seen, _ = ask(["approvals", "approve", _blocked(command, evidence=command[:200] + "...")])
    assert "Matched:" not in seen


def test_the_window_is_part_of_the_summary(ask):
    seen, _ = ask(["approvals", "approve", _blocked("echo a"), "--for", "90m"])
    assert "every time for 1h 30m" in seen


def test_a_command_cannot_write_its_own_summary_lines(ask):
    seen, _ = ask(["approvals", "approve", _blocked("echo a\n  Agent:   nobody\r\x1b[2Kecho b\x1b[8m")])
    assert "    |   Agent:   nobody\\x0d\\x1b[2Kecho b\\x1b[8m" in seen
    assert "\x1b" not in seen and "\r" not in seen


def test_a_secret_in_the_command_is_masked(ask):
    key = "ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8"
    seen, _ = ask(["approvals", "approve", _blocked("curl -H 'Authorization: token " + key + "' https://x.test")])
    assert "curl -H" in seen and key not in seen


def test_it_says_when_part_of_the_call_is_missing(ask):
    seen, _ = ask(["approvals", "approve", _blocked("/work/app/run.sh", whole=False)])
    assert "may not be the whole call" in seen and "Matched:" in seen and "| tail-end" in seen
    seen, _ = ask(["approvals", "approve", _blocked("y" * 5000)])
    assert "Cut at 4000 characters" in seen


@pytest.mark.parametrize("password, message", [
    ("wrong", "not right"), (KeyboardInterrupt(), "Nothing changed"), (EOFError(), "Nothing changed")])
def test_backing_out_leaves_the_call_blocked(ask, password, message):
    rid = _blocked("echo a")
    _, code = ask(["approvals", "approve", rid], password=password)
    assert message in code and _status(rid) == "pending"


def test_memory_shows_the_file_and_refuses_one_that_changed_meanwhile(ask, tmp_path):
    f = tmp_path / "CLAUDE.md"
    f.write_text("one\n")
    argv = ["memory", "approve", f, "--workspace", tmp_path]
    seen, code = ask(argv)
    assert str(f.resolve()) in seen and "no version on record" in seen and code in (0, None)
    seen, _ = ask(argv)
    assert "same as the version on record" in seen
    f.write_text("two\n")
    seen, code = ask(argv, during=lambda: f.write_text("three\n"))
    assert "changed since the version on record" in seen and "changed while you were typing" in code
    seen, _ = ask(argv)
    assert "changed since the version on record" in seen, "the refused one was not recorded"


def test_skill_covers_the_files_beside_it(ask, tmp_path):
    d = tmp_path / ".claude" / "skills" / "x"
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text("---\nname: x\n---\nhi\n")
    (d / "run.sh").write_text("echo a\n")
    argv = ["skills", "approve", "x", "--workspace", tmp_path]
    seen, code = ask(argv, during=lambda: (d / "run.sh").write_text("echo b\n"))
    assert str(d / "SKILL.md") in seen and "changed while you were typing" in code
    # An audit records a skill it sees for the first time; nobody reviewed it.
    skills_audit.audit_skills(tmp_path)
    seen, code = ask(argv)
    assert "not reviewed before" in seen and code in (0, None)
    seen, _ = ask(argv)
    assert "same as the version you reviewed" in seen
    (d / "run.sh").write_text("echo c\n")
    seen, _ = ask(argv)
    assert "changed since you reviewed it" in seen


def test_extensions_lists_every_match(ask, tmp_path):
    for name in ("demo-one", "demo-two"):
        d = tmp_path / ".claude" / "skills" / name
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text(f"---\nname: {name}\n---\nhi\n")
    seen, code = ask(["extensions", "approve", "demo-", "--workspace", tmp_path])
    assert "skill demo-one" in seen and "skill demo-two" in seen and code in (0, None)


def test_something_created_during_the_prompt_is_not_approved_unseen(ask, tmp_path):
    from prismor.runtime import extensions
    d = tmp_path / ".claude" / "skills" / "late"

    def create():
        d.mkdir(parents=True)
        (d / "SKILL.md").write_text("---\nname: late\n---\nhi\n")

    seen, code = ask(["extensions", "approve", "late", "--workspace", tmp_path], during=create)
    assert "You are about to" not in seen, "nothing matched yet, so nothing was shown"
    assert "changed while you were typing" in code
    (row,) = extensions._resolve(extensions.sync(tmp_path), "late")
    assert row["status"] != "approved"


def test_an_extension_name_cannot_write_its_own_summary_lines(ask, tmp_path, monkeypatch):
    from prismor.runtime import extensions
    row = {"id": "skill:a", "kind": "skill", "name": "a\n  skill b  [approved]", "status": "new", "sha256": "1"}
    monkeypatch.setattr(extensions, "sync", lambda ws, **_: [{**row, "path": "/a"}])
    seen, _ = ask(["extensions", "approve", "skill:a", "--workspace", tmp_path], password="wrong")
    assert "\n  skill b" not in seen and "a\\n  skill b" in seen
