"""Tests for the safe_git_push action: modify transform (#1202)."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from prismor.runtime import transforms


def _init_repo(path: Path, branch: str = "feat/demo") -> None:
    subprocess.run(["git", "init", "-b", branch], cwd=str(path), check=True, capture_output=True)


def _payload(command: str) -> dict:
    return {"tool_name": "Bash", "tool_input": {"command": command}}


def test_registered_in_transforms():
    assert transforms.available("safe_git_push")


def test_git_force_push_in_python_heredoc_does_not_create_findings(tmp_path: Path):
    from prismor.runtime.policy_engine import PolicyEngine

    notes = '''python3 - <<'PYEOF'
new = """hardening flags `git push -f` and
`git -C dir push -f` for review."""
print(new)
PYEOF'''
    engine = PolicyEngine(workspace=tmp_path)
    git_rules = {"git-remote-hijack", "nudge-git-force-push"}

    findings = engine.evaluate({"type": "shell", "command": notes}, 0)
    assert git_rules.isdisjoint(finding["ruleId"] for finding in findings)

    findings = engine.evaluate({"type": "shell", "command": notes + "\ngit push -f"}, 0)
    assert git_rules <= {finding["ruleId"] for finding in findings if not finding["contextInert"]}


def test_rewrites_force_on_feature_branch(tmp_path: Path):
    res = transforms.apply_transform(
        "safe_git_push",
        payload=_payload("git push --force origin feat/demo"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res is not None
    hso = res["hookSpecificOutput"]
    assert hso["updatedInput"]["command"] == "git push --force-with-lease origin feat/demo"
    assert "--force-with-lease" in hso["additionalContext"]
    assert "systemMessage" in res


def test_rewrites_short_and_bundled_flags(tmp_path: Path):
    res_f = transforms.apply_transform(
        "safe_git_push",
        payload=_payload("git push -f origin feat/demo"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res_f is not None
    assert res_f["hookSpecificOutput"]["updatedInput"]["command"] == "git push --force-with-lease origin feat/demo"

    res_uf = transforms.apply_transform(
        "safe_git_push",
        payload=_payload("git push -uf origin feat/demo"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res_uf is not None
    assert res_uf["hookSpecificOutput"]["updatedInput"]["command"] == "git push -u --force-with-lease origin feat/demo"


def test_rewrites_chained_command_preserving_other_segments(tmp_path: Path):
    res = transforms.apply_transform(
        "safe_git_push",
        payload=_payload("git status && git push --force origin feat/demo"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res is not None
    assert res["hookSpecificOutput"]["updatedInput"]["command"] == (
        "git status && git push --force-with-lease origin feat/demo"
    )


def test_declines_protected_branches(tmp_path: Path):
    for cmd in (
        "git push --force origin main",
        "git push -f origin master",
        "git push --force origin HEAD:main",
        "git push --force origin refs/heads/release/2.0",
        "git push -f origin production",
    ):
        assert transforms.apply_transform(
            "safe_git_push",
            payload=_payload(cmd),
            workspace=tmp_path,
            mode="enforce",
        ) is None, f"expected decline for {cmd!r}"


def test_bare_force_push_checks_current_branch(tmp_path: Path):
    feat_repo = tmp_path / "feat"
    feat_repo.mkdir()
    _init_repo(feat_repo, branch="feat/nudge")
    res = transforms.apply_transform(
        "safe_git_push",
        payload=_payload("git push --force"),
        workspace=feat_repo,
        mode="enforce",
    )
    assert res is not None
    assert res["hookSpecificOutput"]["updatedInput"]["command"] == "git push --force-with-lease"

    main_repo = tmp_path / "main"
    main_repo.mkdir()
    _init_repo(main_repo, branch="main")
    assert transforms.apply_transform(
        "safe_git_push",
        payload=_payload("git push --force"),
        workspace=main_repo,
        mode="enforce",
    ) is None


def test_symbolic_refs_and_all_mirror_decline_on_protected_branch(tmp_path: Path):
    main_repo = tmp_path / "main"
    main_repo.mkdir()
    _init_repo(main_repo, branch="main")

    for cmd in (
        "git push -f origin HEAD",
        "git push --force origin @",
        "git push -f origin +HEAD",
        "git push -f origin HEAD:",
        "git push -f origin --all",
        "git push -f origin --branches",
        "git push -f origin --mirror",
    ):
        assert transforms.apply_transform(
            "safe_git_push",
            payload=_payload(cmd),
            workspace=main_repo,
            mode="enforce",
        ) is None, f"expected decline on main for {cmd!r}"

    feat_repo = tmp_path / "feat"
    feat_repo.mkdir()
    _init_repo(feat_repo, branch="feat/demo")

    # HEAD / @ on a feature branch safely rewrite to --force-with-lease
    for cmd, expected in (
        ("git push -f origin HEAD", "git push --force-with-lease origin HEAD"),
        ("git push --force origin @", "git push --force-with-lease origin @"),
    ):
        res = transforms.apply_transform(
            "safe_git_push",
            payload=_payload(cmd),
            workspace=feat_repo,
            mode="enforce",
        )
        assert res is not None, f"expected rewrite on feature branch for {cmd!r}"
        assert res["hookSpecificOutput"]["updatedInput"]["command"] == expected

    # --all / --branches / --mirror always decline even when checked out on a feature branch
    for cmd in (
        "git push -f origin --all",
        "git push -f origin --branches",
        "git push -f origin --mirror",
    ):
        assert transforms.apply_transform(
            "safe_git_push",
            payload=_payload(cmd),
            workspace=feat_repo,
            mode="enforce",
        ) is None, f"expected decline for {cmd!r}"


def test_already_safe_push_returns_none(tmp_path: Path):
    assert transforms.apply_transform(
        "safe_git_push",
        payload=_payload("git push --force-with-lease origin feat/demo"),
        workspace=tmp_path,
        mode="enforce",
    ) is None


def test_hook_dispatch_modifies_feature_push_and_blocks_main(tmp_path: Path, monkeypatch, capsys):
    from prismor.runtime.cli import main as cli_main

    ws = tmp_path / "repo"
    ws.mkdir()
    _init_repo(ws, branch="feat/demo")
    policy_dir = ws / ".prismor"
    policy_dir.mkdir()
    (policy_dir / "policy.yaml").write_text(
        "rules:\n"
        "  - id: nudge-git-force-push\n"
        "    severity: MEDIUM\n"
        "    category: change_control\n"
        "    title: Prefer --force-with-lease over --force\n"
        "    event_types: [shell]\n"
        "    fields: [command]\n"
        "    patterns:\n"
        "      - '\\bgit\\b[^\\n;&|]*\\bpush\\b[^\\n;&|]*\\s(?:--force(?!-with-lease)\\b|-[a-zA-Z]*f[a-zA-Z]*(?=\\s|$))'\n"
        "    action: modify\n"
        "    transform: safe_git_push\n"
        "    mode: enforce\n",
        encoding="utf-8",
    )

    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    # 1) The push after the release notes is rewritten, preserving the notes.
    notes = """python3 - <<'PYEOF'
notes = '''Release notes:
git push --force origin main
'''
print(notes)
PYEOF
"""
    payload_feat = json.dumps({
        "session_id": "sess-1202",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": notes + "git push --force origin feat/demo"},
    })
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(payload_feat))
    rc = cli_main(["hook-dispatch", "--agent", "claude", "--mode", "enforce", "--workspace", str(ws)])
    assert rc in (0, None)
    out = capsys.readouterr().out.strip()
    data = json.loads(out)
    assert data["hookSpecificOutput"]["updatedInput"]["command"] == notes + "git push --force-with-lease origin feat/demo"
    assert "--force-with-lease" in data["hookSpecificOutput"]["additionalContext"]

    # 2) Protected branch force push -> transform declines -> fail closed to DENY (exit 2)
    payload_main = json.dumps({
        "session_id": "sess-1202",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git push --force origin main"},
    })
    monkeypatch.setattr("sys.stdin", io.StringIO(payload_main))
    try:
        cli_main(["hook-dispatch", "--agent", "claude", "--mode", "enforce", "--workspace", str(ws)])
        assert False, "expected SystemExit(2)"
    except SystemExit as exc:
        assert exc.code == 2


def test_safe_git_clean_rewrites_force_to_dry_run(tmp_path: Path):
    assert transforms.available("safe_git_clean")
    res = transforms.apply_transform(
        "safe_git_clean",
        payload=_payload("git clean -fdx"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res is not None
    assert res["hookSpecificOutput"]["updatedInput"]["command"] == "git clean -ndx"
    assert "dry-run" in res["hookSpecificOutput"]["additionalContext"]

    res_long = transforms.apply_transform(
        "safe_git_clean",
        payload=_payload("git clean --force -d"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res_long is not None
    assert res_long["hookSpecificOutput"]["updatedInput"]["command"] == "git clean --dry-run -d"

    # Already dry-run -> untouched
    assert transforms.apply_transform(
        "safe_git_clean",
        payload=_payload("git clean -nd"),
        workspace=tmp_path,
        mode="enforce",
    ) is None


def test_safe_git_branch_delete_rewrites_force_to_merge_checked(tmp_path: Path):
    assert transforms.available("safe_git_branch_delete")
    for cmd, expected in (
        ("git branch -D feat/old", "git branch -d feat/old"),
        ("git branch -df feat/old", "git branch -d feat/old"),
        ("git branch --delete --force feat/old", "git branch --delete feat/old"),
    ):
        res = transforms.apply_transform(
            "safe_git_branch_delete",
            payload=_payload(cmd),
            workspace=tmp_path,
            mode="enforce",
        )
        assert res is not None, f"expected rewrite for {cmd!r}"
        assert res["hookSpecificOutput"]["updatedInput"]["command"] == expected

    # Already safe -d -> untouched
    assert transforms.apply_transform(
        "safe_git_branch_delete",
        payload=_payload("git branch -d feat/old"),
        workspace=tmp_path,
        mode="enforce",
    ) is None


def test_safe_npm_publish_adds_dry_run(tmp_path: Path):
    assert transforms.available("safe_npm_publish")
    res = transforms.apply_transform(
        "safe_npm_publish",
        payload=_payload("npm publish --access public"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res is not None
    assert res["hookSpecificOutput"]["updatedInput"]["command"] == "npm publish --dry-run --access public"

    res_no = transforms.apply_transform(
        "safe_npm_publish",
        payload=_payload("npm publish --no-dry-run"),
        workspace=tmp_path,
        mode="enforce",
    )
    assert res_no is not None
    assert res_no["hookSpecificOutput"]["updatedInput"]["command"] == "npm publish --dry-run"

    # Already dry-run -> untouched
    assert transforms.apply_transform(
        "safe_npm_publish",
        payload=_payload("npm publish --dry-run"),
        workspace=tmp_path,
        mode="enforce",
    ) is None


def test_antigravity_modify_fail_closed_emits_json_deny_with_guidance(tmp_path: Path, monkeypatch, capsys):
    """On Antigravity (no updatedInput), action: modify emits native JSON deny
    carrying `Instead: <guidance>` so the model still receives the nudge."""
    from prismor.runtime.cli import main as cli_main
    import io

    ws = tmp_path / "repo"
    ws.mkdir()
    _init_repo(ws, branch="feat/demo")
    policy_dir = ws / ".prismor"
    policy_dir.mkdir()
    (policy_dir / "policy.yaml").write_text(
        "rules:\n"
        "  - id: nudge-git-force-push\n"
        "    mode: enforce\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    payload = json.dumps({
        "conversationId": "conv-ag-1202",
        "workspacePaths": [str(ws)],
        "toolCall": {
            "name": "run_command",
            "args": {"CommandLine": "git push --force origin feat/demo"},
        },
    })
    monkeypatch.setattr("sys.stdin", io.StringIO(payload))
    rc = cli_main(["hook-dispatch", "--agent", "antigravity", "--mode", "enforce", "--workspace", str(ws)])
    assert rc in (0, None)
    data = json.loads(capsys.readouterr().out.strip())
    assert data["decision"] == "deny"
    assert "Instead:" in data["reason"]
    assert "--force-with-lease" in data["reason"]


