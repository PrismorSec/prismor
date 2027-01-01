"""What a person meets when they use Prismor with Claude Code, Codex and
Antigravity: typed secrets, the setup wizard's defaults, and the texts that say
what to do next. Each test is a problem seen live on 2026-12-24."""
import io
import json
import re
import subprocess
from pathlib import Path

import pytest

from prismor.runtime import approvals_local, cli, hook_dispatch, setup_wizard, unblock
from prismor.runtime.cloaking import runtime as cloak_rt, secrets_store

# No vendor's key looks like these, so only the vault can recognise them.
_DB = "plum-Harbor-7731-quiet"
_LONGER = _DB + "-replica"


def _mark(name):
    return "@@SECRET:" + name + "@@"


@pytest.fixture
def vault(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRISMOR_SECRETS_DIR", str(tmp_path / "secrets"))
    secrets_store.add_secret("DB_PASS", _DB)
    return tmp_path


def test_registered_value_in_a_prompt_gets_its_own_placeholder(vault):
    names, clean = cloak_rt.auto_cloak_prompt_with_sanitized(f"connect with {_DB} please")
    assert names == ["DB_PASS"]
    assert clean == f"connect with {_mark('DB_PASS')} please"


def test_longer_value_wins_and_placeholders_stay_whole(vault):
    secrets_store.add_secret("REPLICA", _LONGER)
    secrets_store.add_secret("ODD", "DB_PASS1")  # its value is part of a placeholder's name
    text = f"{_LONGER} then {_DB} then {_mark('DB_PASS1')}"
    names, clean = cloak_rt.auto_cloak_prompt_with_sanitized(text)
    assert set(names) == {"REPLICA", "DB_PASS"}
    assert clean == f"{_mark('REPLICA')} then {_mark('DB_PASS')} then {_mark('DB_PASS1')}"


def test_settings_like_values_and_the_bypass_are_left_alone(vault):
    secrets_store.add_secret("DB_HOST", "localhost")
    assert cloak_rt.auto_cloak_prompt_with_sanitized("run it on localhost")[0] == []
    assert cloak_rt.auto_cloak_prompt_with_sanitized(f"!!allow {_DB}")[0] == []


def test_claude_does_not_repeat_the_stopped_prompt(vault):
    guard = Path(cloak_rt.__file__).parent / "hooks" / "userprompt-guard.sh"
    done = subprocess.run(["bash", str(guard)], capture_output=True, text=True, timeout=60,
                          input=json.dumps({"session_id": "s", "prompt": f"connect with {_DB}"}))
    out = json.loads(done.stdout)
    assert out["decision"] == "block" and _DB not in done.stdout
    assert out["hookSpecificOutput"] == {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": True}
    _, _, dispatched = hook_dispatch._auto_cloak_prompt_turn(
        f"connect with {_DB}", vault, "claude", None, session_id="s2", mode="enforce",
        supports_prompt_ctx=True, spawn_background=False)
    assert dispatched["hookSpecificOutput"]["suppressOriginalPrompt"] is True


@pytest.mark.parametrize("mode,stopped", [("enforce", True), ("observe", False)])
def test_codex_prompt_with_a_registered_value(vault, monkeypatch, capsys, mode, stopped):
    ws = vault / "repo"
    ws.mkdir()
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({
        "session_id": f"s-{mode}", "hook_event_name": "UserPromptSubmit", "cwd": str(ws),
        "prompt": f"connect with {_DB}"})))
    cli.main(["hook-dispatch", "--agent", "codex", "--mode", mode, "--workspace", str(ws)])
    out = capsys.readouterr().out
    assert _DB not in out and _mark("DB_PASS") in out
    assert ("!!allow" in out) is stopped
    assert (json.loads(out).get("decision") == "block") is stopped


# ── block and approval messages ──────────────────────────────────────────────

_RULES = """rules:
  - {id: deploy-ask, severity: HIGH, category: custom, title: Deploy needs approval, event_types: [shell],
     fields: [command], patterns: ['deploy-staging'], mode: enforce, action: step_up}
  - {id: plain-stop, severity: HIGH, category: custom, title: Plain stop, event_types: [shell],
     fields: [command], patterns: ['plain-word'], mode: enforce, action: block}
"""


def _call(vault, monkeypatch, capsys, agent, command, **extra):
    ws = vault / "repo"
    (ws / ".prismor").mkdir(parents=True, exist_ok=True)
    (ws / ".prismor" / "policy.yaml").write_text(_RULES)
    call = ({"toolCall": {"name": "run_command", "args": {"CommandLine": command, "Cwd": str(ws)}},
             "conversationId": "c1", "workspacePaths": [str(ws)]} if agent == "antigravity" else
            {"session_id": "s1", "hook_event_name": "PreToolUse", "cwd": str(ws), "tool_name": "Bash",
             "tool_input": {"command": command}})
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({**call, **extra})))
    try:
        cli.main(["hook-dispatch", "--agent", agent, "--mode", "enforce", "--workspace", str(ws)])
    except SystemExit:
        pass
    return capsys.readouterr()


@pytest.mark.parametrize("agent", ["claude", "antigravity"])
def test_approval_dialog_shows_the_command_and_no_ways_around(vault, monkeypatch, capsys, agent):
    out = json.loads(_call(vault, monkeypatch, capsys, agent, "cd app && deploy-staging --now").out)
    answer = out.get("hookSpecificOutput", out)
    assert answer.get("permissionDecision", answer.get("decision")) in ("ask", "force_ask")
    reason = answer.get("permissionDecisionReason") or answer["reason"]
    assert "cd app && deploy-staging --now" in reason and "Matched: deploy-staging" in reason
    assert "prismor allow" not in reason and "approvals approve" not in reason
    assert ("__prismor_cmd" in reason) is (agent == "claude")


def test_a_subagent_refusal_gives_the_way_out_once(vault, monkeypatch, capsys):
    out = _call(vault, monkeypatch, capsys, "claude", "deploy-staging", agent_id="a1").out
    assert json.loads(out)["hookSpecificOutput"]["permissionDecisionReason"].count("approvals approve") == 1


@pytest.mark.parametrize("has_password", [True, False])
def test_block_leads_with_a_way_out_that_works(vault, monkeypatch, capsys, has_password):
    monkeypatch.setattr("prismor.runtime.unlock.is_configured", lambda: has_password)
    err = _call(vault, monkeypatch, capsys, "codex", "cd app && echo plain-word").err
    assert "Matched: plain-word" in err
    timed, once = err.find("--expires 30m"), err.find("approvals approve")
    if has_password:
        assert timed == -1 and "asks for the Prismor password" in err
    else:
        assert 0 < timed < once and "none is set" in err
        assert "ask the user to run the first command (it needs no password)" in err
    assert len(err.strip().splitlines()) <= 11, err


def test_matched_words_are_named_past_the_cut_in_a_long_command(vault, monkeypatch, capsys):
    long = "echo start\n" + "echo filler line\n" * 120 + "echo plain-word"
    assert "Matched: plain-word" in _call(vault, monkeypatch, capsys, "codex", long).err


def test_help_text_that_fails_still_says_how_to_approve(vault, monkeypatch, capsys):
    monkeypatch.setattr(unblock, "format_unblock", lambda *a, **k: 1 / 0)
    err = _call(vault, monkeypatch, capsys, "codex", "echo plain-word").err
    assert "approvals approve" in err and "Do not try a different way" in err


def test_approve_without_a_password_names_the_way_that_works(vault, monkeypatch, capsys):
    monkeypatch.setattr("prismor.runtime.unlock.is_configured", lambda: False)
    _call(vault, monkeypatch, capsys, "codex", "echo plain-word")
    rid = next(r["id"] for r in approvals_local.list_requests())
    with pytest.raises(SystemExit):
        cli.main(["approvals", "approve", rid])
    assert f"--call {rid} --expires 30m" in capsys.readouterr().err


def test_matched_words_are_left_out_when_they_say_nothing():
    find = {"evidence": "plain-word", "pattern": "plain-word"}
    assert unblock.matched_text(find) == ""  # the whole command
    assert unblock.matched_text({**find, "pattern": "("}) == ""
    assert unblock.matched_text({"evidence": "a plain-word", "pattern": "plain-word", "source": "project_memory"}) == ""


# ── setup wizard ─────────────────────────────────────────────────────────────

def _press(monkeypatch, *keys):
    left = list(keys)
    shown = []
    monkeypatch.setattr(setup_wizard, "_read_key", lambda: left.pop(0))
    monkeypatch.setattr(setup_wizard, "_render", lambda lines: shown.append("\n".join(lines)))
    return shown


def test_enter_through_the_rule_picker_blocks_the_recommended_rules(monkeypatch):
    rules = setup_wizard._load_rules()
    _press(monkeypatch, setup_wizard._ENTER)
    picked = {r["id"] for r in setup_wizard._step_policy_select(rules) if r["on"]}
    assert picked and picked == {r["id"] for r in rules if r["recommended"]}


def test_rules_turned_off_stay_off_when_stepping_back(monkeypatch):
    rules = setup_wizard._load_rules()
    _press(monkeypatch, "a", setup_wizard._ENTER, setup_wizard._ENTER)  # "a" clears them all
    setup_wizard._step_policy_select(rules)
    assert not any(r["on"] for r in setup_wizard._step_policy_select(rules))


@pytest.mark.parametrize("agents,says", [(["claude"], "yes  (Claude Code)"), (["codex"], "Claude Code only")])
def test_review_screen_says_who_the_cloak_hooks_are_for(monkeypatch, tmp_path, agents, says):
    shown = _press(monkeypatch, setup_wizard._ENTER)
    setup_wizard._step_confirm(tmp_path, "enforce", setup_wizard._load_rules(), agents, cloak=True)
    assert says in shown[0]


def test_judge_descriptions_fit_an_80_column_terminal():
    assert max(len(desc) for *_, desc in setup_wizard._JUDGE_OPTS) <= 80 - 46


# ── texts ────────────────────────────────────────────────────────────────────

def test_pause_end_names_the_day_and_the_zone():
    assert re.fullmatch(r"\w{3} \d\d \w{3} \d\d:\d\d \S.*", cli._local_time(1_766_600_000))


def test_env_import_names_unmasked_settings_once(vault, capsys):
    env = vault / "app.env"
    env.write_text("DB_HOST=localhost\nTIER=dev\nDB_PASSWORD=plum-Harbor-9932-quiet\n")
    cli.main(["cloak", "add", "--env-file", str(env)])
    out, err = capsys.readouterr()
    assert "warning" not in err
    (line,) = [ln for ln in out.splitlines() if ln.startswith("Not masked")]
    assert line.endswith("DB_HOST, TIER")
