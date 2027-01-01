"""The session page header gets the sessions that started each other with its first data."""
import json

from prismor.runtime.agent_map import session_agents


def test_agents_reply_carries_the_launch_links(tmp_path, monkeypatch):
    folder = tmp_path / "apps" / "account" / "workspace"
    folder.mkdir(parents=True)
    for app_id, session, title, parent in (("local_a", "cli-a", "Review the PR", None),
                                           ("local_b", "cli-b", "Fix the regression", "local_a")):
        record = {"sessionId": app_id, "cliSessionId": session, "title": title}
        if parent:
            record["spawnedFrom"] = {"sessionId": parent}
        (folder / f"{app_id}.json").write_text(json.dumps(record))
    monkeypatch.setenv("PRISMOR_CLAUDE_APP_SESSIONS", str(tmp_path / "apps"))
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path / "home"))

    child = session_agents("cli-b")["launches"]
    assert child["title"] == "Fix the regression" and child["spawned_from"]["session"] == "cli-a"
    assert session_agents("cli-a")["launches"]["spawned"][0]["session"] == "cli-b"
    assert "launches" not in session_agents("cli-unknown")
