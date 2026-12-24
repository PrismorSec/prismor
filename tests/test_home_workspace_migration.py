"""Workspace == $HOME: ~/.prismor is the live store, so the one-time legacy
migration must not treat it as a source and re-run on every hook call."""
import sqlite3

from prismor.runtime import store


def test_home_workspace_migrates_once(tmp_path, monkeypatch):
    home = tmp_path / ".prismor"
    monkeypatch.setattr(store, "prismor_home", lambda: home)
    (tmp_path / ".prismor-warden").mkdir()
    (tmp_path / ".prismor-warden" / "warden.db").write_bytes(b"")
    calls = []
    monkeypatch.setattr(store, "_merge_sqlite_db_once", lambda s, d: calls.append(s))

    store.get_data_dir(tmp_path)
    assert calls and all(c.parent != home for c in calls)

    # The live store changes under normal use; that must not re-trigger the merge.
    (home / "sessions").mkdir(exist_ok=True)
    (home / "sessions" / "s.jsonl").write_text("{}\n")
    calls.clear()
    store.get_data_dir(tmp_path)
    assert calls == []


def _legacy_store(root, db_name, tag):
    for child in ("sessions", "scoped", "taint"):
        (root / child).mkdir(parents=True)
        (root / child / f"{tag}.json").write_text("{}\n")
    con = sqlite3.connect(root / db_name)
    con.execute("CREATE TABLE sessions (session_id TEXT PRIMARY KEY)")
    con.execute("INSERT INTO sessions VALUES (?)", (tag,))
    con.commit()
    con.close()


def _imported(home):
    files = {p.stem for c in ("sessions", "scoped", "taint") for p in (home / c).glob("*.json")}
    if not (home / "prismor.db").exists():
        return files, set()
    con = sqlite3.connect(home / "prismor.db")
    rows = {r[0] for r in con.execute("SELECT session_id FROM sessions")}
    con.close()
    return files, rows


def test_relocated_home_does_not_import_the_default_home(tmp_path, monkeypatch):
    user, custom = tmp_path / "user", tmp_path / "custom"
    monkeypatch.setattr(store.Path, "home", lambda: user)
    monkeypatch.setenv("PRISMOR_HOME", str(custom))
    _legacy_store(user / ".prismor", "prismor.db", "live")
    _legacy_store(user / ".prismor-warden", "warden.db", "live-old")

    store.get_data_dir(user)
    assert _imported(custom) == (set(), set())

    # A project under $HOME still brings its own older stores along.
    _legacy_store(user / "proj" / ".prismor", "prismor.db", "proj")
    _legacy_store(user / "proj" / ".prismor-warden", "warden.db", "proj-old")
    store.get_data_dir(user / "proj")
    assert _imported(custom) == ({"proj", "proj-old"}, {"proj", "proj-old"})
