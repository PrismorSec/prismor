"""A hook call snapshots the session after every event, so the snapshot must
append only the new events rather than rewrite them all (it made each call
O(session): ~5s on a 2.4k-event session).

Run:  python3 tests/test_store_snapshot_incremental.py
"""
from __future__ import annotations

import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prismor.runtime import store

_SESSION = "sess-incr"
_ANALYSIS = {"findings": [], "feedMatches": [], "summary": {"riskScore": 0, "totalFindings": 0}}


def _events(n: int):
    return [{"type": "shell", "command": f"echo {i}", "ts": f"2026-01-01T00:00:{i:02d}Z"}
            for i in range(n)]


class TestSnapshotIncremental(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(tempfile.mkdtemp(prefix="prismor-incr-"))
        os.environ["PRISMOR_HOME"] = str(self.workspace)

    def _snapshot(self, events, append_only=True):
        store.save_session_snapshot(
            workspace=self.workspace, session_id=_SESSION, agent="claude",
            source="test", repo_url=None, events=events, analysis=_ANALYSIS,
            append_only=append_only,
        )
        conn = sqlite3.connect(store.initialize_database(self.workspace))
        try:
            return [r[0] for r in conn.execute(
                "SELECT command_text FROM events WHERE session_id = ? ORDER BY id", (_SESSION,))]
        finally:
            conn.close()

    def test_growing_log_appends_only_new_events(self):
        self._snapshot(_events(3))
        self.assertEqual(self._snapshot(_events(5)), [f"echo {i}" for i in range(5)])
        # Re-snapshotting the same log adds nothing.
        self.assertEqual(len(self._snapshot(_events(5))), 5)

    def test_shorter_log_is_rewritten_in_full(self):
        self._snapshot(_events(5))
        self.assertEqual(self._snapshot(_events(2)), ["echo 0", "echo 1"])

    def test_reparsed_session_is_rewritten_in_full(self):
        """ingest/replay re-parse the whole session: changed rows must be refreshed."""
        self._snapshot(_events(3), append_only=False)
        changed = [dict(e, command=e["command"] + "!") for e in _events(3)]
        self.assertEqual(self._snapshot(changed, append_only=False), ["echo 0!", "echo 1!", "echo 2!"])


class TestConcurrentSnapshotWriters(unittest.TestCase):
    def setUp(self):
        self._prev_home = os.environ.get("PRISMOR_HOME")
        self.workspace = Path(tempfile.mkdtemp(prefix="prismor-conc-"))
        os.environ["PRISMOR_HOME"] = str(self.workspace)

    def tearDown(self):
        if self._prev_home is None:
            os.environ.pop("PRISMOR_HOME", None)
        else:
            os.environ["PRISMOR_HOME"] = self._prev_home

    @unittest.skipIf(sys.platform == "win32", "file_lock uses POSIX fcntl; Windows locking is best-effort")
    def test_concurrent_live_writers_do_not_regress_sqlite_snapshot(self):
        import sqlite3
        import threading
        from unittest import mock

        from prismor.runtime import analysis as analysis_mod
        from prismor.runtime.proxy import Screen

        sid = "concurrent-snap-session"
        ev1 = {"ts": "2026-12-11T09:00:01Z", "type": "shell", "command": "echo one"}
        ev2 = {"ts": "2026-12-11T09:00:02Z", "type": "shell", "command": "echo two"}

        store.initialize_database(self.workspace)
        store.append_session_event(self.workspace, sid, ev1)

        writer_a_in_analyze = threading.Event()
        release_writer_a = threading.Event()
        orig_analyze = analysis_mod.analyze_session_incremental

        def gated_analyze(events, **kwargs):
            if len(events) == 1 and not writer_a_in_analyze.is_set():
                writer_a_in_analyze.set()
                assert release_writer_a.wait(timeout=5.0)
            return orig_analyze(events, **kwargs)

        screen = Screen.__new__(Screen)
        screen.workspace = self.workspace
        screen.agent_name = ""
        errors = []

        def run_writer():
            try:
                screen._snapshot_one(sid)
            except BaseException as exc:
                errors.append(exc)

        with mock.patch.object(analysis_mod, "analyze_session_incremental", side_effect=gated_analyze):
            t_a = threading.Thread(target=run_writer)
            t_a.start()
            assert writer_a_in_analyze.wait(timeout=5.0)

            store.append_session_event(self.workspace, sid, ev2)
            t_b = threading.Thread(target=run_writer)
            t_b.start()

            release_writer_a.set()
            t_a.join(timeout=5.0)
            t_b.join(timeout=5.0)

        self.assertEqual(errors, [])
        conn = sqlite3.connect(store.get_db_path(self.workspace))
        try:
            row = conn.execute(
                "SELECT (SELECT COUNT(*) FROM events WHERE session_id = ?), updated_at FROM sessions WHERE session_id = ?",
                (sid, sid),
            ).fetchone()
        finally:
            conn.close()

        self.assertEqual(row, (2, "2026-12-11T09:00:02Z"))


if __name__ == "__main__":
    unittest.main()
