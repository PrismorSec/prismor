import sys
import os
import tempfile
import unittest
from pathlib import Path

from prismor.runtime import store


def _make_events(n: int):
    return [{"ts": f"2026-04-12T10:00:{i:02d}Z", "type": "shell", "command": f"echo {i}"}
            for i in range(n)]


class TestSnapshotIncremental(unittest.TestCase):
    def setUp(self):
        self.workspace = Path(tempfile.mkdtemp(prefix="prismor-incr-"))
        os.environ["PRISMOR_HOME"] = str(self.workspace)

    def tearDown(self):
        os.environ.pop("PRISMOR_HOME", None)

    def _analysis(self, events):
        return {
            "findings": [],
            "risk_score": 0,
            "summary": "clean",
            "session_seq": len(events),
        }

    def test_append_only_inserts_only_new_events(self):
        sid = "incr-session-1"
        ev3 = _make_events(3)
        store.save_session_snapshot(
            workspace=self.workspace, session_id=sid, agent="claude",
            source="hook", repo_url=None, events=ev3, analysis=self._analysis(ev3),
            append_only=True,
        )

        # Appending 2 more events must insert rows 3 and 4 without rewriting 0..2.
        ev5 = _make_events(5)
        store.save_session_snapshot(
            workspace=self.workspace, session_id=sid, agent="claude",
            source="hook", repo_url=None, events=ev5, analysis=self._analysis(ev5),
            append_only=True,
        )

        detail = store.get_session_detail(self.workspace, sid)
        self.assertIsNotNone(detail)
        self.assertEqual(len(detail["events"]), 5)
        self.assertEqual([e["seq"] for e in detail["events"]], [0, 1, 2, 3, 4])

    def test_shorter_log_is_rewritten_in_full(self):
        sid = "incr-session-trunc"
        ev5 = _make_events(5)
        store.save_session_snapshot(
            workspace=self.workspace, session_id=sid, agent="claude",
            source="hook", repo_url=None, events=ev5, analysis=self._analysis(ev5),
            append_only=True,
        )
        ev2 = _make_events(2)
        store.save_session_snapshot(
            workspace=self.workspace, session_id=sid, agent="claude",
            source="hook", repo_url=None, events=ev2, analysis=self._analysis(ev2),
            append_only=True,
        )
        detail = store.get_session_detail(self.workspace, sid)
        self.assertEqual(len(detail["events"]), 2)

    def test_reparsed_session_is_rewritten_in_full(self):
        sid = "incr-session-reparse"
        ev3 = _make_events(3)
        store.save_session_snapshot(
            workspace=self.workspace, session_id=sid, agent="claude",
            source="hook", repo_url=None, events=ev3, analysis=self._analysis(ev3),
            append_only=True,
        )
        # Default append_only=False (transcript re-ingest) replaces everything.
        store.save_session_snapshot(
            workspace=self.workspace, session_id=sid, agent="claude",
            source="transcript", repo_url=None, events=ev3, analysis=self._analysis(ev3),
        )
        detail = store.get_session_detail(self.workspace, sid)
        self.assertEqual(detail["session"]["source"], "transcript")
        self.assertEqual(len(detail["events"]), 3)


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
