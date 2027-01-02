"""The prismor control-plane sink batches through the offline spool.

One POST per finding was affordable while findings were rare. Under the org's
full_capture opt-in every evaluated call becomes a finding (runtime.py
synthesizes `audit-allowed` for the unflagged ones), so that shape means one
request per tool call. These tests pin the batching contract:

  * observed/warned records are spooled, not posted;
  * a blocked verdict still goes immediately;
  * a full spool flushes without waiting for the heartbeat tick;
  * the heartbeat tick drains the spool even with no counts of its own.
"""
import prismor.runtime.sinks as sinks
import prismor.runtime.enterprise.identity as ident
import prismor.runtime.enterprise.telemetry as telem
import prismor.runtime.enterprise.telemetry_spool as spool


def _setup(monkeypatch, tmp_path, verdict):
    # A real identity file rather than a patched load_identity: tests/test_defer.py
    # pops the identity module out of sys.modules, so modules that imported it by
    # reference keep the old object and never observe an attribute patch.
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    ident.save_identity({
        "device_id": "d", "org_id": "o", "user_id": "u",
        "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1",
    })
    # These pin the batching of findings; the one-off first device_status is
    # covered in test_first_upload_carries_device_status below.
    import prismor.runtime.enterprise.heartbeat as hb
    monkeypatch.setattr(hb, "status_record_once", lambda *a, **k: None)
    monkeypatch.setattr(telem, "build_record", lambda *a, **k: {"ts": None, "verdict": verdict})
    monkeypatch.setattr(telem, "assert_redacted", lambda rec: None)
    uploads = []
    monkeypatch.setattr(sinks, "upload_telemetry", lambda recs, **kw: uploads.append(recs))
    return uploads


def _finding():
    return {"severity": "HIGH", "category": "x", "ruleId": "r", "title": "t", "id": "s:f"}


def test_observed_findings_spool_instead_of_posting(monkeypatch, tmp_path):
    uploads = _setup(monkeypatch, tmp_path, "observed")

    for _ in range(3):
        sinks._dispatch_prismor({"type": "prismor"}, [_finding()], {"type": "shell"}, {})

    assert uploads == [], "observed findings must not POST per event"
    assert spool.pending_count() == 3


def test_blocked_finding_uploads_immediately(monkeypatch, tmp_path):
    """An alert 60s late is not an alert."""
    uploads = _setup(monkeypatch, tmp_path, "blocked")

    sinks._dispatch_prismor({"type": "prismor"}, [_finding()], {"type": "shell"}, {})

    assert len(uploads) == 1 and len(uploads[0]) == 1
    assert spool.pending_count() == 0


def test_full_spool_forces_a_flush(monkeypatch, tmp_path):
    uploads = _setup(monkeypatch, tmp_path, "observed")
    monkeypatch.setattr(sinks, "FLUSH_BATCH", 5)

    for _ in range(5):
        sinks._dispatch_prismor({"type": "prismor"}, [_finding()], {"type": "shell"}, {})

    # The last append crossed the threshold: one drain call carrying no new
    # records of its own (upload_telemetry pulls the batch out of the spool).
    assert uploads == [[]]


def test_heartbeat_tick_drains_the_spool_with_no_counts(monkeypatch, tmp_path):
    """The 60s tick is what ships spooled findings, so it must call through
    even when the device recorded no tool calls in the window."""
    import time
    from prismor.runtime.enterprise import heartbeat

    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    ident.save_identity({
        "device_id": "d", "org_id": "o", "user_id": "u",
        "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1",
    })
    sent = []
    monkeypatch.setattr("prismor.runtime.sinks.upload_telemetry",
                        lambda recs, **kw: sent.append(recs))

    heartbeat.record_call(agent="claude", session_id="s1")
    # Drop the counter so the tick has nothing of its own to report.
    import json
    heartbeat._counter_path().write_text(
        json.dumps({"v": 2, "last_flush": 0, "counters": {}}), encoding="utf-8")

    assert heartbeat.maybe_flush(now=time.time() + heartbeat.FLUSH_INTERVAL + 1) is True
    # The only thing it may carry is the hourly device_status (none sent yet here).
    assert len(sent) == 1, "the tick must still call upload_telemetry to drain the spool"
    assert [r["type"] for r in sent[0]] in ([], ["device_status"])


def test_background_mode_keeps_uploads_off_the_request_thread(monkeypatch, tmp_path):
    """The Copilot Studio server answers on a 1s deadline: a blocked verdict's
    upload goes to the spool and the daemon thread ships it, never inline."""
    import threading
    import urllib.request

    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    ident.save_identity({
        "device_id": "d", "org_id": "o", "user_id": "u",
        "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1",
    })
    posted, done = [], threading.Event()

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1): return b""

    def fake_urlopen(req, timeout=None):
        posted.append(threading.current_thread().name)
        done.set()
        return _Resp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setattr(sinks, "_bg_thread", None)
    monkeypatch.setattr(sinks, "_bg_kick", threading.Event())
    sinks.upload_in_background()

    sinks.upload_telemetry([{"verdict": "blocked", "title": "t"}])

    assert done.wait(5), "the background thread never uploaded"
    assert posted == ["prismor-telemetry"]
    assert spool.pending_count() == 0


def test_background_mode_drains_observed_records_without_a_kick(monkeypatch, tmp_path):
    # Observed findings only spool; on an idle server nothing else ships them.
    import threading
    import urllib.request

    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    ident.save_identity({
        "device_id": "d", "org_id": "o", "user_id": "u",
        "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1",
    })
    done = threading.Event()

    class _Resp:
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1): return b""

    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=None: (done.set(), _Resp())[1])
    monkeypatch.setattr(sinks, "_bg_thread", None)
    monkeypatch.setattr(sinks, "_bg_kick", threading.Event())
    monkeypatch.setattr(sinks, "_BG_DRAIN_S", 0.05)
    spool.append([{"verdict": "observed", "title": "t"}])
    sinks.upload_in_background()

    assert done.wait(5), "spooled records never shipped"


def test_first_upload_carries_device_status_once(monkeypatch, tmp_path):
    """Demo finding #14: a device whose first record was a block showed
    'coverage not reported'. The first upload now carries device_status."""
    import prismor.runtime.enterprise.heartbeat as hb
    monkeypatch.setenv("PRISMOR_HOME", str(tmp_path))
    ident.save_identity({
        "device_id": "d", "org_id": "o", "user_id": "u",
        "device_key": "prism_dev_x", "api_base": "http://127.0.0.1:1",
    })
    monkeypatch.setattr(telem, "build_record", lambda *a, **k: {"ts": None, "verdict": "blocked"})
    monkeypatch.setattr(telem, "assert_redacted", lambda rec: None)
    uploads = []
    monkeypatch.setattr(sinks, "upload_telemetry", lambda recs, **kw: uploads.append(recs))
    seen = []
    monkeypatch.setattr(hb, "device_status_record",
                        lambda ws=None: seen.append(ws) or {"type": "device_status", "redacted": True})
    for _ in range(2):
        sinks._dispatch_prismor({"type": "prismor"}, [_finding()], {"type": "shell"},
                                {"workspace": str(tmp_path)})
    assert [r.get("type") for r in uploads[0]] == ["device_status", None]
    assert [r.get("type") for r in uploads[1]] == [None]
    assert len(seen) == 1 and str(seen[0]) == str(tmp_path)


def test_the_generic_event_is_built_only_for_a_sink_that_takes_it(monkeypatch, tmp_path):
    """Scrubbing that event works out every encoded form of every vault value."""
    _setup(monkeypatch, tmp_path, "observed")
    built, sent = [], []
    real = sinks._build_event
    monkeypatch.setattr(sinks, "_build_event", lambda *a, **k: built.append(1) or real(*a, **k))
    monkeypatch.setitem(sinks._DISPATCHERS, "file", lambda cfg, event: sent.append(event))

    sinks.dispatch([_finding()], [{"type": "prismor"}], raw_event={"type": "shell"})
    assert built == [] and spool.pending_count() == 1

    sinks.dispatch([_finding()], [{"type": "prismor"}, {"type": "file"}], raw_event={"type": "shell"})
    assert len(sent) == 1 and spool.pending_count() == 2
