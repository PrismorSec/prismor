"""The warm hook server must stay OFF on a system (root-managed) install.

On a system install the warm server's key and socket are created in the agent
user's own ``~/.prismor``, so a same-user agent could forge an "allow" server
and bypass every rule (floor rules included). hookd detects that case by an
absolute marker and runs in-process instead -- and ``PRISMOR_HOOKD`` must not
be able to turn it back on, since a same-user agent controls its own env.
"""
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from prismor.runtime import hookd  # noqa: E402
from prismor.runtime import system_install  # noqa: E402

_HAS_FORK = hasattr(os, "fork")


def test_markers_match_system_install():
    """hookd's literal markers must equal system_install's Linux + macOS paths.
    If _MARKER or the macOS support dir move, this fails instead of drifting."""
    expected = {
        f"/etc/prismor/{system_install._MARKER}",
        (system_install.MAC_SUPPORT / "Prismor" / system_install._MARKER).as_posix(),
    }
    assert set(hookd._SYSTEM_MARKERS) == expected


def test_enabled_false_on_system_install_even_with_env(monkeypatch):
    monkeypatch.setattr(hookd, "_system_managed", lambda: True)
    monkeypatch.setenv("PRISMOR_HOOKD", "1")  # env cannot re-enable it
    assert hookd.enabled() is False


@pytest.mark.skipif(not _HAS_FORK, reason="POSIX only (fork)")
def test_enabled_true_on_per_user_install(monkeypatch):
    monkeypatch.setattr(hookd, "_system_managed", lambda: False)
    monkeypatch.delenv("PRISMOR_HOOKD", raising=False)
    assert hookd.enabled() is True


def test_run_client_returns_none_on_system_install(monkeypatch):
    monkeypatch.setattr(hookd, "_system_managed", lambda: True)
    monkeypatch.setattr(sys, "argv", ["x", "hook-dispatch"])
    assert hookd.run_client() is None  # never touches the socket


def test_system_managed_reads_the_marker(monkeypatch):
    real = os.path.isfile
    monkeypatch.setattr(os.path, "isfile",
                        lambda p: p == hookd._SYSTEM_MARKERS[0] or (p not in hookd._SYSTEM_MARKERS and real(p)))
    assert hookd._system_managed() is True
    monkeypatch.setattr(os.path, "isfile", lambda p: False if p in hookd._SYSTEM_MARKERS else real(p))
    assert hookd._system_managed() is False
