"""doctor --self-test runs hooks without SystemDrive; the import must survive."""
import sys

import pytest


@pytest.mark.skipif(sys.platform != "win32", reason="Windows known folders")
def test_known_folder_without_systemdrive(monkeypatch):
    from prismor.runtime import system_install as si

    monkeypatch.delenv("SYSTEMDRIVE", raising=False)
    assert si.known_folder(si._FOLDERID_PROGRAM_DATA) == si.PROGRAM_DATA
