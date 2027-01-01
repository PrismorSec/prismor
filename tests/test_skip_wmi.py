"""The Windows hook crash: platform's WMI query must never run (3.12 _wmi.pyd)."""
import platform

import pytest

from prismor.runtime.immunity_cli import _skip_wmi


def test_skip_wmi_makes_platform_take_its_fallback(monkeypatch):
    monkeypatch.setattr(platform, "_wmi_query", lambda *a: ("queried",), raising=False)
    _skip_wmi()
    with pytest.raises(OSError):
        platform._wmi_query("OS", "Version")
