"""Destructive dashboard actions confirm through the dashboard's own dialog.

Native window.confirm() is auto-accepted or suppressed in some embedded
browsers, so Vault Remove deleted a key with no prompt there.
"""
import re
from pathlib import Path

HTML = (Path(__file__).resolve().parents[1] / "prismor/runtime/dashboard.html").read_text(encoding="utf-8")


def test_no_native_confirm_calls():
    assert not re.findall(r"(?<![.\w])confirm\(", re.sub(r"<!--.*?-->|//[^\n]*", "", HTML, flags=re.S))


def test_vault_remove_awaits_confirm():
    body = re.search(r"async function vaultRemove\(name\) \{(.*?)\n\}", HTML, re.S).group(1)
    assert "await askConfirm(" in body
