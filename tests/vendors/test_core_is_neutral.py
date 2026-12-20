"""Principle VI: the core knows no vendor. Vendor knowledge lives only in fmon/vendors/."""

import re
from pathlib import Path

import fmon

CORE = ("advisories", "devices", "matching", "feeds")
ROOT = Path(fmon.__file__).parent
VENDOR_IMPORT = re.compile(
    r"fmon\.vendors\.(fortinet|paloalto)|from fmon\.vendors import (fortinet|paloalto)"
)
NAMES = ("FortiOS", "FortiManager", "PAN-OS", "FG-IR")
HOTFIX = re.compile(r"-h(\\d|\d)")


def _core_files():
    for app in CORE:
        yield from sorted((ROOT / app).rglob("*.py"))


def test_core_has_files():
    assert list(_core_files())


def test_core_imports_no_vendor_module():
    offenders = [str(p) for p in _core_files() if VENDOR_IMPORT.search(p.read_text("utf-8"))]
    assert offenders == []


def test_core_names_no_vendor_product():
    offenders = []
    for path in _core_files():
        text = path.read_text("utf-8")
        offenders += [f"{path}: {name}" for name in NAMES if name in text]
        if HOTFIX.search(text):
            offenders.append(f"{path}: hotfix version handling")
    assert offenders == []
