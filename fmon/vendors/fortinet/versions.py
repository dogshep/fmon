"""FortiOS and FortiManager version strings (research section 10)."""

import re

from fmon.vendors.base import Unparsed

# 7.4.5, v7.4.5, 7.4.5 build2702, v7.4.5,build2702. Special builds are not accepted.
_VERSION = re.compile(r"v?(\d{1,3})\.(\d{1,3})\.(\d{1,4})(?:(?:\s*,\s*|\s+)build\d{1,5})?", re.I)


def parse(text):
    if not isinstance(text, str) or not text.strip():
        return Unparsed("no version given")
    found = _VERSION.fullmatch(text.strip())
    if not found:
        return Unparsed(f"not a version in the form 7.4.5: {text.strip()[:50]}")
    return tuple(int(part) for part in found.groups())


def branch(version):
    return f"{version[0]}.{version[1]}"


def branch_key(text):
    major, minor = text.split(".")
    return int(major), int(minor)


def branch_order(a, b):
    a, b = branch_key(a), branch_key(b)
    return (a > b) - (a < b)


def text(version):
    return ".".join(str(part) for part in version)
