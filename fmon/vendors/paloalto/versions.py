"""PAN-OS version strings: maintenance releases with hotfixes (research section 10)."""

import re

from fmon.vendors.base import Unparsed

_VERSION = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,4})(?:-h(\d{1,4}))?")


def parse(text):
    if not isinstance(text, str) or not text.strip():
        return Unparsed("no version given")
    found = _VERSION.fullmatch(text.strip())
    if not found:
        return Unparsed(f"not a version in the form 11.1.6 or 11.1.6-h3: {text.strip()[:50]}")
    major, minor, patch, hotfix = found.groups()
    return int(major), int(minor), int(patch), int(hotfix or 0)


def branch(version):
    return f"{version[0]}.{version[1]}"


def fix_line(version):
    return f"{version[0]}.{version[1]}.{version[2]}"


def branch_key(text):
    major, minor = text.split(".")
    return int(major), int(minor)


def branch_order(a, b):
    a, b = branch_key(a), branch_key(b)
    return (a > b) - (a < b)
