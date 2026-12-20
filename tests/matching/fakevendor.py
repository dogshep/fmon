"""An invented vendor so the core result rules are tested without either real module.

Versions are "a.b.c"; the branch is "a.b". Product "Widget" also runs as platform
"Widget-Big" on the model "BIG-1".
"""

import re
from types import SimpleNamespace

from fmon.vendors.base import (
    AFFECTED,
    NOT_AFFECTED,
    Interval,
    Model,
    ProductStatus,
    StandardAdvisory,
    Unparsed,
)

_VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")


class FakeVendor:
    key = "fake"
    label = "Invented Vendor"
    products = {"Widget": ("Widget", "Widget-Big"), "Gadget": ("Gadget",)}
    models = (
        Model("Widget-10", "10", "desktop", "Widget", "Widget"),
        Model("Widget-20", "20", "desktop", "Widget", "Widget"),
        Model("Widget-BIG-1", "BIG-1", "high-end", "Widget-Big", "Widget"),
    )
    hosts = frozenset()
    backfill_cpes = ()

    def __init__(self, unlisted_newer=NOT_AFFECTED):
        self.unlisted_newer = unlisted_newer

    def parse_version(self, product, text):
        found = _VERSION.fullmatch((text or "").strip())
        if not found:
            return Unparsed(f"not a.b.c: {text}")
        return tuple(int(part) for part in found.groups())

    def branch(self, version):
        return f"{version[0]}.{version[1]}"

    def fix_line(self, version):
        return self.branch(version)

    def branch_order(self, a, b):
        a, b = tuple(map(int, a.split("."))), tuple(map(int, b.split(".")))
        return (a > b) - (a < b)

    def platform(self, product, model):
        for entry in self.models:
            if model and model.casefold() in (entry.name.casefold(), entry.short_name.casefold()):
                return entry.platform
        return product

    def parse_advisory(self, document):
        raise NotImplementedError

    def discover(self, http, since):
        return []

    def fetch(self, http, ref):
        raise NotImplementedError


def affected(start, end, end_inclusive=True):
    return Interval(start, True, end, end_inclusive, AFFECTED)


def not_affected(start, end):
    return Interval(start, True, end, True, NOT_AFFECTED)


def status(product="Widget", intervals=(), fixed=(), **extra):
    return ProductStatus(product=product, intervals=tuple(intervals), fixed=tuple(fixed), **extra)


def advisory(*products, problems=(), withdrawn=False, source_id="FAKE-1"):
    return StandardAdvisory(
        source_id=source_id,
        products=tuple(products),
        problems=tuple(problems),
        withdrawn=withdrawn,
    )


def device(version="2.4.1", product="Widget", model=""):
    return SimpleNamespace(product=product, version=version, model=model)


# The usual advisory: branches 2.2 and 2.4 affected, fixed in 2.2.9 and 2.4.6.
def usual(**extra):
    return advisory(
        status(
            intervals=[affected("2.4.0", "2.4.5"), affected("2.2.0", "2.2.8")],
            fixed=["2.4.6", "2.2.9"],
            **extra,
        )
    )
