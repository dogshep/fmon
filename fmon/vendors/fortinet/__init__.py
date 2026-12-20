"""Fortinet: FortiOS (including the FortiOS-6K7K chassis build) and FortiManager."""

from fmon.vendors.base import NOT_AFFECTED, find_in

from . import csaf, versions
from .models import MODELS

PLATFORMS = {
    "FortiOS": ("FortiOS", "FortiOS-6K7K"),
    "FortiManager": ("FortiManager",),
}


class Fortinet:
    key = "fortinet"
    label = "Fortinet"
    products = PLATFORMS
    models = MODELS
    unlisted_newer = NOT_AFFECTED
    hosts = frozenset({"filestore.fortinet.com", "www.fortiguard.com", "fortiguard.fortinet.com"})
    backfill_cpes = (
        "cpe:2.3:o:fortinet:fortios",
        "cpe:2.3:a:fortinet:fortimanager",
    )

    def parse_version(self, product, text):
        return versions.parse(text)

    def branch(self, version):
        return versions.branch(version)

    def fix_line(self, version):
        return versions.branch(version)

    def branch_order(self, a, b):
        return versions.branch_order(a, b)

    def platform(self, product, model):
        """The build a device runs: the chassis models have their own."""
        entry = find_in(MODELS, model) if product == "FortiOS" else None
        return entry.platform if entry else product

    def parse_advisory(self, document):
        return csaf.parse(document)

    def discover(self, http, since):
        raise NotImplementedError("built with user story 2")

    def fetch(self, http, ref):
        raise NotImplementedError("built with user story 2")


VENDOR = Fortinet()
