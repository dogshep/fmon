"""Fortinet: FortiOS (including the FortiOS-6K7K chassis build) and FortiManager."""

from fmon.vendors.base import NOT_AFFECTED, find_in

from . import csaf, feed, versions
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
    hosts = feed.HOSTS
    backfill_cpes = {
        "cpe:2.3:o:fortinet:fortios": "FortiOS",
        "cpe:2.3:a:fortinet:fortimanager": "FortiManager",
    }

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

    def discover(self, http, since=None):
        return feed.discover(http, since)

    def fetch(self, http, ref, etag="", modified=""):
        return feed.fetch(http, ref, etag, modified)

    def backfill_ref(self, http, source_id):
        return feed.backfill_ref(http, source_id)

    def stored_ref(self, source_id, url):
        return feed.stored_ref(source_id, url)

    def advisory_ids(self, url):
        return feed.advisory_ids(url)

    def claims(self, document):
        return feed.claims(document)


VENDOR = Fortinet()
