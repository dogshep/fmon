"""Palo Alto Networks: PAN-OS, on firewalls and Panorama."""

from fmon.vendors.base import NOT_AFFECTED

from . import csaf, feed, versions


class PaloAlto:
    key = "paloalto"
    label = "Palo Alto Networks"
    products = {"PAN-OS": ("PAN-OS",)}
    models = ()
    unlisted_newer = NOT_AFFECTED
    hosts = feed.HOSTS
    backfill_cpes = {"cpe:2.3:o:paloaltonetworks:pan-os": "PAN-OS"}

    def parse_version(self, product, text):
        return versions.parse(text)

    def branch(self, version):
        return versions.branch(version)

    def fix_line(self, version):
        return versions.fix_line(version)

    def branch_order(self, a, b):
        return versions.branch_order(a, b)

    def platform(self, product, model):
        return product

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


VENDOR = PaloAlto()
