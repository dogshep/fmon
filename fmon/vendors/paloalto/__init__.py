"""Palo Alto Networks: PAN-OS, on firewalls and Panorama."""

from fmon.vendors.base import NOT_AFFECTED

from . import csaf, versions


class PaloAlto:
    key = "paloalto"
    label = "Palo Alto Networks"
    products = {"PAN-OS": ("PAN-OS",)}
    models = ()
    unlisted_newer = NOT_AFFECTED
    hosts = frozenset({"security.paloaltonetworks.com"})
    backfill_cpes = ("cpe:2.3:o:paloaltonetworks:pan-os",)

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

    def discover(self, http, since):
        raise NotImplementedError("built with user story 2")

    def fetch(self, http, ref):
        raise NotImplementedError("built with user story 2")


VENDOR = PaloAlto()
