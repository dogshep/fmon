"""Invented feed data for tests: fixture bytes and CSAF files under other advisory IDs."""

import json
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

FORTINET_RSS = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
FORTINET_RSS_FALLBACK = "https://www.fortiguard.com/rss/ir.xml"
FORTINET_CSAF = "https://filestore.fortinet.com/fortiguard/psirt/csaf_{}_{}.json"
FORTINET_PAGE = "https://fortiguard.fortinet.com/psirt/{}"
PALOALTO_RSS = "https://security.paloaltonetworks.com/rss.xml"
PALOALTO = "https://security.paloaltonetworks.com/{}/{}"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_MIRROR = (
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"
)


def feed(name):
    return (FIXTURES / "feeds" / name).read_bytes()


def advisory(vendor, name):
    return (FIXTURES / "advisories" / vendor / name).read_bytes()


def csaf(vendor, name, source_id, product=None):
    """A fixture CSAF file under another tracking ID, optionally naming another product."""
    data = json.loads(advisory(vendor, name))
    data["document"]["tracking"]["id"] = source_id
    if product:
        text = json.dumps(data)
        for old in ("FortiOS", "PAN-OS"):
            text = text.replace(f'"{old}', f'"{product}')
        data = json.loads(text)
    return json.dumps(data).encode()


def fortinet_csaf_url(source_id, slug):
    return FORTINET_CSAF.format(slug, source_id.lower())


def fortinet_rss_answers():
    """The RSS file and the three CSAF files its items link to (one names another product)."""
    return {
        FORTINET_RSS: feed("fortinet-ir.xml"),
        fortinet_csaf_url("FG-IR-99-101", "example-heap-overflow"): csaf(
            "fortinet", "FG-IR-99-001.json", "FG-IR-99-101"
        ),
        fortinet_csaf_url("FG-IR-99-110", "example-gui-issue"): csaf(
            "fortinet", "FG-IR-99-002.json", "FG-IR-99-110"
        ),
        fortinet_csaf_url("FG-IR-99-120", "example-other-product"): csaf(
            "fortinet", "FG-IR-99-002.json", "FG-IR-99-120", product="FortiExample"
        ),
    }


def paloalto_rss_answers():
    return {
        PALOALTO_RSS: feed("paloalto-rss.xml"),
        PALOALTO.format("csaf", "PAN-SA-2099-0101"): csaf(
            "paloalto", "PAN-SA-2099-0002.json", "PAN-SA-2099-0101"
        ),
        PALOALTO.format("csaf", "PAN-SA-2099-0103"): csaf(
            "paloalto", "PAN-SA-2099-0002.json", "PAN-SA-2099-0103"
        ),
    }
