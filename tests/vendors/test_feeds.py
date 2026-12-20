"""Finding and fetching advisories for each vendor, against invented feeds (T039)."""

import json

import pytest

from fmon import vendors
from fmon.feeds.http import Client, FetchError
from fmon.vendors.base import Ref
from tests.feeds import helpers as h
from tests.feeds.fake import Fake

pytestmark = pytest.mark.django_db


def client(vendor, answers):
    fake = Fake(answers)
    return Client(vendor.key, vendor.hosts, transport=fake), fake


def test_fortinet_discovers_csaf_links_from_rss():
    vendor = vendors.get("fortinet")
    http, _ = client(vendor, h.fortinet_rss_answers())
    refs = vendor.discover(http)
    assert [r.source_id for r in refs] == ["FG-IR-99-101", "FG-IR-99-110", "FG-IR-99-120"]
    assert refs[0].url == h.fortinet_csaf_url("FG-IR-99-101", "example-heap-overflow")


def test_fortinet_falls_back_to_the_second_feed():
    vendor = vendors.get("fortinet")
    answers = h.fortinet_rss_answers()
    answers[h.FORTINET_RSS_FALLBACK] = answers.pop(h.FORTINET_RSS)
    http, fake = client(vendor, answers)
    assert len(vendor.discover(http)) == 3
    assert [r.full_url for r in fake.requests] == [h.FORTINET_RSS, h.FORTINET_RSS_FALLBACK]


def test_fortinet_discover_fails_when_both_feeds_fail():
    vendor = vendors.get("fortinet")
    http, _ = client(vendor, {})
    with pytest.raises(FetchError):
        vendor.discover(http)


def test_fortinet_fetch_parses_and_keeps_cache_headers():
    vendor = vendors.get("fortinet")
    answers = h.fortinet_rss_answers()
    url = h.fortinet_csaf_url("FG-IR-99-101", "example-heap-overflow")
    answers[url] = (200, {"ETag": '"v1"', "Last-Modified": "Wed, 09 Dec 2099"}, answers[url])
    http, _ = client(vendor, answers)
    fetched = vendor.fetch(http, Ref("FG-IR-99-101", url))
    assert fetched.etag == '"v1"' and fetched.last_modified == "Wed, 09 Dec 2099"
    standard = vendor.parse_advisory(fetched.document)
    assert standard.source_id == "FG-IR-99-101"
    assert vendor.claims(fetched.document)


def test_fetch_not_modified():
    vendor = vendors.get("fortinet")
    url = h.fortinet_csaf_url("FG-IR-99-101", "example-heap-overflow")
    http, fake = client(vendor, {url: (304, {}, b"")})
    fetched = vendor.fetch(http, Ref("FG-IR-99-101", url), etag='"v1"')
    assert fetched.not_modified
    assert fake.header(0, "If-None-Match") == '"v1"'


def test_fortinet_backfill_reads_the_page_for_its_csaf_link():
    vendor = vendors.get("fortinet")
    http, _ = client(
        vendor,
        {
            h.FORTINET_PAGE.format("FG-IR-99-201"): h.feed("fortinet-page-csaf.html"),
            h.FORTINET_PAGE.format("FG-IR-99-202"): h.feed("fortinet-page-nocsaf.html"),
        },
    )
    ref = vendor.backfill_ref(http, "FG-IR-99-201")
    assert ref.url == h.fortinet_csaf_url("FG-IR-99-201", "invented-cpe-find")
    assert vendor.backfill_ref(http, "FG-IR-99-202") is None


@pytest.mark.parametrize(
    ("url", "ids"),
    [
        ("https://fortiguard.fortinet.com/psirt/FG-IR-99-201", ["FG-IR-99-201"]),
        ("https://www.fortiguard.com/psirt/fg-ir-99-202", ["FG-IR-99-202"]),
        ("https://example.invalid/blog/FG-IR-99-999", []),
    ],
)
def test_fortinet_advisory_ids_from_references(url, ids):
    assert vendors.get("fortinet").advisory_ids(url) == ids


def test_paloalto_discovers_only_pan_os():
    vendor = vendors.get("paloalto")
    http, _ = client(vendor, h.paloalto_rss_answers())
    refs = vendor.discover(http)
    assert [r.source_id for r in refs] == ["PAN-SA-2099-0101", "PAN-SA-2099-0103"]
    assert refs[0].url == h.PALOALTO.format("csaf", "PAN-SA-2099-0101")


def test_paloalto_fetches_the_cve_record_with_a_cve_advisory():
    vendor = vendors.get("paloalto")
    http, _ = client(
        vendor,
        {
            h.PALOALTO.format("csaf", "CVE-2099-1001"): h.advisory(
                "paloalto", "CVE-2099-1001.json"
            ),
            h.PALOALTO.format("json", "CVE-2099-1001"): h.advisory(
                "paloalto", "CVE-2099-1001.cve.json"
            ),
        },
    )
    ref = vendor.backfill_ref(http, "CVE-2099-1001")
    fetched = vendor.fetch(http, ref)
    assert set(fetched.document) == {"csaf", "cve"}
    assert fetched.document["cve"] is not None
    standard = vendor.parse_advisory(fetched.document)
    assert standard.source_id == "CVE-2099-1001"
    assert any(p.condition for p in standard.products)
    assert vendor.claims(fetched.document)


def test_paloalto_without_cve_record_still_parses():
    vendor = vendors.get("paloalto")
    http, _ = client(
        vendor,
        {h.PALOALTO.format("csaf", "CVE-2099-1001"): h.advisory("paloalto", "CVE-2099-1001.json")},
    )
    fetched = vendor.fetch(http, vendor.backfill_ref(http, "CVE-2099-1001"))
    assert fetched.document["cve"] is None
    assert vendor.parse_advisory(fetched.document).source_id == "CVE-2099-1001"


def test_claims_tells_vendors_apart():
    fortinet = json.loads(h.advisory("fortinet", "FG-IR-99-001.json"))
    paloalto = json.loads(h.advisory("paloalto", "PAN-SA-2099-0002.json"))
    assert vendors.get("fortinet").claims(fortinet)
    assert not vendors.get("fortinet").claims(paloalto)
    assert vendors.get("paloalto").claims(paloalto)
    assert not vendors.get("paloalto").claims(fortinet)


def test_backfill_cpes_name_handled_products():
    for vendor in vendors.all():
        assert vendor.backfill_cpes
        for product in vendor.backfill_cpes.values():
            assert product in vendor.products
