"""Version ranges from NVD when the vendor's file gives none (live test, 2026-12-20)."""

import json

import pytest

from fmon.advisories import nvd_ranges, services
from fmon.advisories.models import Advisory, Cve
from fmon.feeds import nvd, refresh
from fmon.matching import rules
from fmon.scope import platform_scope
from fmon.vendors import get
from fmon.vendors.base import Problem, ProductStatus, StandardAdvisory, from_json
from tests.feeds import helpers as h
from tests.feeds.test_refresh import backfill_sources, query

FORTIOS = "cpe:2.3:o:fortinet:fortios"
PANOS = "cpe:2.3:o:paloaltonetworks:pan-os"


def match(cpe, version="*", update="*", vulnerable=True, **ends):
    return {"vulnerable": vulnerable, "criteria": f"{cpe}:{version}:{update}:*:*:*:*:*:*", **ends}


def configurations(*matches, negate=False):
    return [{"nodes": [{"operator": "OR", "negate": negate, "cpeMatch": list(matches)}]}]


def nvd_item(cve_id, *matches):
    return {"cve": {"id": cve_id, "configurations": configurations(*matches)}}


class Device:
    def __init__(self, product, version, model=""):
        self.product, self.version, self.model = product, version, model


def decide(device, standard):
    return rules.decide(device, standard, get(standard_vendor(standard)))


def standard_vendor(standard):
    return "paloalto" if any(p.product == "PAN-OS" for p in standard.products) else "fortinet"


# Reading NVD's CPE matches


def test_nvd_parse_keeps_vulnerable_matches_only():
    item = nvd_item(
        "CVE-2099-3001",
        match(FORTIOS, versionEndIncluding="5.0.5"),
        match(FORTIOS, "6.0.1"),
        match("cpe:2.3:h:fortinet:fortigate-60f", vulnerable=False),
    )
    item["cve"]["configurations"] += configurations(match(FORTIOS, "6.2.0"), negate=True)
    record = nvd.parse(item)
    assert record.ranges == (
        {"cpe": FORTIOS, "version": "*", "update": "*", "versionEndIncluding": "5.0.5"},
        {"cpe": FORTIOS, "version": "6.0.1", "update": "*"},
    )


def test_statuses_build_intervals_and_fixes():
    ranges = [
        [
            {
                "cpe": PANOS,
                "version": "*",
                "update": "*",
                "versionStartIncluding": "10.2.0",
                "versionEndExcluding": "10.2.9",
            },
            {"cpe": PANOS, "version": "10.2.9", "update": "-"},
            {"cpe": PANOS, "version": "11.1.0", "update": "h1"},
            {"cpe": PANOS, "version": "not-a-version", "update": "*"},
            {"cpe": "cpe:2.3:a:paloaltonetworks:globalprotect", "version": "6.0.0", "update": "*"},
        ]
    ]
    (status,) = nvd_ranges.statuses(get("paloalto"), ranges)
    assert status.product == "PAN-OS"
    assert [(i.start, i.start_inclusive, i.end, i.end_inclusive) for i in status.intervals] == [
        ("10.2.0", True, "10.2.9", False),
        ("10.2.9", True, "10.2.9", True),
        ("11.1.0-h1", True, "11.1.0-h1", True),
    ]
    assert status.fixed == ("10.2.9",)


def test_ranges_for_other_products_give_nothing():
    other = [[{"cpe": "cpe:2.3:a:fortinet:fortiproxy", "version": "7.0.1", "update": "*"}]]
    assert nvd_ranges.statuses(get("fortinet"), other) == ()


# Matching on NVD's ranges: "5.0.5 and lower" leaves newer versions alone


def test_and_lower_range_affects_only_versions_up_to_it():
    ranges = [[{"cpe": FORTIOS, "version": "*", "update": "*", "versionEndIncluding": "5.0.5"}]]
    standard = StandardAdvisory(
        source_id="FG-IR-99-300",
        products=nvd_ranges.statuses(get("fortinet"), ranges),
        ranges_from="nvd",
    )
    assert decide(Device("FortiOS", "7.2.6", "FortiGate-60F"), standard) is None
    assert decide(Device("FortiOS", "5.0.6", "FortiGate-60F"), standard) is None
    assert decide(Device("FortiOS", "5.0.3", "FortiGate-60F"), standard).result == "affected"


def test_fix_from_range_end_is_shown():
    ranges = [
        [
            {
                "cpe": PANOS,
                "version": "*",
                "update": "*",
                "versionStartIncluding": "10.2.0",
                "versionEndExcluding": "10.2.9",
            }
        ]
    ]
    standard = StandardAdvisory(
        source_id="CVE-2099-3002",
        products=nvd_ranges.statuses(get("paloalto"), ranges),
        ranges_from="nvd",
    )
    result = decide(Device("PAN-OS", "10.2.4"), standard)
    assert result.result == "affected" and result.fixed_version == "10.2.9"
    assert decide(Device("PAN-OS", "11.1.0"), standard) is None


# Filling stored advisories


pytestmark = pytest.mark.django_db


def placeholder(source_id="FG-IR-99-301", cves=("CVE-2099-3010",)):
    standard = StandardAdvisory(
        source_id=source_id,
        title=source_id,
        cves=cves,
        problems=(Problem("FortiOS", refresh.NO_CSAF),),
    )
    return services.store("fortinet", standard, {"no_csaf": True}, "fetch")


def current(advisory):
    with platform_scope():
        return Advisory.objects.select_related("current_revision").get(pk=advisory.pk)


def set_ranges(cve_id, ranges):
    with platform_scope():
        Cve.objects.filter(cve_id=cve_id).update(nvd_ranges=ranges)


def test_fill_waits_until_every_cve_was_read():
    with platform_scope():
        advisory = placeholder(cves=("CVE-2099-3010", "CVE-2099-3011"))
    set_ranges("CVE-2099-3010", [{"cpe": FORTIOS, "version": "6.0.1", "update": "*"}])
    with platform_scope():
        assert nvd_ranges.fill(current(advisory)) is False
    assert current(advisory).ranges_available is False


def test_fill_gives_placeholder_nvd_ranges_as_a_new_revision():
    with platform_scope():
        advisory = placeholder()
    set_ranges(
        "CVE-2099-3010",
        [{"cpe": FORTIOS, "version": "*", "update": "*", "versionEndIncluding": "5.0.5"}],
    )
    with platform_scope():
        assert nvd_ranges.fill(current(advisory)) is True
        assert nvd_ranges.fill(current(advisory)) is False  # nothing new
    filled = current(advisory)
    assert filled.ranges_available is True
    assert filled.current_revision.number == 2
    standard = from_json(filled.current_revision.normalized)
    assert standard.ranges_from == "nvd" and standard.problems == ()
    assert decide(Device("FortiOS", "7.2.6", "FortiGate-60F"), standard) is None


def test_fill_leaves_vendor_ranges_alone():
    standard = StandardAdvisory(
        source_id="FG-IR-99-302",
        cves=("CVE-2099-3012",),
        products=(ProductStatus("FortiOS"),),
    )
    with platform_scope():
        advisory = services.store("fortinet", standard, {}, "fetch")
    set_ranges("CVE-2099-3012", [{"cpe": FORTIOS, "version": "6.0.1", "update": "*"}])
    with platform_scope():
        assert nvd_ranges.fill(current(advisory)) is False


def test_fill_keeps_placeholder_when_nvd_lists_none():
    with platform_scope():
        advisory = placeholder()
    set_ranges("CVE-2099-3010", [])
    with platform_scope():
        assert nvd_ranges.fill(current(advisory)) is False
    assert current(advisory).ranges_available is False


# The backfill uses the ranges it already read from NVD


def with_ranges(page):
    data = json.loads(page)
    for item in data["vulnerabilities"]:
        if item["cve"]["id"] == "CVE-2099-0202":
            item["cve"]["configurations"] = configurations(
                match(FORTIOS, versionEndIncluding="5.0.5")
            )
    return json.dumps(data).encode()


def first_page_with_ranges(fake):
    page = with_ranges(h.feed("nvd-cpe-1.json"))
    fake.rules.insert(
        0,
        (
            lambda u: query(u, "virtualMatchString") == FORTIOS and query(u, "startIndex") == "0",
            page,
        ),
    )
    return fake


def stored(source_id):
    with platform_scope():
        return Advisory.objects.select_related("current_revision").get(source_id=source_id)


def test_backfill_placeholder_gets_nvd_ranges_at_once():
    fake = first_page_with_ranges(backfill_sources())
    for _ in range(3):
        refresh.backfill_step("fortinet", transport=fake, sleep=lambda s: None, limit=1)
    advisory = stored("FG-IR-99-202")
    assert advisory.ranges_available is True
    standard = from_json(advisory.current_revision.normalized)
    assert standard.ranges_from == "nvd"
    assert decide(Device("FortiOS", "7.4.5", "FortiGate-60F"), standard) is None


def test_backfill_stores_a_file_it_cannot_read_and_uses_nvd():
    fake = first_page_with_ranges(backfill_sources())
    empty = json.loads(h.csaf("fortinet", "FG-IR-99-001.json", "FG-IR-99-201"))
    empty["product_tree"] = {"branches": []}
    fake.answers[h.fortinet_csaf_url("FG-IR-99-201", "invented-cpe-find")] = json.dumps(
        empty
    ).encode()
    for _ in range(2):
        refresh.backfill_step("fortinet", transport=fake, sleep=lambda s: None, limit=1)
    advisory = stored("FG-IR-99-201")
    standard = from_json(advisory.current_revision.normalized)
    # CVE-2099-0201 has no ranges at NVD, so it stays unknown, but it is stored now.
    assert advisory.ranges_available is False
    assert "could not be read" in standard.problems[0].reason
