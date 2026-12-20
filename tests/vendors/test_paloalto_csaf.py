"""Invented Palo Alto-shaped CSAF and CVE JSON 5 files give the expected records (research 2)."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fmon.vendors import get
from fmon.vendors.base import AFFECTED, NOT_AFFECTED, Interval, Rejected, StandardAdvisory

FILES = Path(__file__).parent.parent / "fixtures" / "advisories" / "paloalto"
paloalto = get("paloalto")


def load(name):
    return json.loads((FILES / name).read_text())


def parse(name, cve=None):
    document = load(name)
    if cve:
        document = {"csaf": document, "cve": load(cve)}
    return paloalto.parse_advisory(document)


def status(standard):
    (only,) = standard.products
    assert only.product == "PAN-OS"
    return only


def test_ranges_with_hotfixes():
    standard = parse("CVE-2099-1001.json")
    assert isinstance(standard, StandardAdvisory)
    assert standard.source_id == "CVE-2099-1001"
    assert standard.cves == ("CVE-2099-1001",)
    assert standard.published_at == datetime(2099, 3, 10, 16, tzinfo=UTC)
    pan = status(standard)
    assert set(pan.intervals) == {
        Interval("11.2.0", True, "11.2.4-h4", False, AFFECTED),
        Interval("11.1.0", True, "11.1.2-h18", False, AFFECTED),
        Interval("11.1.3", True, "11.1.6-h1", False, AFFECTED),
        Interval("10.2.0", True, "10.2.10-h14", False, AFFECTED),
        Interval("12.1.0", True, "12.2.0", False, NOT_AFFECTED),
    }
    assert set(pan.fixed) == {"11.2.4-h4", "11.1.2-h18", "11.1.6-h1", "10.2.10-h14"}


def test_highest_base_score():
    standard = parse("CVE-2099-1001.json")
    assert status(standard).score == 8.7
    assert standard.vendor_score == 8.7
    assert standard.vendor_severity == "HIGH"


def test_condition_only_from_the_cve_record():
    assert status(parse("CVE-2099-1001.json")).condition == ""
    with_record = parse("CVE-2099-1001.json", "CVE-2099-1001.cve.json")
    assert status(with_record).condition == (
        "Only firewalls with the example portal turned on are affected."
    )
    without = parse("CVE-2099-1001.json", "CVE-2099-1001.no-configurations.cve.json")
    assert status(without).condition == ""


def test_end_of_life_note():
    assert status(parse("PAN-SA-2099-0002.json")).eol_presumed is True
    assert status(parse("CVE-2099-1001.json")).eol_presumed is False


def test_unreadable_range_is_a_problem():
    standard = parse("unreadable-range.json")
    assert standard.products == ()
    assert standard.problems[0].product == "PAN-OS"


def test_broken_files_are_rejected():
    assert isinstance(parse("no-product-tree.json"), Rejected)
    assert isinstance(paloalto.parse_advisory((FILES / "not-json.json").read_bytes()), Rejected)
    for document in (b"", None, [], {"csaf": "x"}, {"document": []}):
        assert isinstance(paloalto.parse_advisory(document), Rejected)


def test_published_shape_with_standalone_hotfix_fixes():
    """The shape Palo Alto publishes: one product name, one affected range per branch and the
    other lines' hotfix fixes listed only as fixed. Each fix ends an affected stretch of its
    own maintenance line."""
    standard = parse("sparse-fixes.json")
    assert isinstance(standard, StandardAdvisory) and standard.problems == ()
    pan = status_of(standard, "PAN-OS")
    assert set(pan.intervals) == {
        Interval("10.0.0", True, "10.1.0", False, NOT_AFFECTED),
        Interval("10.1.0", True, "10.1.14-h9", False, AFFECTED),
        Interval("10.2.0", True, "10.2.7-h24", False, AFFECTED),
        Interval("10.2.8", True, "10.2.8-h21", False, AFFECTED),
        Interval("10.2.9", True, "10.2.9-h21", False, AFFECTED),
        Interval("10.2.10", True, "10.2.10-h14", False, AFFECTED),
        Interval("10.2.11", True, "10.2.11-h12", False, AFFECTED),
        Interval("10.2.12", True, "10.2.12-h6", False, AFFECTED),
        Interval("10.2.13", True, "10.2.13-h3", False, AFFECTED),
        Interval("11.1.0", True, "11.1.2-h18", False, AFFECTED),
        Interval("11.1.3", True, "11.1.4-h13", False, AFFECTED),
        Interval("11.1.5", True, "11.1.6-h1", False, AFFECTED),
        Interval("11.2.0", True, "11.2.4-h4", False, AFFECTED),
    }
    assert pan.eol_presumed  # stated in the revision history
    assert status_of(standard, "Cloud NGFW").intervals == (
        Interval("", True, "", True, NOT_AFFECTED),
    )


def status_of(standard, product):
    return next(s for s in standard.products if s.product == product)


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("10.2.7", "affected"),
        ("10.2.7-h24", None),
        ("10.2.10", "affected"),  # a later line is not fixed by an earlier line's hotfix
        ("10.2.10-h14", None),
        ("10.2.14", None),
        ("11.1.2-h20", None),
        ("11.1.4", "affected"),
        ("11.1.4-h13", None),
        ("11.2.4-h4", None),
        ("11.2.5", None),
    ],
)
def test_published_shape_results(version, expected):
    from fmon.matching.rules import decide

    class Device:
        product, model = "PAN-OS", "PA-440"

    Device.version = version
    found = decide(Device(), parse("sparse-fixes.json"), paloalto)
    assert (found.result if found else None) == expected
