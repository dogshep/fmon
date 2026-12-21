"""Invented Fortinet-shaped CSAF files give the expected standard records (research 1, 11)."""

import json
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from fmon.matching import rules
from fmon.vendors import get
from fmon.vendors.base import AFFECTED, Interval, Problem, Rejected, StandardAdvisory

FILES = Path(__file__).parent.parent / "fixtures" / "advisories" / "fortinet"
fortinet = get("fortinet")


def parse(name):
    return fortinet.parse_advisory((FILES / name).read_bytes())


def product(standard, name):
    (status,) = [p for p in standard.products if p.product == name]
    return status


def test_full_advisory():
    standard = parse("FG-IR-99-001.json")
    assert isinstance(standard, StandardAdvisory)
    assert standard.source_id == "FG-IR-99-001"
    assert standard.title == "Invented heap overflow in an example daemon"
    assert standard.url == "https://fortiguard.example.invalid/psirt/FG-IR-99-001"
    assert standard.cves == ("CVE-2099-0001",)
    assert standard.published_at == datetime(2099, 1, 14, tzinfo=UTC)
    assert standard.source_changed_at == datetime(2099, 2, 3, tzinfo=UTC)
    assert standard.problems == ()
    assert not standard.withdrawn

    fos = product(standard, "FortiOS")
    assert set(fos.intervals) == {
        Interval("7.6.0", True, "7.6.0", True, AFFECTED),
        Interval("7.4.0", True, "7.4.5", True, AFFECTED),
        Interval("7.2.0", True, "7.2.10", True, AFFECTED),
    }
    assert set(fos.fixed) == {"7.6.1", "7.4.6", "7.2.11"}
    assert fos.score == 7.5
    assert fos.severity == "HIGH"
    assert fos.condition == ""
    assert fos.models == ()

    assert product(standard, "FortiOS-6K7K").fixed == ("7.4.4",)
    assert product(standard, "FortiManager").score == 6.1
    assert standard.vendor_score == 7.5
    assert "Workaround: turn off the example daemon." in standard.notes
    assert "Invented text." not in standard.notes  # the legal disclaimer


def test_never_a_condition_from_text():
    standard = parse("FG-IR-99-001.json")
    assert all(p.condition == "" for p in standard.products)


def test_model_limit():
    status = product(parse("FG-IR-99-002.json"), "FortiOS")
    assert status.models == ("40F", "60F")
    assert status.fixed == ("7.2.9",)


def test_remediation_text_disagreeing_makes_fix_unknown():
    status = product(parse("remediation-disagrees.json"), "FortiOS")
    assert status.fixed == ()
    assert status.intervals == (Interval("7.2.0", True, "7.2.8", True, AFFECTED),)


def test_unreadable_range_is_a_problem():
    standard = parse("unreadable-range.json")
    assert isinstance(standard, StandardAdvisory)
    assert standard.problems and isinstance(standard.problems[0], Problem)
    assert standard.problems[0].product == "FortiOS"
    assert "7.2 some versions" in standard.problems[0].reason
    assert all(p.product != "FortiOS" for p in standard.products)


def test_whole_branch_is_every_version_on_it():
    standard = parse("all-versions.json")
    assert standard.problems == ()
    status = product(standard, "FortiOS")
    assert status.intervals == (
        Interval("7.2.0", True, "7.2.8", True, AFFECTED),
        # "7.0 all versions", no fix named on 7.0
        Interval("7.0.0", True, "7.1.0", False, AFFECTED),
        # "6.4 all versions" with 6.4.16 named as the fix: ends before the fix
        Interval("6.4.0", True, "6.4.16", False, AFFECTED),
    )
    assert status.fixed == ("7.2.9", "6.4.16")


@pytest.mark.parametrize(
    "version,expected",
    [
        ("7.0.0", ("affected", "")),
        ("7.0.17", ("affected", "")),
        ("6.4.15", ("affected", "6.4.16")),
        ("6.4.16", None),
        ("7.2.8", ("affected", "7.2.9")),
        ("7.2.9", None),
        ("7.4.1", None),
        ("6.2.16", ("older_branch", "6.4.16")),
    ],
)
def test_whole_branch_matches(version, expected):
    device = SimpleNamespace(product="FortiOS", version=version, model="")
    found = rules.decide(device, parse("all-versions.json"), fortinet, ranges_available=True)
    assert (None if found is None else (found.result, found.fixed_version)) == expected


def test_no_product_tree_is_rejected():
    result = parse("no-product-tree.json")
    assert isinstance(result, Rejected)
    assert "product" in result.reason


def test_not_json_is_rejected():
    assert isinstance(parse("not-json.json"), Rejected)


def test_garbage_never_raises():
    for document in (b"", b"null", b"[]", b'{"document": 5}', {"document": {}}, None, 7):
        assert isinstance(fortinet.parse_advisory(document), Rejected)


def test_accepts_an_already_parsed_document():
    data = json.loads((FILES / "FG-IR-99-002.json").read_text())
    assert fortinet.parse_advisory(data).source_id == "FG-IR-99-002"
