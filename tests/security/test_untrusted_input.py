"""Hostile advisory files are refused like any other unreadable file (T079).

A JSON file nested a hundred thousand levels deep makes Python's parser raise
RecursionError, not ValueError. Each reader must turn it into its own refusal, so that
one bad file is rejected with a reason instead of failing an import or a refresh.
"""

import pytest

from fmon.feeds import kev, nvd
from fmon.feeds.importing import ImportRefused, detect
from fmon.vendors import csaf, get

DEEP = b"[" * 100_000 + b"]" * 100_000
DEEP_OBJECT = b'{"a":' * 100_000 + b"1" + b"}" * 100_000


@pytest.mark.parametrize("body", [DEEP, DEEP_OBJECT])
def test_csaf_reader(body):
    with pytest.raises(csaf.CsafError):
        csaf.load(body)
    assert csaf.as_json(body) == body


@pytest.mark.parametrize("vendor", ["fortinet", "paloalto"])
def test_vendor_parsers_reject_it(vendor):
    from fmon.vendors.base import Rejected

    assert isinstance(get(vendor).parse_advisory(DEEP), Rejected)


def test_kev_reader():
    with pytest.raises(kev.KevError):
        kev.read(DEEP)


def test_nvd_reader():
    with pytest.raises(nvd.NvdError):
        nvd.read(DEEP)


def test_admin_import():
    with pytest.raises(ImportRefused):
        detect(DEEP)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "url", ["javascript:alert(1)", "JAVASCRIPT:alert(1)", "data:text/html,x", "http://x.test/a"]
)
def test_an_advisory_link_is_kept_only_when_it_is_https(url):
    """Every signed-in user sees the vendor link, and an imported file chooses it."""
    from dataclasses import replace

    from fmon.advisories import services
    from fmon.scope import platform_scope
    from tests.matching.known import ADVISORIES

    standard = get("fortinet").parse_advisory((ADVISORIES / "FG-IR-99-101.json").read_bytes())
    with platform_scope():
        stored = services.store("fortinet", replace(standard, url=url), {}, "fetch")
        assert stored.url == ""
        other = replace(standard, source_id="FG-IR-99-777", url="https://vendor.test/a")
        kept = services.store("fortinet", other, {}, "fetch")
        assert kept.url == "https://vendor.test/a"
