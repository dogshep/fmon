"""CISA KEV: one download, the mirror as fallback, flags set and cleared (T041)."""

from datetime import date

import pytest

from fmon.advisories.models import Cve
from fmon.feeds import kev
from fmon.feeds.http import Client, FetchError
from fmon.scope import platform_scope
from tests.feeds.fake import Fake
from tests.feeds.helpers import KEV, KEV_MIRROR, feed

pytestmark = pytest.mark.django_db


def http(answers):
    fake = Fake(answers)
    return Client("kev", kev.HOSTS, transport=fake), fake


def test_reads_the_catalogue():
    client, fake = http({KEV: feed("kev.json")})
    entries = kev.fetch(client)
    assert entries["CVE-2099-0001"] == kev.Entry(date(2099, 12, 9), "Known", date(2099, 12, 30))
    assert len(fake.requests) == 1


def test_falls_back_to_the_mirror():
    client, fake = http({KEV: (503, {}, b"down"), KEV_MIRROR: feed("kev.json")})
    assert "CVE-2099-1001" in kev.fetch(client)
    assert [r.full_url for r in fake.requests] == [KEV, KEV_MIRROR]


def test_not_the_catalogue_fails():
    client, _ = http({KEV: b'{"something": "else"}', KEV_MIRROR: b"[]"})
    with pytest.raises(kev.KevError):
        kev.fetch(client)


def test_both_down_fails():
    client, _ = http({})
    with pytest.raises(FetchError):
        kev.fetch(client)


def test_apply_sets_and_clears_flags():
    entries = kev.read(feed("kev.json"))
    with platform_scope():
        Cve.objects.create(cve_id="CVE-2099-0001")
        Cve.objects.create(cve_id="CVE-2099-0005", kev=True, kev_added_at=date(2099, 1, 1))
        Cve.objects.create(cve_id="CVE-2099-0006")
        assert kev.apply(entries) == 2
        known = Cve.objects.get(cve_id="CVE-2099-0001")
        assert known.kev and known.kev_ransomware == "Known"
        assert known.kev_added_at == date(2099, 12, 9) and known.kev_due_at == date(2099, 12, 30)
        left = Cve.objects.get(cve_id="CVE-2099-0005")
        assert not left.kev and left.kev_added_at is None
        assert not Cve.objects.get(cve_id="CVE-2099-0006").kev
        assert not Cve.objects.filter(cve_id="CVE-2099-8888").exists()
        assert kev.apply(entries) == 0
