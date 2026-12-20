"""CVE details from NVD: only known CVEs, spaced calls, the key in a header (T040)."""

from datetime import UTC, datetime, timedelta
from urllib.parse import parse_qs, urlsplit

import pytest

from fmon.advisories.models import Cve
from fmon.feeds import nvd
from fmon.feeds.http import Client
from fmon.scope import platform_scope
from tests.feeds.fake import Fake
from tests.feeds.helpers import feed

pytestmark = pytest.mark.django_db

KEY = "invented-nvd-key-0123456789"


class Clock:
    def __init__(self):
        self.now = 100.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(round(seconds, 3))
        self.now += seconds


class Answers(Fake):
    """Answers by query parameters, ignoring their order and the rest of the address."""

    def __init__(self, by_params):
        super().__init__()
        self.by_params = by_params

    def __call__(self, request, timeout):
        query = parse_qs(urlsplit(request.full_url).query)
        for key, value in self.by_params.items():
            name, wanted = key
            if query.get(name) == [wanted]:
                self.answers[request.full_url] = value
        return super().__call__(request, timeout)


def make(fake, *, key=None):
    clock = Clock()
    http = Client("nvd", nvd.HOSTS, transport=fake, api_key=key)
    return nvd.Nvd(http, has_key=bool(key), sleep=clock.sleep, clock=clock), clock


def test_reads_description_and_both_scores():
    fake = Answers({("cveId", "CVE-2099-0001"): feed("nvd-cve.json")})
    client, _ = make(fake)
    record = client.by_id("CVE-2099-0001")
    assert record.description.startswith("An invented heap overflow")
    assert record.nvd_score == 9.8 and record.nvd_severity == "CRITICAL"
    assert record.cna_score == 9.1
    assert record.references == ("https://fortiguard.fortinet.com/psirt/FG-IR-99-001",)
    assert record.changed_at == datetime(2099, 12, 10, 8, tzinfo=UTC)


def test_waits_six_seconds_between_calls_without_a_key():
    fake = Answers({("cveId", "CVE-2099-0001"): feed("nvd-cve.json")})
    client, clock = make(fake)
    for _ in range(3):
        client.by_id("CVE-2099-0001")
    assert clock.slept == [6.0, 6.0]


def test_waits_less_with_a_key_and_sends_it_only_in_the_header():
    fake = Answers({("cveId", "CVE-2099-0001"): feed("nvd-cve.json")})
    client, clock = make(fake, key=KEY)
    client.by_id("CVE-2099-0001")
    client.by_id("CVE-2099-0001")
    assert clock.slept == [0.6]
    assert fake.header(0, "apiKey") == KEY
    assert KEY not in fake.requests[0].full_url


def test_changes_are_paged_by_date_range():
    fake = Answers({("resultsPerPage", "2000"): feed("nvd-changes.json")})
    client, _ = make(fake)
    end = datetime(2099, 12, 11, tzinfo=UTC)
    records = client.changed(end - timedelta(days=1), end)
    assert [r.cve_id for r in records] == ["CVE-2099-0002", "CVE-2099-7777"]
    query = parse_qs(urlsplit(fake.requests[0].full_url).query)
    assert query["lastModStartDate"] == ["2099-12-10T00:00:00.000+00:00"]
    assert query["lastModEndDate"] == ["2099-12-11T00:00:00.000+00:00"]


def test_a_long_gap_is_split_into_ranges_nvd_accepts():
    fake = Answers({("resultsPerPage", "2000"): feed("nvd-changes.json")})
    client, _ = make(fake)
    end = datetime(2099, 12, 11, tzinfo=UTC)
    client.changed(end - timedelta(days=200), end)
    assert len(fake.requests) == 2


def test_cpe_backfill_pages():
    fake = Answers(
        {
            ("startIndex", "0"): feed("nvd-cpe-1.json"),
            ("startIndex", "2"): feed("nvd-cpe-2.json"),
        }
    )
    client, _ = make(fake)
    first, following = client.by_cpe("cpe:2.3:o:fortinet:fortios")
    assert [r.cve_id for r in first] == ["CVE-2099-0201", "CVE-2099-0202"]
    assert following == 2
    second, following = client.by_cpe("cpe:2.3:o:fortinet:fortios", following)
    assert [r.cve_id for r in second] == ["CVE-2099-0203"]
    assert following is None
    query = parse_qs(urlsplit(fake.requests[0].full_url).query)
    assert query["virtualMatchString"] == ["cpe:2.3:o:fortinet:fortios"]


def test_unreadable_response_fails():
    fake = Answers({("cveId", "CVE-2099-0001"): b"<html>busy</html>"})
    client, _ = make(fake)
    with pytest.raises(nvd.NvdError):
        client.by_id("CVE-2099-0001")


def test_save_only_writes_known_cves():
    fake = Answers({("resultsPerPage", "2000"): feed("nvd-changes.json")})
    client, _ = make(fake)
    end = datetime(2099, 12, 11, tzinfo=UTC)
    records = client.changed(end - timedelta(days=1), end)
    with platform_scope():
        Cve.objects.create(cve_id="CVE-2099-0002")
        assert [nvd.save(r) for r in records] == [True, False]
        assert not Cve.objects.filter(cve_id="CVE-2099-7777").exists()
        stored = Cve.objects.get(cve_id="CVE-2099-0002")
        assert stored.nvd_score == 7.5 and stored.collected_at is not None
        assert nvd.save(records[0]) is False
