"""Refresh runs, the weekly sweep and the backfill, against invented sources (T042)."""

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from fmon.advisories.models import (
    Advisory,
    AdvisorySource,
    Cve,
    FeedSettings,
    RefreshRun,
)
from fmon.audit.models import AuditEntry
from fmon.feeds import refresh
from fmon.matching.models import RecalcRequest
from fmon.scope import platform_scope
from tests.feeds import helpers as h
from tests.feeds.fake import Fake

pytestmark = pytest.mark.django_db

NVD = "https://services.nvd.nist.gov/"


def empty_page(url):
    return json.dumps(
        {"resultsPerPage": 0, "startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    ).encode()


def query(url, name):
    return parse_qs(urlsplit(url).query).get(name, [""])[0]


def sources(**extra):
    answers = {**h.fortinet_rss_answers(), **h.paloalto_rss_answers(), h.KEV: h.feed("kev.json")}
    answers.update(extra)
    fake = Fake(answers)
    fake.when(lambda u: query(u, "cveId") == "CVE-2099-0001", h.feed("nvd-cve.json"))
    fake.when(lambda u: u.startswith(NVD), empty_page)
    return fake


def run(fake, **options):
    return refresh.run("manual", transport=fake, sleep=lambda s: None, **options)


def stored():
    with platform_scope():
        return {a.source_id: a for a in Advisory.objects.select_related("current_revision")}


def source(key):
    with platform_scope():
        return AdvisorySource.objects.get(key=key)


def entries(action):
    with platform_scope():
        return list(AuditEntry.objects.filter(action=action).order_by("occurred_at"))


def test_a_run_stores_new_advisories_and_records_counts():
    result = run(sources())
    assert result.outcome == "success"
    advisories = stored()
    assert set(advisories) == {
        "FG-IR-99-101",
        "FG-IR-99-110",
        "PAN-SA-2099-0101",
        "PAN-SA-2099-0103",
    }
    assert result.counts["fortinet"]["new"] == 2
    assert result.counts["fortinet"]["skipped"] == 1  # names another product only
    assert result.counts["paloalto"]["new"] == 2
    assert advisories["FG-IR-99-101"].source_url == h.fortinet_csaf_url(
        "FG-IR-99-101", "example-heap-overflow"
    )
    assert advisories["FG-IR-99-101"].etag == '"e1"'
    (refreshed,) = entries("feed.refreshed")
    assert refreshed.details["counts"]["fortinet"]["new"] == 2
    with platform_scope():
        assert RecalcRequest.objects.count() == 4
        assert source("fortinet").last_success_at is not None


def test_cve_details_and_kev_flags_are_filled():
    run(sources())
    with platform_scope():
        cve = Cve.objects.get(cve_id="CVE-2099-0001")
        assert cve.nvd_score == 9.8 and cve.collected_at is not None
        assert cve.kev and cve.kev_ransomware == "Known"


def test_conditional_requests_and_changes_make_revisions():
    fake = sources()
    run(fake)
    url = h.fortinet_csaf_url("FG-IR-99-101", "example-heap-overflow")
    changed = h.csaf("fortinet", "FG-IR-99-002.json", "FG-IR-99-101")
    second = sources(**{url: changed})
    result = run(second)
    asked = next(r for r in second.requests if r.full_url == url)
    assert dict(asked.header_items()).get("If-none-match") == '"e1"'
    assert result.counts["fortinet"]["changed"] == 1
    assert result.counts["fortinet"]["unchanged"] == 1
    assert stored()["FG-IR-99-101"].current_revision.number == 2


def test_a_failing_source_keeps_what_is_stored():
    run(sources())
    before = {k: a.current_revision_id for k, a in stored().items()}
    fake = sources(**{h.FORTINET_RSS: (503, {}, b"down"), h.FORTINET_RSS_FALLBACK: TimeoutError()})
    url = h.PALOALTO.format("csaf", "PAN-SA-2099-0103")
    fake.answers[url] = h.csaf("paloalto", "CVE-2099-1001.json", "PAN-SA-2099-0103")
    result = run(fake)
    assert result.outcome == "partial"
    after = stored()
    assert after["FG-IR-99-101"].current_revision_id == before["FG-IR-99-101"]
    assert after["PAN-SA-2099-0103"].current_revision.number == 2
    failed = source("fortinet")
    assert failed.last_failure_at is not None and failed.last_failure_reason
    assert "error" in result.counts["fortinet"]


def test_every_source_failing_is_a_failed_run():
    fake = Fake()
    result = run(fake, sources=["fortinet", "paloalto", "kev"])
    assert result.outcome == "failed"
    assert stored() == {}


def test_an_unreadable_file_is_rejected_and_the_stored_copy_stays():
    run(sources())
    url = h.fortinet_csaf_url("FG-IR-99-101", "example-heap-overflow")
    result = run(sources(**{url: h.advisory("fortinet", "not-json.json")}))
    assert result.counts["fortinet"]["rejected"] == 1
    assert result.rejections[0]["id"] == "FG-IR-99-101"
    (rejected,) = entries("advisory.rejected")
    assert rejected.outcome == "failed"
    assert stored()["FG-IR-99-101"].current_revision.number == 1


def test_a_stopped_run_changes_nothing():
    calls = []

    def stop():
        calls.append(1)
        return len(calls) > 3

    result = run(sources(), stop=stop)
    assert result.outcome == "partial"
    assert stored() == {}
    with platform_scope():
        assert source("fortinet").last_success_at is None


def test_one_source_only():
    result = run(sources(), sources=["paloalto"])
    assert set(result.counts) == {"paloalto"}
    assert set(stored()) == {"PAN-SA-2099-0101", "PAN-SA-2099-0103"}


def test_weekly_sweep_rereads_stored_files_conditionally():
    run(sources())
    url = h.fortinet_csaf_url("FG-IR-99-110", "example-gui-issue")
    fake = sources()
    for stored_url in list(fake.answers):
        if "csaf" in stored_url:
            fake.answers[stored_url] = (304, {}, b"")
    fake.answers[url] = h.csaf("fortinet", "FG-IR-99-001.json", "FG-IR-99-110")
    result = refresh.sweep(transport=fake)
    assert result.trigger == "sweep"
    assert result.counts["fortinet"]["changed"] == 1
    assert result.counts["fortinet"]["unchanged"] == 1
    assert all(r.full_url != h.FORTINET_RSS for r in fake.requests)
    with platform_scope():
        assert FeedSettings.objects.get(id=1).next_sweep_at is not None


def backfill_sources():
    fake = sources(
        **{
            h.FORTINET_PAGE.format("FG-IR-99-201"): h.feed("fortinet-page-csaf.html"),
            h.FORTINET_PAGE.format("FG-IR-99-202"): h.feed("fortinet-page-nocsaf.html"),
            h.fortinet_csaf_url("FG-IR-99-201", "invented-cpe-find"): h.csaf(
                "fortinet", "FG-IR-99-001.json", "FG-IR-99-201"
            ),
        }
    )
    fortios = "cpe:2.3:o:fortinet:fortios"
    fake.rules.insert(
        0,
        (
            lambda u: query(u, "virtualMatchString") == fortios and query(u, "startIndex") == "2",
            h.feed("nvd-cpe-2.json"),
        ),
    )
    fake.rules.insert(
        0,
        (
            lambda u: query(u, "virtualMatchString") == fortios and query(u, "startIndex") == "0",
            h.feed("nvd-cpe-1.json"),
        ),
    )
    return fake


def test_backfill_finds_older_advisories_and_resumes():
    fake = backfill_sources()
    step = lambda: refresh.backfill_step(  # noqa: E731
        "fortinet", transport=fake, sleep=lambda s: None, limit=1
    )
    assert step()  # NVD page 1
    assert source("fortinet").backfill_state == "running"
    assert set(source("fortinet").backfill_cursor["pending"]) == {"FG-IR-99-201", "FG-IR-99-202"}
    assert step()  # stores FG-IR-99-201 from its CSAF file
    assert set(stored()) == {"FG-IR-99-201"}
    assert set(source("fortinet").backfill_cursor["pending"]) == {"FG-IR-99-202"}
    assert step()  # FG-IR-99-202 has no CSAF file
    placeholder = stored()["FG-IR-99-202"]
    assert placeholder.ranges_available is False
    assert step()  # NVD page 2: FG-IR-99-001
    assert set(source("fortinet").backfill_cursor["pending"]) == {"FG-IR-99-001"}
    # FG-IR-99-001's page cannot be read: tried a few times, then given up.
    while step():
        pass
    assert source("fortinet").backfill_state == "done"
    assert source("fortinet").backfill_cursor["gave_up"] == ["FG-IR-99-001"]
    assert "FG-IR-99-001" not in stored()
    with platform_scope():
        assert RefreshRun.objects.filter(trigger="backfill").exists()


def test_backfill_placeholder_makes_devices_unknown():
    from fmon.matching import rules
    from fmon.vendors import get
    from fmon.vendors.base import from_json

    fake = backfill_sources()
    for _ in range(3):
        refresh.backfill_step("fortinet", transport=fake, sleep=lambda s: None, limit=1)
    advisory = stored()["FG-IR-99-202"]
    standard = from_json(advisory.current_revision.normalized)

    class Device:
        product, model, version = "FortiOS", "FortiGate-60F", "7.4.5"

    result = rules.decide(
        Device(), standard, get("fortinet"), ranges_available=advisory.ranges_available
    )
    assert result.result == "unknown" and result.reason == "ranges_unavailable"


def test_backfill_failure_is_recorded_and_retried():
    fake = Fake()
    assert refresh.backfill_step("fortinet", transport=fake, sleep=lambda s: None)
    assert "backfill" in source("fortinet").last_failure_reason
    assert source("fortinet").backfill_cursor == {}


def nvd_answer(cve_id):
    item = {"cve": {"id": cve_id, "descriptions": [{"lang": "en", "value": "Invented."}]}}
    return json.dumps(
        {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": [item]}
    ).encode()


def advisory_with_cves(*cve_ids):
    from fmon.advisories import services
    from fmon.vendors.base import Problem, StandardAdvisory

    standard = StandardAdvisory(
        source_id="FG-IR-99-400", cves=cve_ids, problems=(Problem("FortiOS", "none"),)
    )
    with platform_scope():
        services.store("fortinet", standard, {}, "fetch")


def test_one_nvd_timeout_keeps_the_other_cves():
    advisory_with_cves("CVE-2099-4001", "CVE-2099-4002", "CVE-2099-4003")
    fake = Fake()
    fake.when(lambda u: query(u, "cveId") == "CVE-2099-4002", TimeoutError())
    fake.when(lambda u: query(u, "cveId").startswith("CVE-2099-400"), nvd_answer_for)
    result = run(fake, sources=["nvd"])
    assert result.outcome == "partial"
    with platform_scope():
        read = dict(Cve.objects.values_list("cve_id", "collected_at"))
    assert read["CVE-2099-4001"] is not None and read["CVE-2099-4003"] is not None
    assert read["CVE-2099-4002"] is None  # read again next time
    assert "CVE-2099-4002" in source("nvd").last_failure_reason


def test_nvd_stops_after_failures_in_a_row_and_keeps_its_last_success():
    advisory_with_cves(*(f"CVE-2099-410{n}" for n in range(5)))
    fake = Fake()
    fake.when(lambda u: query(u, "cveId") == "CVE-2099-4100", nvd_answer_for)
    fake.when(lambda u: u.startswith(NVD), TimeoutError())
    result = run(fake, sources=["nvd"])
    assert result.outcome == "partial"
    asked = [query(r.full_url, "cveId") for r in fake.requests]
    assert len(asked) == 1 + refresh.NVD_FAILURES_IN_A_ROW
    assert source("nvd").last_success_at is None


def nvd_answer_for(url):
    return nvd_answer(query(url, "cveId"))
