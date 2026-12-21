"""Marking a match mitigated or risk accepted, and when the mark stops counting (T071, US4)."""

from dataclasses import replace
from datetime import timedelta

import pytest
from django.db import DatabaseError, connection, transaction
from django.utils import timezone

from fmon.advisories import services as advisories
from fmon.audit.models import AuditEntry
from fmon.clients.models import RoleAssignment
from fmon.devices import services as devices_services
from fmon.devices.models import Device
from fmon.matching import marks, recalc
from fmon.matching.models import Mark, Match
from fmon.scope import platform_scope
from fmon.vendors.base import Interval
from tests.conftest import make_user
from tests.matching.fleetworld import ADVISORIES, browser_for, build

pytestmark = pytest.mark.django_db

AFFECTED_ID = "FG-IR-99-501"


@pytest.fixture
def world(db):
    return build()


def match_of(devices, stored, device="cts-742", advisory=AFFECTED_ID):
    with platform_scope():
        return Match.objects.get(device=devices[device], advisory=stored[advisory])


def entries(action):
    with platform_scope():
        return list(AuditEntry.objects.filter(action=action).order_by("occurred_at"))


def all_marks():
    with platform_scope():
        return list(Mark.objects.order_by("created_at"))


def post_mark(browser, match, **values):
    data = {"action": "mark", "kind": "mitigated", "reason": "SSL VPN turned off", **values}
    return browser.post(f"/matches/{match.pk}/mark", data)


def open_count(browser):
    return browser.get("/fleet").context["by_result"]["affected"]


def member(clients, role, email, client="Contoso"):
    user = make_user(email)
    with platform_scope():
        RoleAssignment.objects.create(user=user, client=clients[client], role=role)
    return user


@pytest.mark.parametrize(
    ("device", "advisory", "kind"),
    [
        ("cts-742", AFFECTED_ID, "mitigated"),
        ("cts-742", "FG-IR-99-503", "risk_accepted"),
        ("cts-705", AFFECTED_ID, "risk_accepted"),
    ],
)
def test_affected_conditional_and_older_branch_matches_can_be_marked(world, device, advisory, kind):
    _, devices, stored, engineer = world
    match = match_of(devices, stored, device, advisory)
    assert match.result in ("affected", "conditional", "older_branch")
    response = post_mark(browser_for(engineer), match, kind=kind)
    assert response.status_code == 302
    [mark] = all_marks()
    assert (mark.kind, mark.device_id) == (kind, match.device_id)
    assert mark.advisory_id == stored[advisory].pk


def test_a_marked_match_leaves_the_open_list_and_is_shown_with_who_when_and_why(world):
    _, devices, stored, engineer = world
    browser = browser_for(engineer)
    before = open_count(browser)
    match = match_of(devices, stored)
    review = timezone.localdate() + timedelta(days=30)
    post_mark(browser, match, review_on=review.isoformat())
    assert open_count(browser) == before - 1
    page = browser.get(f"/devices/{devices['cts-742'].pk}").content.decode()
    assert "Mitigated" in page
    assert "SSL VPN turned off" in page
    assert engineer.display_name in page
    assert review.isoformat() in page
    [mark] = all_marks()
    assert (mark.created_by_id, mark.review_on) == (engineer.pk, review)
    assert mark.device_version == "7.4.2"
    assert mark.advisory_revision_id == stored[AFFECTED_ID].current_revision_id


def test_marking_is_recorded_on_the_client(world):
    clients, devices, stored, engineer = world
    post_mark(browser_for(engineer), match_of(devices, stored), kind="risk_accepted")
    [entry] = entries("match.marked")
    assert entry.client_id == clients["Contoso"].pk
    assert (entry.actor_id, entry.outcome, entry.target_type) == (engineer.pk, "success", "mark")
    assert entry.details["kind"] == "risk_accepted"
    assert "cts-742" in entry.target_label and AFFECTED_ID in entry.target_label


@pytest.mark.parametrize(
    ("values", "problem"),
    [
        ({"reason": ""}, "reason"),
        ({"reason": "   "}, "reason"),
        ({"reason": "x" * 2001}, "2,000"),
        ({"kind": "ignored"}, "kind"),
        ({"review_on": "2000-01-01"}, "review date"),
        ({"review_on": "not a date"}, "review date"),
    ],
)
def test_bad_values_are_refused_with_a_message(world, values, problem):
    _, devices, stored, engineer = world
    response = post_mark(browser_for(engineer), match_of(devices, stored), **values)
    assert response.status_code == 200
    assert problem in response.context["error"]
    assert all_marks() == []
    assert entries("match.marked") == []


def test_a_reason_of_2000_characters_and_a_review_date_of_today_are_accepted(world):
    _, devices, stored, engineer = world
    today = timezone.localdate().isoformat()
    response = post_mark(
        browser_for(engineer), match_of(devices, stored), reason="x" * 2000, review_on=today
    )
    assert response.status_code == 302
    assert len(all_marks()) == 1


def test_an_unknown_match_cannot_be_marked(world):
    _, devices, stored, engineer = world
    match = match_of(devices, stored, "cts-742", "FG-IR-99-504")
    assert match.result == "unknown"
    browser = browser_for(engineer)
    response = post_mark(browser, match)
    assert response.status_code == 200
    assert "unknown" in response.context["error"]
    assert all_marks() == []
    page = browser.get(f"/devices/{match.device_id}").content.decode()
    assert f'href="/matches/{match.pk}/mark"' not in page


def test_the_device_page_links_markable_matches_to_the_form(world):
    _, devices, stored, engineer = world
    match = match_of(devices, stored)
    browser = browser_for(engineer)
    page = browser.get(f"/devices/{match.device_id}").content.decode()
    assert f'href="/matches/{match.pk}/mark"' in page
    form = browser.get(f"/matches/{match.pk}/mark")
    assert form.status_code == 200
    assert AFFECTED_ID in form.content.decode()


def test_a_changed_device_version_clears_the_mark_and_reopens_the_match(world):
    _, devices, stored, engineer = world
    browser = browser_for(engineer)
    before = open_count(browser)
    post_mark(browser, match_of(devices, stored))
    with platform_scope():
        device = Device.objects.get(pk=devices["cts-742"].pk)
        devices_services.update(
            device, {"version": "7.4.1"}, kind="person", by=engineer, actor=engineer
        )
    recalc.process_queue(limit=None)
    [mark] = all_marks()
    assert (mark.cleared_reason, mark.cleared_by_id) == ("version_changed", None)
    assert mark.cleared_at is not None
    [entry] = entries("match.mark_cleared")
    assert (entry.actor_type, entry.details["reason"]) == ("system", "version_changed")
    assert open_count(browser) == before
    page = browser.get(f"/devices/{devices['cts-742'].pk}").content.decode()
    assert "SSL VPN turned off" in page and "version changed" in page


def revised(source_id, **product_changes):
    """The fleet advisory with its FortiOS product changed, stored as a new revision."""
    standard = next(a for a in ADVISORIES if a.source_id == source_id)
    product = replace(standard.products[0], **product_changes)
    with platform_scope():
        advisories.store("fortinet", replace(standard, products=(product,)), {}, "import:tests")
    recalc.process_queue(limit=None)


def test_changed_advisory_ranges_clear_the_mark(world):
    _, devices, stored, engineer = world
    browser = browser_for(engineer)
    before = open_count(browser)
    post_mark(browser, match_of(devices, stored))
    # Still affected: the range now runs to 7.4.3.
    revised(AFFECTED_ID, intervals=(Interval(start="7.4.0", end="7.4.3"),), fixed=("7.4.4",))
    [mark] = all_marks()
    assert mark.cleared_reason == "ranges_changed"
    [entry] = entries("match.mark_cleared")
    assert (entry.actor_type, entry.details["reason"]) == ("system", "ranges_changed")
    assert open_count(browser) == before


def test_a_new_revision_that_only_changes_the_score_keeps_the_mark(world):
    _, devices, stored, engineer = world
    post_mark(browser_for(engineer), match_of(devices, stored))
    revised(AFFECTED_ID, score=9.9)
    [mark] = all_marks()
    assert mark.cleared_at is None
    assert entries("match.mark_cleared") == []


def test_a_passed_review_date_shows_the_match_open_with_the_old_mark(world):
    _, devices, stored, engineer = world
    browser = browser_for(engineer)
    before = open_count(browser)
    post_mark(browser, match_of(devices, stored))
    with platform_scope():
        Mark.objects.update(review_on=timezone.localdate() - timedelta(days=1))
    assert open_count(browser) == before
    [mark] = all_marks()
    assert mark.cleared_at is None
    assert not marks.in_force(mark)
    page = browser.get(f"/devices/{devices['cts-742'].pk}").content.decode()
    assert "review date passed" in page and "SSL VPN turned off" in page


def test_clearing_by_hand_records_the_person(world):
    clients, devices, stored, engineer = world
    browser = browser_for(engineer)
    before = open_count(browser)
    match = match_of(devices, stored)
    post_mark(browser, match)
    response = browser.post(f"/matches/{match.pk}/mark", {"action": "clear"})
    assert response.status_code == 302
    [mark] = all_marks()
    assert (mark.cleared_reason, mark.cleared_by_id) == ("by_person", engineer.pk)
    [entry] = entries("match.mark_cleared")
    assert (entry.actor_id, entry.details["reason"], entry.client_id) == (
        engineer.pk,
        "by_person",
        clients["Contoso"].pk,
    )
    assert open_count(browser) == before


def test_marking_again_keeps_the_earlier_mark(world):
    _, devices, stored, engineer = world
    browser = browser_for(engineer)
    match = match_of(devices, stored)
    post_mark(browser, match)
    post_mark(browser, match, kind="risk_accepted", reason="Replacement due next month")
    first, second = all_marks()
    assert first.cleared_reason == "by_person"
    assert second.cleared_at is None and second.kind == "risk_accepted"


def test_a_viewer_is_refused_and_recorded(world):
    clients, devices, stored, _ = world
    viewer = member(clients, "viewer", "viewer@example.com")
    browser = browser_for(viewer)
    match = match_of(devices, stored)
    assert post_mark(browser, match).status_code == 403
    assert browser.get(f"/matches/{match.pk}/mark").status_code == 403
    assert all_marks() == []
    assert entries("access.denied")
    page = browser.get(f"/devices/{match.device_id}").content.decode()
    assert f"/matches/{match.pk}/mark" not in page


def test_a_user_of_another_client_gets_not_found(world):
    clients, devices, stored, _ = world
    other = member(clients, "client_admin", "fabrikam.admin@example.com", client="Fabrikam")
    browser = browser_for(other)
    match = match_of(devices, stored)
    assert post_mark(browser, match).status_code == 404
    assert browser.get(f"/matches/{match.pk}/mark").status_code == 404
    assert all_marks() == []


def test_marks_are_never_deleted(world):
    _, devices, stored, engineer = world
    browser = browser_for(engineer)
    match = match_of(devices, stored)
    post_mark(browser, match)
    browser.post(f"/matches/{match.pk}/mark", {"action": "clear"})
    with platform_scope(), pytest.raises(DatabaseError, match="never deleted"):
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute("DELETE FROM mark")
    assert len(all_marks()) == 1


def test_an_archived_device_keeps_its_marks(world):
    _, devices, stored, engineer = world
    browser = browser_for(engineer)
    post_mark(browser, match_of(devices, stored))
    assert browser.post(f"/devices/{devices['cts-742'].pk}/archive").status_code == 302
    recalc.process_queue(limit=None)
    assert len(all_marks()) == 1


def test_the_mark_form_needs_an_existing_match(world):
    *_, engineer = world
    browser = browser_for(engineer)
    assert browser.get("/matches/not-a-uuid/mark").status_code == 404
    assert browser.get("/matches/00000000-0000-0000-0000-000000000000/mark").status_code == 404
