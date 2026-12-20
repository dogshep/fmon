"""The fleet view: counts, order and filters for the user's clients only (T063)."""

from datetime import timedelta

import pytest
from django.utils import timezone

from fmon.matching.models import Mark, Match
from fmon.scope import platform_scope
from tests.matching.fleetworld import browser_for, build

pytestmark = pytest.mark.django_db


@pytest.fixture
def world(db):
    return build()


def fleet(browser, **query):
    response = browser.get("/fleet", query)
    assert response.status_code == 200
    return response


def names(response):
    return [row["device__name"] for row in response.context["page"].object_list]


def test_counts_cover_only_the_users_clients(world):
    *_, engineer = world
    response = fleet(browser_for(engineer))
    assert response.context["by_result"] == {
        "affected": 2,
        "conditional": 1,
        "older_branch": 5,
        "unknown": 4,
    }
    assert response.context["by_severity"] == {
        "CRITICAL": 3,
        "HIGH": 3,
        "MEDIUM": 2,
        "LOW": 0,
        "NONE": 0,
        "unscored": 4,
    }
    assert "fab-742" not in response.content.decode()


def test_devices_are_worst_first(world):
    *_, engineer = world
    # All three of the first are known exploited at 9.8; affected before older branch; then
    # the number of matches. The last has only an unknown match without a score.
    assert names(fleet(browser_for(engineer))) == ["cts-726", "cts-742", "cts-705", "cts-760"]


@pytest.mark.parametrize(
    "query,expected",
    [
        ({"result": "older_branch"}, ["cts-726", "cts-705"]),
        ({"result": "conditional"}, ["cts-742"]),
        ({"severity": "medium"}, ["cts-726", "cts-705"]),
        ({"severity": "unscored"}, ["cts-742", "cts-726", "cts-705", "cts-760"]),
        ({"kev": "1"}, ["cts-726", "cts-742", "cts-705"]),
        ({"product": "FortiOS", "result": "affected"}, ["cts-742", "cts-726"]),
        ({"vendor": "paloalto"}, []),
        ({"kev": "1", "result": "affected", "severity": "CRITICAL"}, ["cts-742"]),
    ],
)
def test_filters_alone_and_together(world, query, expected):
    *_, engineer = world
    response = fleet(browser_for(engineer), **query)
    assert sorted(names(response)) == sorted(expected)
    assert response.context["error"] is None


def test_client_filter_and_shared_link(world):
    clients, *_, engineer = world
    browser = browser_for(engineer)
    contoso = str(clients["Contoso"].pk)
    response = fleet(browser, client=contoso, result="affected")
    assert response.context["query"] == f"client={contoso}&result=affected"
    # The same link gives the same page.
    again = browser.get(f"/fleet?{response.context['query']}")
    assert names(again) == names(response)


def test_another_clients_id_is_ignored_with_a_message(world):
    clients, *_, engineer = world
    response = fleet(browser_for(engineer), client=str(clients["Fabrikam"].pk), result="nope")
    assert "client" in response.context["error"] and "result" in response.context["error"]
    assert "fab-742" not in names(response)


def mark(devices, stored, engineer, review_on=None):
    with platform_scope():
        device = devices["cts-742"]
        advisory = stored["FG-IR-99-501"]
        return Mark.objects.create(
            client=device.client,
            device=device,
            advisory=advisory,
            kind="mitigated",
            reason="SSL VPN turned off",
            review_on=review_on,
            created_by=engineer,
            advisory_revision=advisory.current_revision,
            device_version=device.version,
        )


def test_a_marked_match_leaves_the_open_list_and_shows_under_marked(world):
    _, devices, stored, engineer = world
    mark(devices, stored, engineer)
    browser = browser_for(engineer)
    open_list = fleet(browser)
    assert open_list.context["by_result"]["affected"] == 1
    marked = fleet(browser, marked="1")
    assert marked.context["by_result"] == {
        "affected": 1,
        "conditional": 0,
        "older_branch": 0,
        "unknown": 0,
    }
    assert names(marked) == ["cts-742"]


def test_a_passed_review_date_puts_the_match_back_in_the_open_list(world):
    _, devices, stored, engineer = world
    mark(devices, stored, engineer, review_on=timezone.localdate() - timedelta(days=1))
    assert fleet(browser_for(engineer)).context["by_result"]["affected"] == 2


def test_the_menu_links_to_the_fleet(world):
    *_, engineer = world
    assert 'href="/fleet"' in fleet(browser_for(engineer)).content.decode()


def test_matches_exist_for_the_other_client(world):
    with platform_scope():
        assert Match.objects.filter(device__name="fab-742").exists()
