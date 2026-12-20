"""The advisory list and page (user story 1; FR-008, FR-014, FR-028)."""

from datetime import timedelta

import pytest
from django.test import Client as Browser
from django.utils import timezone

from fmon.advisories.models import AdvisorySource, Cve
from fmon.clients.models import Client, RoleAssignment
from fmon.matching import recalc
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol
from tests.conftest import make_user
from tests.matching import known

pytestmark = pytest.mark.django_db


def browser_for(user):
    enrol(user)
    browser = Browser()
    browser.force_login(user)
    return browser


@pytest.fixture
def world(db):
    with platform_scope():
        stored = known.load_advisories()
        contoso = Client.objects.create(name="Contoso")
        fabrikam = Client.objects.create(name="Fabrikam")
        made = known.load_devices({"Contoso": contoso, "Fabrikam": fabrikam})
        Cve.objects.filter(cve_id="CVE-2099-1100").update(
            nvd_score=9.1, nvd_severity="CRITICAL", kev=True
        )
        AdvisorySource.objects.filter(key__in=["fortinet", "paloalto"]).update(
            last_success_at=timezone.now()
        )
    recalc.process_queue(limit=None)
    engineer = make_user("engineer@example.com")
    with platform_scope():
        RoleAssignment.objects.create(user=engineer, client=contoso, role="engineer")
    return stored, made, contoso, fabrikam, engineer


def page(browser, advisory):
    response = browser.get(f"/advisories/{advisory.pk}")
    assert response.status_code == 200
    return response


def test_the_list_shows_every_advisory_to_any_signed_in_user(world):
    stored, *_ = world
    nobody = browser_for(make_user("nobody@example.com"))
    response = nobody.get("/advisories")
    assert response.status_code == 200
    assert {a.source_id for a in response.context["advisories"]} == set(stored)
    assert "FG-IR-99-101" in response.content.decode()


@pytest.mark.parametrize(
    "query,expected",
    [
        ({"vendor": "paloalto"}, "PAN-SA-2099-0101"),
        ({"product": "FortiManager"}, "FG-IR-99-110"),
        ({"q": "CVE-2099-1100"}, "FG-IR-99-101"),
        ({"q": "fg-ir-99-113"}, "FG-IR-99-113"),
        ({"kev": "1"}, "FG-IR-99-101"),
        ({"severity": "HIGH"}, "FG-IR-99-101"),
    ],
)
def test_list_filters(world, query, expected):
    *_, engineer = world
    response = browser_for(engineer).get("/advisories", query)
    found = {a.source_id for a in response.context["advisories"]}
    assert expected in found
    if "vendor" in query:
        assert all(a.vendor == "paloalto" for a in response.context["advisories"])
    if "kev" in query:
        assert found == {"FG-IR-99-101"}


def test_a_bad_filter_is_ignored_with_a_message(world):
    *_, engineer = world
    response = browser_for(engineer).get("/advisories", {"severity": "EXTREME"})
    assert response.status_code == 200
    assert response.context["error"]


def test_the_page_shows_only_the_users_clients(world):
    stored, made, contoso, fabrikam, engineer = world
    response = page(browser_for(engineer), stored["FG-IR-99-101"])
    body = response.content.decode()
    names = {row.device.name for group in response.context["groups"] for row in group.rows}
    contoso_names = {n for n, d in made.items() if d.client_id == contoso.pk}
    assert names <= contoso_names
    assert "fgt-00" in names  # Contoso, older branch
    assert "Fabrikam" not in body
    for name, device in made.items():
        if device.client_id == fabrikam.pk:
            assert f">{name}<" not in body


def test_counts_include_only_the_users_clients(world):
    stored, made, contoso, _, engineer = world
    response = page(browser_for(engineer), stored["FG-IR-99-101"])
    counts = response.context["counts"]
    expected = known.EXPECTED["expected"]["FG-IR-99-101"]
    mine = [
        expected[n] for n, d in made.items() if d.client_id == contoso.pk and d.vendor == "fortinet"
    ]
    for result in ("affected", "older_branch", "unknown"):
        assert counts[result] == mine.count(result), result


def test_each_result_is_its_own_word_and_count(world):
    stored, *_, engineer = world
    root = make_user("root@example.com", platform_admin=True)
    body = page(browser_for(root), stored["FG-IR-99-101"]).content.decode()
    for word in ("Affected", "Older branch, not listed", "Unknown", "Not affected"):
        assert word in body
    counts = page(browser_for(root), stored["FG-IR-99-101"]).context["counts"]
    assert set(counts) >= {"affected", "conditional", "older_branch", "unknown", "not_affected"}
    conditional = page(browser_for(root), stored["PAN-SA-2099-0103"])
    assert conditional.context["counts"]["conditional"] > 0
    assert conditional.context["counts"]["affected"] == 0
    assert "Affected if a feature is in use" in conditional.content.decode()


def test_results_show_their_basis(world):
    stored, made, contoso, _, engineer = world
    with platform_scope():
        made["fgt-04"].sources["version"] = {
            "kind": "person",
            "by": str(engineer.pk),
            "at": timezone.now().isoformat(),
        }
        made["fgt-04"].save()
    response = page(browser_for(engineer), stored["FG-IR-99-101"])
    rows = {row.device.name: row for group in response.context["groups"] for row in group.rows}
    row = rows["fgt-04"]
    assert row.revision_number == 1
    assert row.device_version == "7.2.5"
    assert row.fixed_version == "7.2.11"
    body = response.content.decode()
    assert "revision 1" in body
    assert f"entered by {engineer.display_name}" in body


def test_scores_are_labelled_and_history_is_shown(world):
    stored, *_, engineer = world
    body = page(browser_for(engineer), stored["FG-IR-99-101"]).content.decode()
    assert "Vendor score" in body and "NVD score" in body
    assert "9.1" in body
    assert "Known exploited" in body
    assert "Revision history" in body


def test_freshness_and_stale_warning(world):
    stored, *_, engineer = world
    body = page(browser_for(engineer), stored["FG-IR-99-101"]).content.decode()
    assert "Fortinet advisories: last refreshed" in body
    assert "stale" not in body.split("Fortinet advisories")[1].split("</li>")[0]
    with platform_scope():
        AdvisorySource.objects.filter(key="fortinet").update(
            last_success_at=timezone.now() - timedelta(hours=13)
        )
    body = page(browser_for(engineer), stored["FG-IR-99-101"]).content.decode()
    assert "stale" in body.split("Fortinet advisories")[1].split("</li>")[0]


def test_a_missing_advisory_is_not_found(world):
    *_, engineer = world
    import uuid

    assert browser_for(engineer).get(f"/advisories/{uuid.uuid4()}").status_code == 404


def test_a_user_without_clients_sees_the_advisory_but_no_devices(world):
    stored, *_ = world
    response = page(browser_for(make_user("nobody@example.com")), stored["FG-IR-99-101"])
    assert response.context["groups"] == []
    assert "Contoso" not in response.content.decode()
