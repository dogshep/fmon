"""CSV exports of the fleet, an advisory and a device (T067)."""

import csv
import io

import pytest

from fmon.audit.models import AuditEntry
from fmon.scope import platform_scope
from tests.conftest import make_user
from tests.matching.fleetworld import browser_for, build

pytestmark = pytest.mark.django_db


@pytest.fixture
def world(db):
    return build()


def read(response):
    assert response.status_code == 200
    assert response["Content-Type"].startswith("text/csv")
    text = b"".join(response.streaming_content).decode()
    return list(csv.reader(io.StringIO(text)))


def exports():
    with platform_scope():
        return list(AuditEntry.objects.filter(action="report.exported").order_by("occurred_at"))


def test_fleet_export_has_the_pages_rows_in_its_order(world):
    *_, engineer = world
    browser = browser_for(engineer)
    page = browser.get("/fleet", {"result": "older_branch"})
    rows = read(browser.get("/fleet/export.csv", {"result": "older_branch"}))
    assert rows[0][:2] == ["client", "device"]
    assert [r[1] for r in rows[1:]] == [r["device__name"] for r in page.context["page"].object_list]
    (entry,) = exports()
    assert entry.client_id == world[0]["Contoso"].pk
    assert entry.details == {"view": "fleet", "filters": {"result": "older_branch"}, "rows": 2}


def test_fleet_export_holds_no_other_client(world):
    *_, engineer = world
    rows = read(browser_for(engineer).get("/fleet/export.csv"))
    assert {r[0] for r in rows[1:]} == {"Contoso"}
    assert all("fab-" not in r[1] for r in rows[1:])


def test_an_export_with_no_rows_is_recorded_platform_wide(world):
    *_, engineer = world
    rows = read(browser_for(engineer).get("/fleet/export.csv", {"vendor": "paloalto"}))
    assert rows == [rows[0]]
    (entry,) = exports()
    assert entry.client_id is None and entry.details["rows"] == 0


def test_advisory_export_has_the_users_devices_only(world):
    clients, _, stored, engineer = world
    advisory = stored["FG-IR-99-501"]
    rows = read(browser_for(engineer).get(f"/advisories/{advisory.pk}/export.csv"))
    assert {r[1] for r in rows[1:]} == {"cts-742", "cts-726", "cts-705", "cts-760"}
    (entry,) = exports()
    assert entry.client_id == clients["Contoso"].pk
    assert entry.details["view"] == "advisory" and entry.details["rows"] == 4


def test_advisory_export_per_client_for_an_admin(world):
    clients, _, stored, _ = world
    admin = make_user("admin@example.com", platform_admin=True)
    read(browser_for(admin).get(f"/advisories/{stored['FG-IR-99-501'].pk}/export.csv"))
    assert {e.client_id for e in exports()} == {clients["Contoso"].pk, clients["Fabrikam"].pk}


def test_device_export_has_the_device_pages_rows(world):
    _, devices, _, engineer = world
    browser = browser_for(engineer)
    device = devices["cts-742"]
    page = browser.get(f"/devices/{device.pk}")
    rows = read(browser.get(f"/devices/{device.pk}/export.csv"))
    assert [r[0] for r in rows[1:]] == [m["advisory"].source_id for m in page.context["matches"]]
    assert rows[1][4] == "7.4.3"
    (entry,) = exports()
    assert entry.details["view"] == "device" and entry.details["rows"] == 3


def test_device_export_of_another_client_is_not_found(world):
    _, devices, _, engineer = world
    response = browser_for(engineer).get(f"/devices/{devices['fab-742'].pk}/export.csv")
    assert response.status_code == 404
    assert exports() == []
