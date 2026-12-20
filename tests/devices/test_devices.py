"""Adding, editing, archiving and restoring devices by hand (T055, FR-020, FR-021, FR-024)."""

import pytest

from fmon.devices.models import DeviceChange
from fmon.matching.models import DEVICE, RecalcRequest
from fmon.scope import platform_scope
from tests.devices.helpers import VALUES, audit, browser_for, devices, one

pytestmark = pytest.mark.django_db


@pytest.fixture
def engineer(users):
    return browser_for(users["engineer"])


def add(browser, client, **changes):
    return browser.post(f"/clients/{client.pk}/devices/new", {**VALUES, **changes})


def test_an_engineer_adds_a_device_with_its_sources(users, clients, engineer):
    response = add(engineer, clients[0])
    device = one("alder-fw-01")
    assert response.status_code == 302 and response["Location"] == f"/devices/{device.pk}"
    assert device.client == clients[0]
    assert (device.model, device.model_listed, device.version) == ("FortiGate-60F", True, "7.4.5")
    for field in ("vendor", "product", "model", "serial", "name", "version"):
        assert device.sources[field]["kind"] == "person"
        assert device.sources[field]["by"] == str(users["engineer"].pk)
        assert device.sources[field]["at"]
    (created,) = audit("device.created")
    assert created.client_id == clients[0].pk and created.actor_id == users["engineer"].pk
    with platform_scope():
        assert RecalcRequest.objects.filter(kind=DEVICE, target_id=device.pk).exists()
    page = engineer.get(f"/devices/{device.pk}").content.decode()
    assert "entered by Engineer" in page
    assert "collected" not in page


def test_editing_records_old_and_new_values(users, clients, engineer):
    add(engineer, clients[0])
    device = one("alder-fw-01")
    with platform_scope():
        RecalcRequest.objects.all().delete()
    response = engineer.post(
        f"/devices/{device.pk}/edit", {**VALUES, "version": "7.4.6", "serial": ""}
    )
    assert response.status_code == 302
    edited = one("alder-fw-01")
    assert edited.version == "7.4.6" and edited.serial == ""
    (updated,) = audit("device.updated")
    assert updated.details["changed"]["version"] == ["7.4.5", "7.4.6"]
    with platform_scope():
        change = DeviceChange.objects.filter(device=edited).order_by("-changed_at").first()
        assert change.before == {"version": "7.4.5", "serial": "FGT60FTK00000001"}
        assert change.after == {"version": "7.4.6", "serial": ""}
        assert RecalcRequest.objects.filter(kind=DEVICE, target_id=edited.pk).exists()


def test_saving_without_changes_records_nothing(clients, engineer):
    add(engineer, clients[0])
    device = one("alder-fw-01")
    engineer.post(f"/devices/{device.pk}/edit", VALUES)
    assert audit("device.updated") == []


def test_archive_asks_first_then_restore(clients, engineer):
    add(engineer, clients[0])
    device = one("alder-fw-01")
    page = engineer.get(f"/devices/{device.pk}/archive")
    assert page.status_code == 200 and "Archive device" in page.content.decode()
    assert one("alder-fw-01").status == "active"
    engineer.post(f"/devices/{device.pk}/archive")
    assert one("alder-fw-01").status == "archived"
    listing = engineer.get(f"/clients/{clients[0].pk}/devices").content.decode()
    assert "alder-fw-01" not in listing
    archived = engineer.get(f"/clients/{clients[0].pk}/devices?archived=1").content.decode()
    assert "alder-fw-01" in archived
    engineer.post(f"/devices/{device.pk}/restore")
    assert one("alder-fw-01").status == "active"
    assert len(audit("device.archived")) == 1 and len(audit("device.restored")) == 1


@pytest.mark.parametrize(
    "changes",
    [
        {"name": "ALDER-FW-01", "serial": "other"},
        {"name": "alder-fw-02", "serial": "fgt60ftk00000001"},
    ],
)
def test_names_and_serials_unique_ignoring_case(clients, engineer, changes):
    add(engineer, clients[0])
    response = add(engineer, clients[0], **changes)
    assert response.status_code == 400
    assert "already has a device" in response.content.decode()
    assert len(devices()) == 1


def test_the_same_name_on_another_client_is_fine(users, clients):
    admin = browser_for(users["platform_admin"])
    add(admin, clients[0])
    assert add(admin, clients[1]).status_code == 302
    assert len(devices(name="alder-fw-01")) == 2


def test_a_viewer_is_refused_and_recorded(users, clients, engineer):
    add(engineer, clients[0])
    device = one("alder-fw-01")
    viewer = browser_for(users["viewer"])
    assert viewer.get(f"/devices/{device.pk}").status_code == 200
    assert add(viewer, clients[0], name="viewer-fw").status_code == 403
    assert viewer.post(f"/devices/{device.pk}/edit", VALUES).status_code == 403
    assert viewer.post(f"/devices/{device.pk}/archive").status_code == 403
    assert len(devices()) == 1 and one("alder-fw-01").status == "active"
    assert len(audit("access.denied")) >= 3


def test_another_clients_user_gets_not_found(users, clients, engineer):
    add(engineer, clients[0])
    device = one("alder-fw-01")
    from fmon.clients.models import RoleAssignment
    from tests.conftest import make_user

    with platform_scope():
        outsider = make_user("birch.engineer@example.com")
        RoleAssignment.objects.create(user=outsider, client=clients[1], role="engineer")
    browser = browser_for(outsider)
    for path in ("", "/edit", "/archive"):
        assert browser.get(f"/devices/{device.pk}{path}").status_code == 404
    assert browser.get(f"/clients/{clients[0].pk}/devices").status_code == 404


def test_archived_client_is_read_only(users, clients, engineer):
    add(engineer, clients[0])
    device = one("alder-fw-01")
    with platform_scope():
        clients[0].status = "archived"
        clients[0].save(update_fields=["status"])
    admin = browser_for(users["platform_admin"])
    assert admin.get(f"/devices/{device.pk}").status_code == 200
    assert admin.post(f"/devices/{device.pk}/edit", VALUES).status_code == 403


def test_a_changed_version_clears_open_marks(users, clients, engineer):
    from django.utils import timezone

    from fmon.matching.models import Mark
    from tests.matching import helpers as matching

    add(engineer, clients[0])
    device = one("alder-fw-01")
    with platform_scope():
        advisory = matching.advisory()
        Mark.objects.create(
            client=clients[0],
            device=device,
            advisory=advisory,
            kind="mitigated",
            reason="Invented reason",
            created_by=users["engineer"],
            advisory_revision=advisory.current_revision,
            device_version="7.4.5",
        )
    engineer.post(f"/devices/{device.pk}/edit", {**VALUES, "version": "7.4.6"})
    with platform_scope():
        mark = Mark.objects.get(device=device)
    assert mark.cleared_at is not None and mark.cleared_reason == "version_changed"
    assert mark.cleared_at <= timezone.now()
    (cleared,) = audit("match.mark_cleared")
    assert cleared.actor_type == "system"
