"""The recalculation queue (FR-013, research sections 7 and 14)."""

import pytest

from fmon.advisories import services as advisories
from fmon.audit.record import CONSOLE
from fmon.clients.models import Client
from fmon.devices import services as devices
from fmon.devices.models import Device
from fmon.matching import recalc, results
from fmon.matching.models import Match, RecalcRequest
from fmon.scope import platform_scope, scope
from fmon.vendors import get
from tests.matching.known import ADVISORIES

fortinet = get("fortinet")


def standard(name="FG-IR-99-101"):
    return fortinet.parse_advisory((ADVISORIES / f"{name}.json").read_bytes())


def values(name, version, model="FortiGate-60F"):
    return {
        "vendor": "fortinet",
        "product": "FortiOS",
        "model": model,
        "name": name,
        "version": version,
    }


@pytest.fixture
def world(db):
    with platform_scope():
        contoso = Client.objects.create(name="Contoso")
        fabrikam = Client.objects.create(name="Fabrikam")
        advisory = advisories.store("fortinet", standard(), {}, "fetch")
        a = devices.create(
            contoso, values("contoso-fw1", "7.4.1"), kind="person", by=None, actor=CONSOLE
        )
        b = devices.create(
            fabrikam, values("fabrikam-fw1", "7.4.1"), kind="person", by=None, actor=CONSOLE
        )
    return contoso, fabrikam, advisory, a, b


def matches():
    with platform_scope():
        return sorted(Match.objects.values_list("device__name", "result"))


def test_changes_queue_work_in_the_same_transaction(world):
    contoso, _, advisory, a, _ = world
    with platform_scope():
        kinds = set(RecalcRequest.objects.values_list("kind", "target_id"))
    assert ("advisory", advisory.pk) in kinds
    assert ("device", a.pk) in kinds


def test_processing_writes_the_rows(world):
    recalc.process_queue(limit=None)
    assert matches() == [("contoso-fw1", "affected"), ("fabrikam-fw1", "affected")]
    with platform_scope():
        assert not RecalcRequest.objects.filter(taken_at__isnull=True).exists()
        row = Match.objects.get(device__name="contoso-fw1")
    _, _, advisory, a, _ = world
    assert row.advisory_revision_id == advisory.current_revision_id
    assert row.device_version == "7.4.1"
    assert row.device_version_at is not None
    assert row.fixed_version == "7.4.6"


def test_rows_that_became_not_affected_are_deleted_and_others_left_alone(world):
    contoso, fabrikam, advisory, a, b = world
    recalc.process_queue(limit=None)
    with platform_scope():
        Device.objects.filter(pk=a.pk).update(version="7.4.6")
        recalc.request("device", a.pk)
        before = Match.objects.get(device=b)
    recalc.process_queue(limit=None)
    assert matches() == [("fabrikam-fw1", "affected")]
    with platform_scope():
        assert Match.objects.get(device=b).computed_at == before.computed_at


def test_a_device_behind_the_generation_shows_checking(world):
    contoso, _, advisory, a, _ = world
    with platform_scope():
        Device.objects.filter(pk=a.pk).update(version="7.4.6")
    recalc.process_queue(limit=None)
    with platform_scope():
        a.refresh_from_db()
        assert results.result_of(a, advisory) == "not_affected"
        advisories.bump_generation()
        a.refresh_from_db()
        assert results.result_of(a, advisory) == "unknown"
        assert results.shown(a, advisory).reason == "checking"


def test_archived_devices_and_clients_are_not_matched(world):
    contoso, fabrikam, advisory, a, b = world
    with platform_scope():
        Device.objects.filter(pk=a.pk).update(status="archived")
        Client.objects.filter(pk=fabrikam.pk).update(status="archived")
    recalc.process_queue(limit=None)
    assert matches() == []


def test_the_worker_needs_no_users_scope(world):
    with scope():
        recalc.process_queue(limit=None)
    assert len(matches()) == 2


def test_queue_rows_are_taken_with_skip_locked(real_db, owner_connection):
    with platform_scope():
        first = RecalcRequest.objects.create(kind="all")
        second = RecalcRequest.objects.create(kind="all")
    with owner_connection() as other:
        other.execute("SELECT id FROM recalc_request WHERE id = %s FOR UPDATE", [first.pk])
        # Another worker skips the locked row and takes the rest.
        with platform_scope():
            taken = recalc.take(limit=10)
        assert first.pk not in taken
        assert second.pk in taken
        other.rollback()
