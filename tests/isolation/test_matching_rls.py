"""Row-level security on the feature 2 tables, with every application check bypassed."""

import pytest
from django.db import DatabaseError, connection, transaction

from fmon.scope import platform_scope, scope
from tests.matching import helpers

pytestmark = pytest.mark.django_db

TABLES = ("device", "device_change", "device_import_batch", "match", "mark")


def rows(sql, params=()):
    with connection.cursor() as cursor:
        cursor.execute(sql, params)
        return cursor.fetchall()


def execute(sql, params=()):
    with transaction.atomic(), connection.cursor() as cursor:
        cursor.execute(sql, params)
        return cursor.rowcount


@pytest.fixture
def stored(users, clients):
    a, b = clients
    with platform_scope():
        adv = helpers.advisory()
        made = (
            helpers.everything(a, users["platform_admin"], adv, "alder-fw1"),
            helpers.everything(b, users["platform_admin"], adv, "birch-fw1"),
        )
    return made


@pytest.mark.parametrize("table", TABLES)
def test_a_scope_sees_only_its_own_client(stored, clients, table):
    a, b = clients
    with scope(client_ids=[a.pk]):
        assert rows(f"SELECT count(*) FROM {table}") == [(1,)]
        assert rows(f"SELECT DISTINCT client_id FROM {table}") == [(a.pk,)]
        assert rows(f"SELECT count(*) FROM {table} WHERE client_id = %s", [b.pk]) == [(0,)]


@pytest.mark.parametrize("table", TABLES)
def test_no_scope_sees_nothing(stored, table):
    assert rows(f"SELECT count(*) FROM {table}") == [(0,)]


def test_another_clients_rows_cannot_be_changed(stored, clients):
    a, b = clients
    with scope(client_ids=[a.pk]):
        assert execute("UPDATE device SET name = 'taken' WHERE client_id = %s", [b.pk]) == 0
        assert execute("DELETE FROM match WHERE client_id = %s", [b.pk]) == 0


def test_a_device_cannot_move_to_another_client(stored, clients):
    a, b = clients
    with platform_scope(), pytest.raises(DatabaseError):
        execute("UPDATE device SET client_id = %s WHERE id = %s", [b.pk, stored[0].pk])


def test_a_mark_cannot_be_deleted(stored):
    with platform_scope(), pytest.raises(DatabaseError):
        execute("DELETE FROM mark")


def test_device_history_is_append_only(stored):
    with platform_scope():
        with pytest.raises(DatabaseError):
            execute("UPDATE device_change SET kind = 'import'")
        with pytest.raises(DatabaseError):
            execute("DELETE FROM device_change")


def test_revisions_are_append_only(stored):
    with platform_scope():
        with pytest.raises(DatabaseError):
            execute("UPDATE advisory_revision SET number = 2")
        with pytest.raises(DatabaseError):
            execute("DELETE FROM advisory_revision")


def test_scoped_managers_agree(stored, clients):
    from fmon.devices.models import Device
    from fmon.matching.models import Match

    a, _ = clients
    with scope(client_ids=[a.pk]):
        assert [d.name for d in Device.objects.all()] == ["alder-fw1"]
        assert Match.objects.count() == 1
    with scope():
        assert Device.objects.count() == 0
