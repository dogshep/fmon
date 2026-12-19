"""Row-level security with every application check bypassed: raw SQL only."""

import uuid

import pytest
from django.db import DatabaseError, connection, transaction

from fmon.clients.models import Client
from fmon.scope import platform_scope, scope


def names():
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM client ORDER BY name")
        return [row[0] for row in cursor.fetchall()]


def assignment_clients():
    with connection.cursor() as cursor:
        cursor.execute("SELECT DISTINCT client_id FROM role_assignment")
        return {row[0] for row in cursor.fetchall()}


def execute(sql, params):
    with transaction.atomic(), connection.cursor() as cursor:
        cursor.execute(sql, params)
        return cursor.rowcount


INSERT_ROLE = "INSERT INTO role_assignment (id, user_id, client_id, role) VALUES (%s, %s, %s, %s)"
INSERT_CLIENT = "INSERT INTO client (id, name, status, created_at) VALUES (%s, %s, 'active', now())"


@pytest.mark.django_db
def test_nothing_without_a_scope(users):
    assert names() == []
    assert assignment_clients() == set()


@pytest.mark.django_db
def test_only_permitted_rows(users, clients):
    a, b = clients
    with scope(client_ids=[a.pk]):
        assert names() == ["Alder Dental"]
        assert assignment_clients() == {a.pk}
    with platform_scope():
        assert names() == ["Alder Dental", "Birch Logistics"]
    assert names() == []


@pytest.mark.django_db
def test_own_assignments_are_readable_to_build_the_scope(users, clients):
    a, _ = clients
    with scope(user_id=users["viewer"].pk):
        assert assignment_clients() == {a.pk}
        assert names() == []


@pytest.mark.django_db
def test_writes_for_other_clients_are_rejected(users, clients):
    a, b = clients
    user = users["unassigned"]
    with scope(client_ids=[a.pk], admin_client_ids=[a.pk]):
        with pytest.raises(DatabaseError):
            execute(INSERT_ROLE, [uuid.uuid4(), user.pk, b.pk, "viewer"])
        with pytest.raises(DatabaseError):
            execute(INSERT_CLIENT, [uuid.uuid4(), "Cedar Bakery"])
        assert execute("UPDATE client SET name = 'x' WHERE id = %s", [b.pk]) == 0
        assert execute("DELETE FROM client WHERE id = %s", [b.pk]) == 0
        assert (
            execute("UPDATE role_assignment SET role = 'viewer' WHERE client_id = %s", [b.pk]) == 0
        )
    # Membership alone does not allow changing role assignments.
    with scope(user_id=users["viewer"].pk, client_ids=[a.pk]):
        with pytest.raises(DatabaseError):
            execute(INSERT_ROLE, [uuid.uuid4(), user.pk, a.pk, "viewer"])
        assert execute("DELETE FROM role_assignment WHERE client_id = %s", [a.pk]) == 0


def test_scope_ends_with_the_transaction(real_db):
    with platform_scope():
        Client.objects.create(name="Alder Dental")
    with transaction.atomic():
        with connection.cursor() as cursor:
            cursor.execute("SELECT set_config('fmon.platform_admin', '1', true)")
        assert names() == ["Alder Dental"]
    assert names() == []
