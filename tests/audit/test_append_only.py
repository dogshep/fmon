import uuid

import psycopg
import pytest
from django.db import DatabaseError, connection, transaction

from fmon.audit.models import AuditEntry
from fmon.audit.record import CONSOLE, record
from fmon.scope import platform_scope, scope

CHANGES = [
    "UPDATE audit_entry SET outcome = 'success'",
    "DELETE FROM audit_entry",
    "TRUNCATE audit_entry",
]


@pytest.mark.django_db
@pytest.mark.parametrize("sql", CHANGES)
def test_application_role_cannot_change_entries(sql):
    record("auth.login", "success", actor=CONSOLE)
    with platform_scope(), pytest.raises(DatabaseError):
        with transaction.atomic(), connection.cursor() as cursor:
            cursor.execute(sql)


@pytest.mark.parametrize("sql", CHANGES)
def test_owner_cannot_change_entries(owner_connection, sql):
    with owner_connection() as owner:
        owner.execute(
            "INSERT INTO audit_entry (id, occurred_at, actor_type, actor_label, client_label,"
            " action, target_type, target_id, target_label, outcome, request_id, details)"
            " VALUES (%s, now(), 'system', '', '', 'request', '', '', '', 'success', '', '{}')",
            [uuid.uuid4()],
        )
        with pytest.raises(psycopg.DatabaseError, match="append-only"):
            owner.execute(sql)
        owner.rollback()


@pytest.mark.django_db
def test_insert_needs_no_scope_and_select_needs_one(clients):
    a, b = clients
    record("client.renamed", "success", actor=CONSOLE, client=a)
    record("client.renamed", "success", actor=CONSOLE, client=b)
    record("key.rotated", "success", actor=CONSOLE)

    def visible():
        with connection.cursor() as cursor:
            cursor.execute("SELECT client_label FROM audit_entry ORDER BY client_label")
            return [row[0] for row in cursor.fetchall()]

    assert visible() == []
    with scope(client_ids=[a.pk]):
        assert visible() == []
    with scope(client_ids=[a.pk], admin_client_ids=[a.pk]):
        assert visible() == ["Alder Dental"]
        assert AuditEntry.objects.count() == 1
    with platform_scope():
        assert visible() == ["", "Alder Dental", "Birch Logistics"]


@pytest.mark.django_db
def test_entry_copies_names_and_rejects_unknown_actions(users, clients):
    a, _ = clients
    user = users["engineer"]
    record("credential.created", "success", actor=user, client=a, target=("credential", "7", "fw"))
    with platform_scope():
        entry = AuditEntry.objects.get()
    assert (entry.actor_type, entry.actor_id, entry.actor_label) == ("user", user.pk, user.email)
    assert (entry.client_id, entry.client_label) == (a.pk, "Alder Dental")
    assert (entry.target_type, entry.target_id, entry.target_label) == ("credential", "7", "fw")
    with pytest.raises(ValueError):
        record("made.up", "success", actor=CONSOLE)
    with pytest.raises(ValueError):
        record("request", "maybe", actor=CONSOLE)
