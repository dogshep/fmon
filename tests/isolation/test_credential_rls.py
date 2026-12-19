"""Row-level security on credentials with every application check bypassed: raw SQL only."""

import uuid

import pytest
from django.db import DatabaseError, connection, transaction

from fmon.credentials import services
from fmon.credentials.models import API_TOKEN, Credential
from fmon.crypto.cipher import DecryptError, Encrypted, decrypt
from fmon.scope import platform_scope, scope

pytestmark = pytest.mark.django_db

INSERT = (
    "INSERT INTO credential (id, client_id, name, type, username, ciphertext, nonce, key_id,"
    " created_at) VALUES (%s, %s, %s, 'api_token', '', ''::bytea, ''::bytea, 'x', now())"
)


def execute(sql, params=()):
    with transaction.atomic(), connection.cursor() as cursor:
        cursor.execute(sql, params)
        return cursor.rowcount


def names():
    with connection.cursor() as cursor:
        cursor.execute("SELECT name FROM credential ORDER BY name")
        return [row[0] for row in cursor.fetchall()]


@pytest.fixture
def stored(users, clients):
    a, b = clients
    with platform_scope():
        return tuple(
            services.add(
                users["platform_admin"],
                client,
                name=f"{client.name} token",
                type=API_TOKEN,
                secret=f"invented-token-{client.name}",
            )
            for client in (a, b)
        )


def test_no_scope_sees_and_changes_nothing(stored):
    assert names() == []
    assert execute("UPDATE credential SET name = 'taken'") == 0
    assert execute("DELETE FROM credential") == 0
    with pytest.raises(DatabaseError):
        execute(INSERT, [uuid.uuid4(), stored[0].client_id, "new"])


def test_a_scope_reaches_only_its_own_client(stored, clients):
    a, b = clients
    with scope(client_ids=[a.pk]):
        assert names() == ["Alder Dental token"]
        assert execute("UPDATE credential SET name = name || ' x'") == 1
        with pytest.raises(DatabaseError):
            execute(INSERT, [uuid.uuid4(), b.pk, "planted"])
        assert execute("DELETE FROM credential") == 1
    with platform_scope():
        assert names() == ["Birch Logistics token"]


def test_a_copied_ciphertext_does_not_decrypt(stored):
    mine, theirs = stored

    def opened(row, *, client_id, record_id):
        value = Encrypted(bytes(row.ciphertext), bytes(row.nonce), row.key_id)
        return decrypt(value, client_id=client_id, record_id=record_id)

    own = {"client_id": mine.client_id, "record_id": services.record_id(mine)}
    assert opened(mine, **own) == b"invented-token-Alder Dental"
    # Moved to another client's record, or to another record of the same client.
    with pytest.raises(DecryptError):
        opened(mine, client_id=theirs.client_id, record_id=services.record_id(theirs))
    with pytest.raises(DecryptError):
        opened(mine, client_id=mine.client_id, record_id=services.record_id(Credential()))
    with pytest.raises(DecryptError):
        opened(mine, client_id=theirs.client_id, record_id=services.record_id(mine))
