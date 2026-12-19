"""Credentials: add, replace, delete. All data is invented."""

import pytest
from django.db import DatabaseError, transaction

from fmon.credentials import services
from fmon.credentials.models import Credential
from fmon.crypto.cipher import Encrypted, decrypt
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol, entries

from .helpers import SECRET, form, stored, url

pytestmark = pytest.mark.django_db

WRITERS = ["platform_admin", "client_admin", "engineer"]


@pytest.fixture
def browser_for(client):
    def sign_in(user):
        enrol(user)
        client.force_login(user)
        return client

    return sign_in


@pytest.fixture
def a(clients):
    return clients[0]


@pytest.fixture
def engineer(users, browser_for):
    return browser_for(users["engineer"])


def plaintext(credential):
    value = Encrypted(bytes(credential.ciphertext), bytes(credential.nonce), credential.key_id)
    return decrypt(
        value, client_id=credential.client_id, record_id=services.record_id(credential)
    ).decode()


def add(browser, client, **changes):
    response = browser.post(url(client, "new"), form(**changes))
    assert response.status_code == 302, response.content.decode()
    return next(c for c in stored(client) if c.name == changes.get("name", "Edge firewall"))


@pytest.mark.parametrize("role", WRITERS)
def test_add_replace_delete(users, a, browser_for, role):
    browser = browser_for(users[role])
    credential = add(browser, a)
    assert plaintext(credential) == SECRET
    assert (credential.type, credential.username, credential.replaced_at) == (
        "username_password",
        "fmon-reader",
        None,
    )

    replaced = browser.post(
        url(a, credential.pk, "replace"),
        {"username": "fmon-auditor", "secret": "invented-second-secret"},
    )
    assert replaced.status_code == 302
    [after] = stored(a)
    assert after.pk == credential.pk
    assert plaintext(after) == "invented-second-secret"
    assert after.username == "fmon-auditor" and after.replaced_at is not None
    assert bytes(after.ciphertext) != bytes(credential.ciphertext)
    assert bytes(after.nonce) != bytes(credential.nonce)

    assert browser.post(url(a, credential.pk, "delete")).status_code == 302
    assert stored(a) == []

    for action in ("created", "replaced", "deleted"):
        [entry] = entries(f"credential.{action}")
        assert (entry.client_id, entry.target_label, entry.outcome) == (
            a.pk,
            "Edge firewall",
            "success",
        )
        assert "invented-" not in repr(entry.__dict__)


def test_a_viewer_sees_details_and_changes_nothing(users, a, browser_for):
    credential = add(browser_for(users["engineer"]), a)
    viewer = browser_for(users["viewer"])
    page = viewer.get(url(a)).content.decode()
    assert "Edge firewall" in page and "fmon-reader" in page and SECRET not in page
    assert "/replace" not in page and "/delete" not in page and "/new" not in page
    assert viewer.post(url(a, "new"), form(name="Other")).status_code == 403
    assert viewer.post(url(a, credential.pk, "replace"), form()).status_code == 403
    assert viewer.post(url(a, credential.pk, "delete")).status_code == 403
    assert [c.name for c in stored(a)] == ["Edge firewall"]
    assert len(entries("access.denied")) == 3


def test_an_archived_client_is_read_only(users, a, browser_for):
    credential = add(browser_for(users["engineer"]), a)
    admin = browser_for(users["platform_admin"])
    admin.post(f"/clients/{a.pk}/archive")
    assert admin.get(url(a)).status_code == 200
    assert admin.post(url(a, "new"), form(name="Other")).status_code == 403
    assert admin.post(url(a, credential.pk, "replace"), form()).status_code == 403
    assert admin.post(url(a, credential.pk, "delete")).status_code == 403
    assert len(stored(a)) == 1


def test_name_is_unique_within_the_client_only(users, clients, browser_for):
    a, b = clients
    admin = browser_for(users["platform_admin"])
    add(admin, a)
    response = admin.post(url(a, "new"), form(name=" edge  FIREWALL "))
    assert response.status_code == 200 and b"already" in response.content
    assert len(stored(a)) == 1
    add(admin, b)


@pytest.mark.parametrize(
    "changes",
    [
        {"name": "  "},
        {"name": "x" * 151},
        {"type": "ssh_key"},
        {"type": ""},
        {"username": ""},
        {"username": "x" * 151},
        {"type": "api_token", "username": "fmon-reader"},
        {"secret": ""},
        {"secret": "x" * 4097},
    ],
)
def test_bad_input_is_refused(engineer, a, changes):
    response = engineer.post(url(a, "new"), form(**changes))
    assert response.status_code == 200 and b'class="error"' in response.content
    assert stored(a) == []
    assert entries("credential.created") == []


def test_an_api_token_has_no_username_and_keeps_its_spaces(engineer, a):
    credential = add(engineer, a, type="api_token", username="", secret="  spaced token  ")
    assert credential.username == ""
    assert plaintext(credential) == "  spaced token  "
    engineer.post(url(a, credential.pk, "replace"), {"secret": ""})
    assert plaintext(stored(a)[0]) == "  spaced token  "


def test_the_client_cannot_change(engineer, clients):
    a, b = clients
    credential = add(engineer, a)
    with platform_scope():
        credential.client = b
        with pytest.raises(DatabaseError), transaction.atomic():
            credential.save()
        with pytest.raises(DatabaseError), transaction.atomic():
            Credential.objects.filter(pk=credential.pk).update(client=b)
    assert [c.pk for c in stored(a)] == [credential.pk]


def test_another_clients_credential_is_not_found(users, clients, browser_for):
    a, b = clients
    admin = browser_for(users["platform_admin"])
    other = add(admin, b)
    for action in ("replace", "delete"):
        # The administrator can see both clients, but the ID is not under this one.
        assert admin.post(url(a, other.pk, action), form()).status_code == 404
    assert plaintext(stored(b)[0]) == SECRET


@pytest.mark.parametrize("action", ["new", "replace", "delete"])
def test_a_failed_audit_write_rolls_the_change_back(engineer, a, monkeypatch, action):
    credential = add(engineer, a)

    def fail(*args, **kwargs):
        raise DatabaseError("invented failure")

    monkeypatch.setattr(services, "record", fail)
    path = url(a, "new") if action == "new" else url(a, credential.pk, action)
    engineer.raise_request_exception = False
    response = engineer.post(path, form(name="Other", secret="invented-other-secret"))
    assert response.status_code >= 500
    [after] = stored(a)
    assert bytes(after.ciphertext) == bytes(credential.ciphertext)
