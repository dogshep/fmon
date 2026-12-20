"""Clients: create, rename, archive, restore, remove. All data is invented."""

import pytest

from fmon.clients.models import Client, RoleAssignment
from fmon.credentials import services as credentials
from fmon.credentials.models import Credential
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol, entries

pytestmark = pytest.mark.django_db


@pytest.fixture
def browser_for(client):
    def sign_in(user):
        enrol(user)
        client.force_login(user)
        return client

    return sign_in


@pytest.fixture
def admin(users, browser_for):
    return browser_for(users["platform_admin"])


def stored(name):
    with platform_scope():
        return Client.objects.filter(name=name).first()


def status_of(client):
    with platform_scope():
        return Client.objects.get(pk=client.pk).status


def test_create(admin):
    response = admin.post("/clients/new", {"name": "  Cedar Bakery  "})
    created = stored("Cedar Bakery")
    assert response.status_code == 302 and response.url == f"/clients/{created.pk}"
    [entry] = entries("client.created")
    assert (entry.client_id, entry.target_label, entry.outcome) == (
        created.pk,
        "Cedar Bakery",
        "success",
    )


@pytest.mark.parametrize("name", ["", "   ", "x" * 151, "alder dental", "ALDER DENTAL "])
def test_name_rules(admin, name):
    response = admin.post("/clients/new", {"name": name})
    assert response.status_code == 200
    assert b'class="errorlist' in response.content or b'class="error"' in response.content
    with platform_scope():
        assert Client.objects.count() == 2
    assert entries("client.created") == []


def test_rename(users, clients, browser_for):
    a, _ = clients
    browser = browser_for(users["client_admin"])
    response = browser.post(f"/clients/{a.pk}/rename", {"name": "Alder Dental Group"})
    assert response.status_code == 302
    assert stored("Alder Dental Group").pk == a.pk
    [entry] = entries("client.renamed")
    assert entry.details == {"from": "Alder Dental", "to": "Alder Dental Group"}
    assert entry.client_id == a.pk


def test_rename_to_a_taken_name_is_refused(admin, clients):
    a, _ = clients
    response = admin.post(f"/clients/{a.pk}/rename", {"name": "birch logistics"})
    assert response.status_code == 200
    assert stored("Alder Dental") is not None
    assert entries("client.renamed") == []


def test_refused_rename_keeps_the_real_name_on_the_page_and_in_the_log(admin, clients):
    a, _ = clients
    response = admin.post(f"/clients/{a.pk}/rename", {"name": "birch logistics"})
    assert b"<h1>Rename Alder Dental</h1>" in response.content
    [request] = [e for e in entries("request") if e.target_label.endswith("/rename")]
    assert request.client_label == "Alder Dental"


def test_archive_hides_and_makes_read_only(users, clients, admin, browser_for):
    a, _ = clients
    assert admin.post(f"/clients/{a.pk}/archive").status_code == 302
    assert status_of(a) == "archived"
    assert [e.client_id for e in entries("client.archived")] == [a.pk]

    viewer = browser_for(users["viewer"])
    assert b"Alder Dental" not in viewer.get("/clients").content
    assert b"Alder Dental" in viewer.get("/clients?archived=1").content
    assert viewer.get(f"/clients/{a.pk}").status_code == 200

    owner = browser_for(users["client_admin"])
    assert owner.post(f"/clients/{a.pk}/rename", {"name": "Changed"}).status_code == 403
    assert stored("Alder Dental") is not None


def test_restore(admin, clients):
    a, _ = clients
    admin.post(f"/clients/{a.pk}/archive")
    assert admin.post(f"/clients/{a.pk}/restore").status_code == 302
    assert status_of(a) == "active"
    assert len(entries("client.restored")) == 1


def test_archive_and_restore_need_the_right_state(admin, clients):
    a, _ = clients
    assert admin.post(f"/clients/{a.pk}/restore").status_code == 200
    admin.post(f"/clients/{a.pk}/archive")
    assert admin.post(f"/clients/{a.pk}/archive").status_code == 200
    assert len(entries("client.archived")) == 1
    assert entries("client.restored") == []


def test_remove_only_from_archived_after_typing_the_name(admin, clients):
    a, _ = clients
    assert admin.post(f"/clients/{a.pk}/remove", {"confirm_name": "Alder Dental"}).status_code == (
        200
    )
    assert status_of(a) == "active"
    admin.post(f"/clients/{a.pk}/archive")
    assert admin.post(f"/clients/{a.pk}/remove", {"confirm_name": "alder"}).status_code == 200
    assert status_of(a) == "archived"
    response = admin.post(f"/clients/{a.pk}/remove", {"confirm_name": "Alder Dental"})
    assert response.status_code == 302 and response.url == "/clients"
    assert status_of(a) == "removed"


def test_remove_deletes_roles_and_keeps_the_row_and_its_history(admin, users, clients):
    a, _ = clients
    admin.post(f"/clients/{a.pk}/archive")
    admin.post(f"/clients/{a.pk}/remove", {"confirm_name": "Alder Dental"})
    with platform_scope():
        assert not RoleAssignment.objects.filter(client=a).exists()
        assert Client.objects.filter(pk=a.pk).exists()
    [entry] = entries("client.removed")
    assert (entry.client_id, entry.details) == (
        a.pk,
        {"role_assignments_deleted": 3, "credentials_deleted": 0},
    )
    assert len(entries("client.archived")) == 1
    # Gone for everyone, and the name can be used again.
    assert admin.get(f"/clients/{a.pk}").status_code == 404
    assert admin.post("/clients/new", {"name": "Alder Dental"}).status_code == 302


def test_remove_deletes_credentials_and_says_so_first(admin, users, clients):
    a, b = clients
    with platform_scope():
        for client in (a, b):
            credentials.add(
                users["platform_admin"],
                client,
                name=f"Token of {client.name}",
                type="api_token",
                secret="invented-token",
            )
    admin.post(f"/clients/{a.pk}/archive")
    assert b"Token of Alder Dental" in admin.get(f"/clients/{a.pk}/remove").content
    admin.post(f"/clients/{a.pk}/remove", {"confirm_name": "Alder Dental"})
    with platform_scope():
        assert [c.client_id for c in Credential.objects.all()] == [b.pk]
    assert [e.client_id for e in entries("credential.deleted")] == [a.pk]
    [entry] = entries("client.removed")
    assert entry.details["credentials_deleted"] == 1


@pytest.mark.parametrize("role", ["client_admin", "engineer", "viewer"])
def test_only_a_platform_administrator_manages_the_lifecycle(users, clients, browser_for, role):
    a, _ = clients
    browser = browser_for(users[role])
    assert browser.post("/clients/new", {"name": "Cedar Bakery"}).status_code == 403
    assert browser.post(f"/clients/{a.pk}/archive").status_code == 403
    assert browser.post(f"/clients/{a.pk}/remove", {"confirm_name": "x"}).status_code == 403
    assert stored("Cedar Bakery") is None
    assert status_of(a) == "active"
    assert len(entries("access.denied")) == 3


def test_viewer_cannot_rename_and_it_is_recorded(users, clients, browser_for):
    a, _ = clients
    browser = browser_for(users["viewer"])
    assert browser.post(f"/clients/{a.pk}/rename", {"name": "Changed"}).status_code == 403
    [denied] = entries("access.denied")
    assert denied.client_id == a.pk
    assert stored("Alder Dental") is not None


def test_list_and_search_show_only_permitted_clients(users, clients, browser_for):
    browser = browser_for(users["viewer"])
    page = browser.get("/clients").content
    assert b"Alder Dental" in page and b"Birch Logistics" not in page
    assert b"Birch" not in browser.get("/clients?q=birch").content
    admin = browser_for(users["platform_admin"])
    assert b"Birch Logistics" in admin.get("/clients?q=birch").content
    assert b"Alder Dental" not in admin.get("/clients?q=birch").content


def test_single_organisation_needs_no_extra_setup(users, clients, browser_for):
    """Story 2, scenario 3: one client is enough; nothing asks for more."""
    a, _ = clients
    browser = browser_for(users["engineer"])
    assert browser.get("/clients").status_code == 200
    assert browser.get(f"/clients/{a.pk}").status_code == 200


def test_archive_asks_first(admin, clients):
    a, _ = clients
    detail = admin.get(f"/clients/{a.pk}").content.decode()
    assert f'href="/clients/{a.pk}/archive"' in detail
    page = admin.get(f"/clients/{a.pk}/archive")
    assert page.status_code == 200 and b"Archive client" in page.content
    assert status_of(a) == "active" and entries("client.archived") == []
    assert admin.post(f"/clients/{a.pk}/archive").status_code == 302
    assert status_of(a) == "archived"
    assert admin.get(f"/clients/{a.pk}/archive").url == f"/clients/{a.pk}"
