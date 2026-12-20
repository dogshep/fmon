"""Every cell of the permission table in data-model.md."""

import pytest
from django.core.exceptions import PermissionDenied
from django.http import Http404

from fmon.clients import permissions as p
from fmon.clients.models import Client, RoleAssignment
from fmon.scope import platform_scope

pytestmark = pytest.mark.django_db

ALL_ROLES = {"platform_admin", "client_admin", "engineer", "viewer"}
TABLE = {
    p.CLIENT_VIEW: ALL_ROLES,
    p.CREDENTIAL_VIEW: ALL_ROLES,
    p.CREDENTIAL_MANAGE: {"platform_admin", "client_admin", "engineer"},
    p.CLIENT_RENAME: {"platform_admin", "client_admin"},
    p.ROLES_MANAGE: {"platform_admin", "client_admin"},
    p.AUDIT_VIEW: {"platform_admin", "client_admin"},
    p.CLIENT_CREATE: {"platform_admin"},
    p.CLIENT_ARCHIVE: {"platform_admin"},
    p.CLIENT_REMOVE: {"platform_admin"},
    p.DEVICE_VIEW: ALL_ROLES,
    p.MATCH_VIEW: ALL_ROLES,
    p.DEVICE_MANAGE: {"platform_admin", "client_admin", "engineer"},
    p.MATCH_MARK: {"platform_admin", "client_admin", "engineer"},
    p.FEEDS_MANAGE: {"platform_admin"},
}
WRITES = {p.CREDENTIAL_MANAGE, p.CLIENT_RENAME, p.ROLES_MANAGE, p.DEVICE_MANAGE, p.MATCH_MARK}
PLATFORM_WIDE = {p.CLIENT_CREATE, p.FEEDS_MANAGE}


def outcome(user, action, client):
    try:
        p.check(user, action, client)
    except Http404:
        return "not found"
    except PermissionDenied:
        return "refused"
    return "allowed"


@pytest.mark.parametrize("role", sorted(ALL_ROLES | {"unassigned"}))
@pytest.mark.parametrize("action", sorted(TABLE))
def test_permission_table(users, clients, role, action):
    a, b = clients
    user = users[role]
    if action in PLATFORM_WIDE:
        expected = "allowed" if role == "platform_admin" else "refused"
        assert outcome(user, action, None) == expected
        return
    if role in TABLE[action]:
        assert outcome(user, action, a) == "allowed"
    elif role == "unassigned":
        assert outcome(user, action, a) == "not found"
    else:
        assert outcome(user, action, a) == "refused"
    # Another client does not exist for anyone but the platform administrator.
    assert outcome(user, action, b) == ("allowed" if role == "platform_admin" else "not found")


def test_different_roles_on_different_clients(users, clients):
    a, b = clients
    with platform_scope():
        RoleAssignment.objects.create(user=users["viewer"], client=b, role="engineer")
    assert outcome(users["viewer"], p.CREDENTIAL_MANAGE, a) == "refused"
    assert outcome(users["viewer"], p.CREDENTIAL_MANAGE, b) == "allowed"


def test_roles_are_read_on_every_check(users, clients):
    a, _ = clients
    assert outcome(users["engineer"], p.CLIENT_VIEW, a) == "allowed"
    with platform_scope():
        RoleAssignment.objects.filter(user=users["engineer"]).delete()
    assert outcome(users["engineer"], p.CLIENT_VIEW, a) == "not found"


@pytest.mark.parametrize("role", ["platform_admin", "client_admin"])
def test_archived_clients_are_read_only(users, clients, role):
    a, _ = clients
    with platform_scope():
        Client.objects.filter(pk=a.pk).update(status="archived")
    a.status = "archived"
    assert outcome(users[role], p.CLIENT_VIEW, a) == "allowed"
    for action in WRITES:
        assert outcome(users[role], action, a) == "refused"
    for action in (p.DEVICE_VIEW, p.MATCH_VIEW):
        assert outcome(users[role], action, a) == "allowed"


def test_the_permission_table_matches_the_code():
    assert p.TABLE == TABLE
    assert p.WRITES == WRITES


def test_removed_clients_do_not_exist(users, clients):
    a, _ = clients
    a.status = "removed"
    assert outcome(users["platform_admin"], p.CLIENT_VIEW, a) == "not found"


def test_unknown_actions_and_disabled_users_are_denied(users, clients):
    a, _ = clients
    assert outcome(users["platform_admin"], "client.explode", a) == "refused"
    users["engineer"].is_active = False
    assert outcome(users["engineer"], p.CLIENT_VIEW, a) == "not found"
    assert outcome(users["platform_admin"], p.CLIENT_VIEW, None) == "refused"
