"""Client lifecycle. Views and any later entry point call these (FR-016).

Every function checks the permission first, then changes, then records, all in the
caller's transaction, so a change without its audit entry is never committed.
"""

import uuid

from django.db import IntegrityError, transaction

from fmon import scope
from fmon.audit.record import record
from fmon.credentials import services as credentials

from . import permissions
from .models import ACTIVE, ARCHIVED, REMOVED, Client, RoleAssignment
from .permissions import (
    CLIENT_ARCHIVE,
    CLIENT_CREATE,
    CLIENT_REMOVE,
    CLIENT_RENAME,
    CLIENT_VIEW,
)

NAME_LENGTH = 150


class ClientError(Exception):
    """A request that is allowed but cannot be done as asked. Shown to the user."""


def _clean_name(name):
    name = " ".join((name or "").split())
    if not name or len(name) > NAME_LENGTH:
        raise ClientError(f"The name must be 1 to {NAME_LENGTH} characters.")
    return name


def _save_name(client, name, fields):
    """Save, turning the unique-name constraint into a message.

    On failure the name in memory goes back, so the page and the request's audit entry
    keep showing the client's real name, not the one that was refused.
    """
    old = client.name
    try:
        with transaction.atomic():
            client.name = name
            client.save(**fields)
    except IntegrityError:
        client.name = old
        raise ClientError("Another client already has that name.") from None


def visible(user, *, query="", archived=False):
    """Clients this user may see, active ones unless archived ones are asked for."""
    clients = Client.objects.exclude(status=REMOVED)
    clients = clients.filter(status=ARCHIVED if archived else ACTIVE)
    if query:
        clients = clients.filter(name__icontains=query.strip()[:NAME_LENGTH])
    return list(clients.order_by("name"))


def get(user, client_id, action=CLIENT_VIEW):
    """The client, if the user may do this action on it.

    A client the user cannot see and one that does not exist give the same answer.
    """
    try:
        client_id = uuid.UUID(str(client_id))
    except ValueError:
        permissions.not_found()
    client = Client.objects.filter(pk=client_id).first()
    if client is None:
        permissions.not_found()
    permissions.check(user, action, client)
    return client


def create(user, name):
    permissions.check(user, CLIENT_CREATE)
    client = Client(status=ACTIVE)
    _save_name(client, _clean_name(name), {"force_insert": True})
    record("client.created", "success", actor=user, client=client, target=client)
    return client


def rename(user, client, name):
    permissions.check(user, CLIENT_RENAME, client)
    old, new = client.name, _clean_name(name)
    if new == old:
        return client
    _save_name(client, new, {"update_fields": ["name"]})
    details = {"from": old, "to": new}
    record("client.renamed", "success", actor=user, client=client, target=client, details=details)
    return client


def _move(user, client, action, source, destination, event):
    permissions.check(user, action, client)
    if client.status != source:
        raise ClientError(f"Only an {source} client can be {event.split('.')[1]}.")
    client.status = destination
    client.save(update_fields=["status"])
    record(event, "success", actor=user, client=client, target=client)
    return client


def archive(user, client):
    return _move(user, client, CLIENT_ARCHIVE, ACTIVE, ARCHIVED, "client.archived")


def restore(user, client):
    return _move(user, client, CLIENT_ARCHIVE, ARCHIVED, ACTIVE, "client.restored")


def remove(user, client, confirm_name):
    """Archived clients only, after typing the name. The row and its history stay."""
    permissions.check(user, CLIENT_REMOVE, client)
    if client.status != ARCHIVED:
        raise ClientError("Archive the client before removing it.")
    if (confirm_name or "").strip() != client.name:
        raise ClientError("Type the client's name exactly to confirm.")
    credentials_deleted = credentials.delete_all(user, client)
    deleted, _ = RoleAssignment.objects.filter(client=client).delete()
    client.status = REMOVED
    client.save(update_fields=["status"])
    details = {
        "role_assignments_deleted": deleted,
        "credentials_deleted": credentials_deleted,
    }
    record("client.removed", "success", actor=user, client=client, target=client, details=details)


def assignments(user, client):
    """Who has which role on this client, for its administrators only."""
    value = scope.current()
    if not (value.platform or client.pk in value.admin_client_ids):
        return []
    return list(
        RoleAssignment.objects.filter(client=client)
        .select_related("user")
        .order_by("user__display_name", "user__email")
    )
