"""The permission table of data-model.md. Anything not listed is denied."""

from django.core.exceptions import PermissionDenied
from django.http import Http404

from fmon import context
from fmon.scope import scope

from .models import ARCHIVED, CLIENT_ADMIN, ENGINEER, REMOVED, VIEWER, RoleAssignment

CLIENT_VIEW = "client.view"
CREDENTIAL_VIEW = "credential.view"
CREDENTIAL_MANAGE = "credential.manage"
CLIENT_RENAME = "client.rename"
ROLES_MANAGE = "roles.manage"
AUDIT_VIEW = "audit.view"
CLIENT_CREATE = "client.create"
CLIENT_ARCHIVE = "client.archive"
CLIENT_REMOVE = "client.remove"
DEVICE_VIEW = "device.view"
MATCH_VIEW = "match.view"
DEVICE_MANAGE = "device.manage"
MATCH_MARK = "match.mark"
FEEDS_MANAGE = "feeds.manage"

PLATFORM_ADMIN = "platform_admin"

_EVERYONE = {PLATFORM_ADMIN, CLIENT_ADMIN, ENGINEER, VIEWER}
_ADMINS = {PLATFORM_ADMIN, CLIENT_ADMIN}

TABLE = {
    CLIENT_VIEW: _EVERYONE,
    CREDENTIAL_VIEW: _EVERYONE,
    CREDENTIAL_MANAGE: {PLATFORM_ADMIN, CLIENT_ADMIN, ENGINEER},
    CLIENT_RENAME: _ADMINS,
    ROLES_MANAGE: _ADMINS,
    AUDIT_VIEW: _ADMINS,
    CLIENT_CREATE: {PLATFORM_ADMIN},
    CLIENT_ARCHIVE: {PLATFORM_ADMIN},
    CLIENT_REMOVE: {PLATFORM_ADMIN},
    DEVICE_VIEW: _EVERYONE,
    MATCH_VIEW: _EVERYONE,
    DEVICE_MANAGE: {PLATFORM_ADMIN, CLIENT_ADMIN, ENGINEER},
    MATCH_MARK: {PLATFORM_ADMIN, CLIENT_ADMIN, ENGINEER},
    FEEDS_MANAGE: {PLATFORM_ADMIN},
}
# Refused on an archived client, which is read-only.
WRITES = {CREDENTIAL_MANAGE, CLIENT_RENAME, ROLES_MANAGE, DEVICE_MANAGE, MATCH_MARK}
# Platform-wide: not about one client.
PLATFORM_ACTIONS = {CLIENT_CREATE, FEEDS_MANAGE}


class NotFound(Http404):
    """No access to the client: answered as if it did not exist."""


class Refused(PermissionDenied):
    """Access to the client, but not to this action."""


def _deny(error, client=None):
    request = context.current()
    request.refused = True
    request.client = client
    raise error()


def not_found():
    """No such record, or one the user may not know exists: the same answer."""
    _deny(NotFound)


def refuse(client=None):
    _deny(Refused, client)


def _role(user, client):
    if user.is_platform_admin:
        return PLATFORM_ADMIN
    with scope(user_id=user.pk):
        return (
            RoleAssignment.objects.filter(user_id=user.pk, client_id=client.pk)
            .values_list("role", flat=True)
            .first()
        )


def _decide(user, action, client):
    """None if allowed, otherwise the error to raise. Changes nothing."""
    signed_in = user is not None and user.is_authenticated and user.is_active
    if action in PLATFORM_ACTIONS:
        return None if signed_in and user.is_platform_admin else Refused
    if client is None:
        return Refused
    role = _role(user, client) if signed_in else None
    if role is None or client.status == REMOVED:
        return NotFound
    if role not in TABLE.get(action, ()) or (client.status == ARCHIVED and action in WRITES):
        return Refused
    return None


def allows(user, action, client=None):
    """For showing or hiding links. The services still call check()."""
    return _decide(user, action, client) is None


def check(user, action, client=None):
    """Return if the user may do this now; otherwise raise NotFound or Refused."""
    error = _decide(user, action, client)
    if error is NotFound:
        _deny(NotFound)
    if error is Refused:
        _deny(Refused, client)
    if client is not None:
        context.current().client = client
