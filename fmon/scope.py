"""Which clients the current code may see.

The scope is given to PostgreSQL with transaction-local settings, which the row-level
security policies read, and is kept here for the client-scoped managers. With no
scope, neither returns anything.
"""

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass

from django.db import connection, models, transaction


@dataclass(frozen=True)
class Scope:
    user_id: object = None
    client_ids: frozenset = frozenset()
    admin_client_ids: frozenset = frozenset()
    platform: bool = False


_NOTHING = Scope()
_current = ContextVar("fmon_scope", default=_NOTHING)


def current():
    return _current.get()


def _apply(value):
    settings = {
        "fmon.user_id": str(value.user_id or ""),
        "fmon.client_ids": ",".join(str(i) for i in value.client_ids),
        "fmon.admin_client_ids": ",".join(str(i) for i in value.admin_client_ids),
        "fmon.platform_admin": "1" if value.platform else "",
    }
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT " + ", ".join("set_config(%s, %s, true)" for _ in settings),
            [part for item in settings.items() for part in item],
        )


@contextmanager
def scope(user_id=None, client_ids=(), admin_client_ids=(), platform=False):
    value = Scope(user_id, frozenset(client_ids), frozenset(admin_client_ids), platform)
    with transaction.atomic():
        previous = current()
        _apply(value)
        token = _current.set(value)
        try:
            yield value
            # After an error the rollback restores the settings itself.
            if not connection.needs_rollback:
                _apply(previous)
        finally:
            _current.reset(token)


def platform_scope():
    """Everything. For platform administrators and server console commands."""
    return scope(platform=True)


@contextmanager
def for_user(user):
    """The scope of a signed-in user, from their role assignments as they are now."""
    from fmon.clients.models import CLIENT_ADMIN, RoleAssignment

    with scope(user_id=user.pk):
        roles = list(
            RoleAssignment.objects.filter(user_id=user.pk).values_list("client_id", "role")
        )
    with scope(
        user_id=user.pk,
        client_ids=[client_id for client_id, _ in roles],
        admin_client_ids=[client_id for client_id, role in roles if role == CLIENT_ADMIN],
        platform=user.is_platform_admin,
    ) as value:
        yield value


class ScopedManager(models.Manager):
    """A second layer above row-level security: nothing is returned without a scope."""

    def scope_filter(self, value):
        raise NotImplementedError

    def get_queryset(self):
        queryset = super().get_queryset()
        value = current()
        return queryset if value.platform else queryset.filter(self.scope_filter(value))
