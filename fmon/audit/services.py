"""Searching the audit log. Views and any later entry point call these (FR-016).

The caller's scope limits what is found: an administrator of some clients is given
only entries of those clients, whatever the filters say.
"""

import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from django.db.models import Q

from fmon import scope
from fmon.accounts import services as accounts
from fmon.accounts.models import User
from fmon.clients import permissions
from fmon.clients.models import Client

from .models import AuditEntry
from .record import ACTIONS

PAGE_SIZE = 50
FILTERS = ("user", "client", "action", "since", "until")


class AuditError(Exception):
    """A filter that cannot be read. Shown to the user."""


@dataclass(frozen=True)
class Filters:
    """What was asked for, as text in `given` and ready to query in the rest."""

    given: dict = field(default_factory=dict)
    user: str = ""
    client: str = ""
    action: str = ""
    # From `since` up to, not including, `until`.
    since: datetime | None = None
    until: datetime | None = None


@dataclass(frozen=True)
class Page:
    entries: list
    # The cursor of the next older page, or "" on the last one.
    older: str = ""


def require_auditor(user):
    """Platform administrators, and Client Administrators of at least one client."""
    if not (user.is_platform_admin or scope.current().admin_client_ids):
        permissions.refuse()


def _time(text):
    """A UTC time as typed, and the length of the period it names."""
    try:
        value = datetime.fromisoformat(text)
        value = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    except (ValueError, OverflowError):
        raise AuditError("Give times as YYYY-MM-DD or YYYY-MM-DD HH:MM, in UTC.") from None
    if len(text) == 10:
        return value, timedelta(days=1)
    return value, timedelta(minutes=1) if len(text) == 16 else timedelta(seconds=1)


def parse_filters(data):
    given = {}
    for name in FILTERS:
        value = data.get(name, "").replace("\x00", "").strip()[:254]
        if value:
            given[name] = value
    action = given.get("action", "")
    if action and action not in ACTIONS:
        raise AuditError("Choose an action from the list.")
    since = until = None
    if "since" in given:
        since, _ = _time(given["since"])
    if "until" in given:
        start, length = _time(given["until"])
        try:
            until = start + length
        except OverflowError:
            until = None
    if since and until and since >= until:
        raise AuditError("The From time must be before the To time.")
    return Filters(
        given=given,
        user=given.get("user", ""),
        client=given.get("client", ""),
        action=action,
        since=since,
        until=until,
    )


def matching(filters):
    """The entries in scope that pass the filters, newest first."""
    entries = AuditEntry.objects.all()
    if filters.user:
        # Accounts are never deleted, so an email with an account is found by its ID,
        # which is indexed. Anything else is the label itself, such as "console".
        email = User.clean_email(filters.user)
        account = User.objects.filter(email=email).values_list("pk", flat=True).first()
        entries = entries.filter(actor_id=account) if account else entries.filter(actor_label=email)
    if filters.client:
        try:
            entries = entries.filter(client_id=uuid.UUID(filters.client))
        except ValueError:
            entries = entries.none()
    if filters.action:
        entries = entries.filter(action=filters.action)
    if filters.since:
        entries = entries.filter(occurred_at__gte=filters.since)
    if filters.until:
        entries = entries.filter(occurred_at__lt=filters.until)
    return entries.order_by("-occurred_at", "-id")


def _cursor(entry):
    return f"{entry.occurred_at.isoformat()}_{entry.id}"


def _older_than(entries, cursor):
    try:
        when, entry_id = cursor.rsplit("_", 1)
        when, entry_id = datetime.fromisoformat(when), uuid.UUID(entry_id)
        if when.tzinfo is None:
            raise ValueError
    except ValueError:
        raise AuditError("That page does not exist.") from None
    # The first condition lets the time index be used; the second settles equal times.
    return entries.filter(occurred_at__lte=when).filter(
        Q(occurred_at__lt=when) | Q(id__lt=entry_id)
    )


def search(user, filters, *, before=""):
    """One page. Nothing is counted: one more row than shown says whether there is more."""
    require_auditor(user)
    entries = matching(filters)
    if before:
        entries = _older_than(entries, before)
    found = list(entries[: PAGE_SIZE + 1])
    if len(found) <= PAGE_SIZE:
        return Page(found)
    return Page(found[:PAGE_SIZE], _cursor(found[PAGE_SIZE - 1]))


def client_choices(user):
    """Clients the user may read the log of, removed ones included: history is kept."""
    clients = Client.objects.all()
    if not user.is_platform_admin:
        clients = clients.filter(pk__in=scope.current().admin_client_ids)
    return list(clients.order_by("name", "status"))


def people_choices(user):
    return accounts.visible_users(user)
