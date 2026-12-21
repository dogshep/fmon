"""Marks: a person's record that a match is mitigated or risk accepted (user story 4, FR-020).

A mark is made for one advisory revision and one device version. A changed version, or a new
revision that changes the advisory's ranges, clears it (actor ``system``). A passed review date
does not clear it: the match counts as open again and the old mark stays beside it. Marks are
never deleted; clearing fills ``cleared_at``, ``cleared_by`` and ``cleared_reason``.
"""

import uuid
from datetime import date

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from fmon.audit.record import SYSTEM, record
from fmon.clients import permissions
from fmon.clients.permissions import MATCH_MARK, MATCH_VIEW

from . import models as m

MARKABLE = (m.AFFECTED, m.CONDITIONAL, m.OLDER_BRANCH)
KINDS = dict(m.MARK_KINDS)
REASON_LIMIT = 2000
VERSION_CHANGED = "version_changed"
RANGES_CHANGED = "ranges_changed"
BY_PERSON = "by_person"


class MarkError(ValueError):
    """Values that cannot make a mark; the message is shown on the form."""


def in_force(mark, today=None):
    """Not cleared and its review date, if any, not passed."""
    today = today or timezone.localdate()
    return mark.cleared_at is None and (mark.review_on is None or mark.review_on >= today)


def in_force_pairs(today=None):
    """(device, advisory) pairs in the caller's scope with a mark in force."""
    today = today or timezone.localdate()
    found = m.Mark.objects.filter(cleared_at=None).filter(
        Q(review_on=None) | Q(review_on__gte=today)
    )
    return set(found.values_list("device_id", "advisory_id"))


def latest(device):
    """The newest mark of each advisory on the device, by advisory ID."""
    found = {}
    rows = m.Mark.objects.filter(device=device).select_related("created_by", "cleared_by")
    for mark in rows.order_by("created_at"):
        found[mark.advisory_id] = mark
    return found


def state(mark, today=None):
    """What a mark means now: ``in_force``, ``review_passed`` or ``cleared``."""
    if mark.cleared_at is not None:
        return "cleared"
    return "in_force" if in_force(mark, today) else "review_passed"


def get_match(user, match_id, action=MATCH_VIEW):
    """A match the user may see; one they cannot see and one that does not exist look alike."""
    try:
        match_id = uuid.UUID(str(match_id))
    except ValueError:
        permissions.not_found()
    match = (
        m.Match.objects.select_related("client", "device", "advisory", "advisory_revision")
        .filter(pk=match_id)
        .first()
    )
    if match is None:
        permissions.not_found()
    permissions.check(user, action, match.client)
    return match


def _label(match):
    return f"{match.device.name} {match.advisory.source_id}"


def _review_on(value):
    if value in (None, ""):
        return None
    if isinstance(value, date):
        found = value
    else:
        try:
            found = date.fromisoformat(str(value).strip())
        except ValueError:
            raise MarkError("The review date must be a date such as 2027-03-31.") from None
    if found < timezone.localdate():
        raise MarkError("The review date must be today or later.")
    return found


def clean(kind, reason, review_on):
    if kind not in KINDS:
        raise MarkError("Choose a kind: mitigated or risk accepted.")
    reason = (reason or "").strip()
    if not reason:
        raise MarkError("Give a reason.")
    if len(reason) > REASON_LIMIT:
        raise MarkError(f"The reason must be at most {REASON_LIMIT:,} characters.")
    return kind, reason, _review_on(review_on)


def _clear(mark, reason, *, by=None, actor=SYSTEM, label=None):
    mark.cleared_at = timezone.now()
    mark.cleared_by = by
    mark.cleared_reason = reason
    mark.save(update_fields=["cleared_at", "cleared_by", "cleared_reason"])
    record(
        "match.mark_cleared",
        "success",
        actor=actor,
        client=mark.client,
        target=("mark", mark.pk, label or f"{mark.device.name} {mark.advisory.source_id}"),
        details={"reason": reason, "kind": mark.kind},
    )


@transaction.atomic
def mark(user, match, kind, reason, review_on=None):
    """Mark a match; an earlier uncleared mark on it is cleared by this person first."""
    permissions.check(user, MATCH_MARK, match.client)
    if match.result not in MARKABLE:
        raise MarkError("A match whose result is unknown cannot be marked.")
    kind, reason, review_on = clean(kind, reason, review_on)
    label = _label(match)
    earlier = m.Mark.objects.filter(device=match.device, advisory=match.advisory, cleared_at=None)
    for old in earlier.select_related("client"):
        _clear(old, BY_PERSON, by=user, actor=user, label=label)
    made = m.Mark.objects.create(
        client=match.client,
        device=match.device,
        advisory=match.advisory,
        kind=kind,
        reason=reason,
        review_on=review_on,
        created_by=user,
        advisory_revision=match.advisory_revision,
        device_version=match.device_version,
    )
    record(
        "match.marked",
        "success",
        actor=user,
        client=match.client,
        target=("mark", made.pk, label),
        details={
            "kind": kind,
            "review_on": review_on.isoformat() if review_on else "",
            "advisory_revision": match.advisory_revision.number,
            "device_version": match.device_version,
        },
    )
    return made


@transaction.atomic
def clear(user, match):
    """Clear the match's uncleared marks by hand; how many were cleared."""
    permissions.check(user, MATCH_MARK, match.client)
    found = m.Mark.objects.filter(device=match.device, advisory=match.advisory, cleared_at=None)
    cleared = 0
    for old in found.select_related("client"):
        _clear(old, BY_PERSON, by=user, actor=user, label=_label(match))
        cleared += 1
    return cleared


def _ranges(normalized):
    """What decides whether a version is affected, without scores (which do not change that)."""
    products = [
        {k: v for k, v in product.items() if k not in ("score", "severity")}
        for product in normalized.get("products", ())
    ]
    return (
        products,
        normalized.get("problems", []),
        normalized.get("withdrawn", False),
        normalized.get("ranges_from", ""),
    )


def clear_outdated(marks):
    """Clear the uncleared marks whose basis changed (the worker calls this; actor ``system``).

    ``marks`` is a queryset of marks; only those not cleared are looked at.
    """
    rows = marks.filter(cleared_at=None).select_related(
        "client", "device", "advisory", "advisory__current_revision", "advisory_revision"
    )
    for found in rows:
        if found.device_version != found.device.version:
            _clear(found, VERSION_CHANGED)
            continue
        current = found.advisory.current_revision
        if current is None or current.pk == found.advisory_revision_id:
            continue
        if _ranges(current.normalized) != _ranges(found.advisory_revision.normalized):
            _clear(found, RANGES_CHANGED)
