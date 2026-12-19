"""The audit log as CSV (contracts/audit-events.md)."""

import csv
import io
import json
from datetime import UTC

from fmon import scope

from . import services

COLUMNS = (
    "occurred_at (UTC)",
    "actor",
    "client",
    "action",
    "target",
    "outcome",
    "source_ip",
    "request_id",
    "details",
)
# A spreadsheet reads a cell starting with one of these as a formula.
FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r")
BATCH = 500


def neutralise(value):
    return f"'{value}" if value.startswith(FORMULA_STARTS) else value


def _cells(entry):
    return [
        neutralise(value)
        for value in (
            entry.occurred_at.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            entry.actor_label,
            entry.client_label,
            entry.action,
            entry.target_label,
            entry.outcome,
            entry.source_ip or "",
            entry.request_id,
            json.dumps(entry.details),
        )
    ]


def lines(user, filters, cutoff):
    """Text of the file, a batch of rows at a time.

    This runs after the request's transaction has ended, so it opens its own and sets
    the user's scope again, from their roles as they are now.
    """
    buffer = io.StringIO()
    writer = csv.writer(buffer)

    def take():
        text = buffer.getvalue()
        buffer.seek(0)
        buffer.truncate()
        return text

    writer.writerow(COLUMNS)
    with scope.for_user(user):
        entries = services.matching(filters).filter(occurred_at__lte=cutoff)
        for number, entry in enumerate(entries.iterator(chunk_size=BATCH), start=1):
            writer.writerow(_cells(entry))
            if number % BATCH == 0:
                yield take()
    yield take()
