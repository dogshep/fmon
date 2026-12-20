"""CSV exports of the fleet, advisory and device views: the same rows and columns as the page.

Rows are built in the request, inside the user's scope, so the file never holds a row the page
would not show. Each export is recorded as ``report.exported`` on every client it contains, or
once platform-wide when it contains none.
"""

import csv
import io
from collections import Counter

from django.http import StreamingHttpResponse
from django.utils import timezone

from fmon.audit.export import neutralise
from fmon.audit.record import record

from . import fleet

FLEET_COLUMNS = (
    "client",
    "device",
    "product",
    "model",
    "version",
    "known exploited",
    "highest score",
    "affected",
    "affected if a feature is in use",
    "older branch, not listed",
    "unknown",
    "open matches",
)
ADVISORY_COLUMNS = (
    "client",
    "device",
    "model",
    "result",
    "reason",
    "fixed version",
    "advisory revision",
    "device version",
)
DEVICE_COLUMNS = (
    "advisory",
    "title",
    "result",
    "reason",
    "fixed version",
    "advisory revision",
    "version ranges from",
    "device version",
)
BATCH = 500


def _text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return neutralise(str(value))


def fleet_rows(filters):
    """(client id, cells) per device of the fleet view, in its order."""
    devices_seen = fleet.active_devices(filters.given)
    for row in fleet.devices(fleet.matches(filters, devices_seen), devices_seen):
        yield (
            row["client_id"],
            [
                row["client__name"],
                row["device__name"],
                row["device__product"],
                row["device__model"],
                row["device__version"],
                bool(row["any_kev"]),
                row["top_score"],
                row["affected"],
                row["conditional"],
                row["older_branch"],
                row["unknown"],
                row["total"],
            ],
        )


def _fixed(shown):
    if not shown.fixed_version:
        return ""
    return shown.fixed_version + (" (on another branch)" if shown.fixed_other_branch else "")


def advisory_rows(groups):
    for group in groups:
        for shown in group.rows:
            yield (
                group.client.pk,
                [
                    group.client.name,
                    shown.device.name,
                    shown.device.model,
                    shown.label,
                    shown.reason_text,
                    _fixed(shown),
                    shown.revision_number,
                    shown.device_version,
                ],
            )


def device_rows(device, items):
    for item in items:
        shown = item["shown"]
        yield (
            device.client_id,
            [
                item["advisory"].source_id,
                item["advisory"].title,
                shown.label,
                shown.reason_text,
                _fixed(shown),
                shown.revision_number,
                "NVD" if shown.ranges_from == "nvd" else "vendor",
                shown.device_version,
            ],
        )


def _lines(columns, rows):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(columns)
    for number, cells in enumerate(rows, start=1):
        writer.writerow([_text(c) for c in cells])
        if number % BATCH == 0:
            text = buffer.getvalue()
            buffer.seek(0)
            buffer.truncate()
            yield text
    yield buffer.getvalue()


def respond(user, view, filters, columns, rows, clients, name):
    """Record the export per client and answer with the file."""
    rows = list(rows)
    per_client = Counter(client_id for client_id, _ in rows)
    details = {"view": view, "filters": filters}
    if per_client:
        for client in clients:
            if client.pk in per_client:
                record(
                    "report.exported",
                    "success",
                    actor=user,
                    client=client,
                    details={**details, "rows": per_client[client.pk]},
                )
    else:
        record("report.exported", "success", actor=user, details={**details, "rows": 0})
    stamp = timezone.now()
    response = StreamingHttpResponse(
        _lines(columns, (cells for _, cells in rows)), content_type="text/csv; charset=utf-8"
    )
    response["Content-Disposition"] = f'attachment; filename="fmon-{name}-{stamp:%Y%m%dT%H%MZ}.csv"'
    return response
