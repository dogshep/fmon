"""When each source last refreshed, and whether that is stale (FR-008).

A source is stale when its last success is more than twice the refresh interval ago, or
when it has never succeeded.
"""

from dataclasses import dataclass
from datetime import timedelta

from django.utils import timezone

from fmon.advisories.models import AdvisorySource, FeedSettings


@dataclass(frozen=True)
class Freshness:
    key: str
    label: str
    last_success_at: object
    stale: bool


def sources(keys=None):
    settings = FeedSettings.objects.filter(id=1).first()
    hours = settings.refresh_hours if settings else 6
    limit = timezone.now() - timedelta(hours=2 * hours)
    rows = AdvisorySource.objects.order_by("key")
    if keys is not None:
        rows = rows.filter(key__in=keys)
    return [
        Freshness(
            key=row.key,
            label=str(row),
            last_success_at=row.last_success_at,
            stale=row.last_success_at is None or row.last_success_at < limit,
        )
        for row in rows
    ]
