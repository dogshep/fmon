"""The recalculation queue: rewrite match rows after a device or advisory changes (FR-013).

Changes write a RecalcRequest in their own transaction. The worker takes requests with
``FOR UPDATE SKIP LOCKED`` under a platform scope and rewrites only the rows of the device or
advisory named, so other clients' rows are left as they are.
"""

from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone

from fmon import vendors
from fmon.advisories.models import Advisory
from fmon.advisories.services import generation
from fmon.clients.models import ACTIVE as CLIENT_ACTIVE
from fmon.devices.models import ACTIVE, Device
from fmon.scope import platform_scope
from fmon.vendors.base import from_json

from . import marks
from .models import ADVISORY, ALL, DEVICE, Mark, Match, RecalcRequest
from .rules import decide

# Taken requests are kept a while for troubleshooting, then removed.
KEEP_TAKEN = timedelta(days=1)


def request(kind, target_id=None):
    RecalcRequest.objects.create(kind=kind, target_id=target_id)


def take(limit=100):
    """Mark up to ``limit`` waiting requests as taken; their IDs. Call inside a transaction."""
    rows = RecalcRequest.objects.select_for_update(skip_locked=True).filter(taken_at__isnull=True)
    ids = list(rows.order_by("id").values_list("id", flat=True)[:limit])
    RecalcRequest.objects.filter(id__in=ids).update(taken_at=timezone.now())
    return ids


class _Catalogue:
    """Advisories of one vendor with their parsed records, read once per run."""

    def __init__(self):
        self._by_vendor = {}

    def of(self, vendor):
        if vendor not in self._by_vendor:
            rows = Advisory.objects.filter(vendor=vendor, current_revision__isnull=False)
            self._by_vendor[vendor] = [
                (a, from_json(a.current_revision.normalized))
                for a in rows.select_related("current_revision")
            ]
        return self._by_vendor[vendor]


def _matchable(devices):
    return devices.filter(status=ACTIVE, client__status=CLIENT_ACTIVE)


def _version_at(device):
    at = (device.sources.get("version") or {}).get("at")
    if at:
        try:
            return datetime.fromisoformat(at)
        except ValueError:
            pass
    return device.updated_at


def _write(device, advisory, standard, now):
    """Rewrite the one row for this device and advisory."""
    try:
        vendor = vendors.get(device.vendor)
    except KeyError:
        found = None
    else:
        found = decide(device, standard, vendor, ranges_available=advisory.ranges_available)
    if advisory.withdrawn or found is None or found.device_level:
        Match.objects.filter(device=device, advisory=advisory).delete()
        return
    Match.objects.update_or_create(
        device=device,
        advisory=advisory,
        defaults={
            "client_id": device.client_id,
            "result": found.result,
            "reason": found.reason,
            "fixed_version": found.fixed_version,
            "fixed_other_branch": found.fixed_other_branch,
            "advisory_revision_id": advisory.current_revision_id,
            "device_version": device.version,
            "device_version_at": _version_at(device),
            "computed_at": now,
        },
    )


def _device(device_id, catalogue, now, current):
    device = Device.objects.filter(pk=device_id).first()
    if device is None:
        return
    if not _matchable(Device.objects.filter(pk=device_id)).exists():
        Match.objects.filter(device=device).delete()
        return
    seen = set()
    for advisory, standard in catalogue.of(device.vendor):
        _write(device, advisory, standard, now)
        seen.add(advisory.pk)
    Match.objects.filter(device=device).exclude(advisory_id__in=seen).delete()
    marks.clear_outdated(Mark.objects.filter(device=device))
    Device.objects.filter(pk=device.pk).update(checked_generation=current)


def _advisory(advisory_id, catalogue, now):
    advisory = Advisory.objects.select_related("current_revision").filter(pk=advisory_id).first()
    if advisory is None or advisory.current_revision is None:
        return
    standard = from_json(advisory.current_revision.normalized)
    devices = _matchable(Device.objects.filter(vendor=advisory.vendor))
    for device in devices:
        _write(device, advisory, standard, now)
    Match.objects.filter(advisory=advisory).exclude(device__in=devices).delete()
    marks.clear_outdated(Mark.objects.filter(advisory=advisory))


def _all(catalogue, now, current):
    Match.objects.exclude(device__in=_matchable(Device.objects.all())).delete()
    for device_id in _matchable(Device.objects.all()).values_list("pk", flat=True):
        _device(device_id, catalogue, now, current)


def process_queue(limit=100):
    """Work through waiting requests; ``None`` means until the queue is empty.

    Returns how many requests were handled. Runs under a platform scope of its own.
    """
    handled = 0
    with platform_scope():
        while limit is None or handled < limit:
            batch = 100 if limit is None else min(100, limit - handled)
            with transaction.atomic():
                current = generation()
                ids = take(batch)
                if not ids:
                    break
                now = timezone.now()
                catalogue = _Catalogue()
                requests = RecalcRequest.objects.filter(id__in=ids).order_by("id")
                kinds = {(r.kind, r.target_id) for r in requests}
                if (ALL, None) in kinds:
                    _all(catalogue, now, current)
                else:
                    for kind, target in sorted(kinds, key=lambda k: k[0]):
                        if kind == ADVISORY:
                            _advisory(target, catalogue, now)
                    for kind, target in kinds:
                        if kind == DEVICE:
                            _device(target, catalogue, now, current)
                handled += len(ids)
        with transaction.atomic():
            # Read first: a change committed after this read leaves its request waiting.
            current = generation()
            if not RecalcRequest.objects.filter(taken_at__isnull=True).exists():
                # Nothing waits: every device has been checked against this generation.
                Device.objects.filter(checked_generation__lt=current).update(
                    checked_generation=current
                )
            RecalcRequest.objects.filter(taken_at__lt=timezone.now() - KEEP_TAKEN).delete()
    return handled
