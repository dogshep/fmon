"""What is shown for a device and an advisory: the stored row, or what its absence means.

No row means "not affected" only for a device checked against the current catalogue with a
readable version. Otherwise it is unknown: the device-level version state, or "checking"
while the worker has not reached it (research section 14).
"""

from dataclasses import dataclass, field

from fmon import vendors
from fmon.advisories.services import generation
from fmon.clients.models import ACTIVE as CLIENT_ACTIVE
from fmon.devices.models import ACTIVE, PARSED, Device
from fmon.vendors.base import from_json

from . import models as m
from .rules import concerns, decide

NOT_AFFECTED = "not_affected"
ORDER = (m.AFFECTED, m.CONDITIONAL, m.OLDER_BRANCH, m.UNKNOWN, NOT_AFFECTED)
LABELS = {**dict(m.RESULTS), NOT_AFFECTED: "Not affected"}


@dataclass
class Shown:
    device: object
    result: str
    reason: str = ""
    fixed_version: str = ""
    fixed_other_branch: bool = False
    revision_number: int | None = None
    revision_at: object = None
    device_version: str = ""
    device_version_at: object = None
    version_source: dict = field(default_factory=dict)
    match: object = None
    # "nvd" when the advisory revision's ranges come from NVD.
    ranges_from: str = ""

    @property
    def label(self):
        return LABELS[self.result]

    @property
    def reason_text(self):
        if self.result == m.CONDITIONAL:
            return self.reason
        return m.REASONS.get(self.reason, self.reason)


def _basis(device, advisory):
    revision = advisory.current_revision
    return {
        "revision_number": revision.number,
        "revision_at": revision.created_at,
        "device_version": device.version,
        "device_version_at": device.updated_at,
        "version_source": device.sources.get("version") or {},
        "ranges_from": revision.normalized.get("ranges_from", ""),
    }


def _from_row(device, row):
    return Shown(
        device=device,
        result=row.result,
        reason=row.reason,
        fixed_version=row.fixed_version,
        fixed_other_branch=row.fixed_other_branch,
        revision_number=row.advisory_revision.number,
        revision_at=row.advisory_revision.created_at,
        device_version=row.device_version,
        device_version_at=row.device_version_at,
        version_source=device.sources.get("version") or {},
        match=row,
        ranges_from=row.advisory_revision.normalized.get("ranges_from", ""),
    )


def _without_row(device, advisory, standard, current, decided=None):
    """None when the advisory is not about this device at all.

    ``decided`` caches the rules' answer by product, model and version, which is all they read
    of a device, for pages that check many devices against one advisory.
    """
    try:
        vendor = vendors.get(device.vendor)
    except KeyError:
        return None
    if advisory.withdrawn or not concerns(device, standard, vendor):
        return None
    key = (device.vendor, device.product, device.model, device.version)
    if decided is not None and key in decided:
        found = decided[key]
    else:
        found = decide(device, standard, vendor, ranges_available=advisory.ranges_available)
        if decided is not None:
            decided[key] = found
    basis = _basis(device, advisory)
    if found is not None and found.device_level:
        return Shown(device=device, result=m.UNKNOWN, reason=found.reason, **basis)
    if device.version_state != PARSED:
        # The rules answered before reading the version: not this device's platform.
        return None
    if device.checked_generation < current or found is not None:
        # Behind the catalogue, or its row is not written yet.
        return Shown(device=device, result=m.UNKNOWN, reason=m.CHECKING, **basis)
    return Shown(device=device, result=NOT_AFFECTED, **basis)


def shown(device, advisory):
    """What one device shows for one advisory, or None if the advisory is not about it."""
    row = (
        m.Match.objects.select_related("advisory_revision")
        .filter(device=device, advisory=advisory)
        .first()
    )
    if row is not None:
        return _from_row(device, row)
    standard = from_json(advisory.current_revision.normalized)
    return _without_row(device, advisory, standard, generation())


def result_of(device, advisory):
    found = shown(device, advisory)
    return NOT_AFFECTED if found is None else found.result


def visible_devices():
    """Devices in the caller's scope that are matched: active, of an active client."""
    return Device.objects.filter(status=ACTIVE, client__status=CLIENT_ACTIVE)


def for_advisory(advisory):
    """Every device in scope the advisory is about, with what it shows, in display order."""
    standard = from_json(advisory.current_revision.normalized)
    current = generation()
    rows = {
        row.device_id: row
        for row in m.Match.objects.select_related("advisory_revision").filter(advisory=advisory)
    }
    found = []
    decided = {}
    for device in visible_devices().filter(vendor=advisory.vendor).select_related("client"):
        row = rows.get(device.pk)
        item = (
            _from_row(device, row)
            if row
            else _without_row(device, advisory, standard, current, decided)
        )
        if item is not None:
            found.append(item)
    found.sort(
        key=lambda s: (s.device.client.name.casefold(), ORDER.index(s.result), s.device.name)
    )
    return found
