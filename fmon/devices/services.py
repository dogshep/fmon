"""Devices of one client.

``add``, ``edit``, ``archive`` and ``restore`` check ``device.manage`` on the client; ``create``
and ``update`` keep the data rules for them and for the spreadsheet import. Every change
records its source per field (FR-024), keeps the device's history, and queues a recalculation
in the same transaction (FR-013).
"""

import uuid

from django.db import IntegrityError, transaction
from django.utils import timezone

from fmon import vendors
from fmon.audit.record import SYSTEM, record
from fmon.clients import permissions
from fmon.clients.permissions import DEVICE_MANAGE, DEVICE_VIEW
from fmon.matching.models import DEVICE, Mark, RecalcRequest
from fmon.vendors.base import Unparsed, find_model

from .models import (
    ACTIVE,
    ARCHIVED,
    MISSING,
    PARSED,
    PERSON,
    TRACKED,
    UNKNOWN,
    Device,
    DeviceChange,
)

DUPLICATE = "This client already has a device with that name or serial number."


class DeviceError(Exception):
    """Values that cannot be saved as given. Shown to the user."""


def vendor_of(key):
    try:
        return vendors.get(key)
    except KeyError:
        raise DeviceError(f"Unknown vendor: {key}") from None


def read_version(device):
    """Set version_state and its reason from the vendor module."""
    text = (device.version or "").strip()
    if not text:
        device.version_state, device.version_reason = MISSING, ""
        return
    parsed = vendor_of(device.vendor).parse_version(device.product, text)
    if isinstance(parsed, Unparsed):
        device.version_state, device.version_reason = UNKNOWN, parsed.reason[:200]
    else:
        device.version_state, device.version_reason = PARSED, ""


def clean(values):
    cleaned = {key: " ".join(str(values.get(key) or "").split()) for key in TRACKED}
    vendor = vendor_of(cleaned["vendor"])
    if cleaned["product"] not in vendor.products:
        raise DeviceError(f"Unknown product for {vendor.label}: {cleaned['product']}")
    if not cleaned["name"] or len(cleaned["name"]) > 150:
        raise DeviceError("The name must be 1 to 150 characters.")
    for key, limit in (("model", 100), ("serial", 100), ("version", 100)):
        if len(cleaned[key]) > limit:
            raise DeviceError(f"The {key} must be at most {limit} characters.")
    return cleaned


def _source(kind, by):
    return {"kind": kind, "by": str(getattr(by, "pk", by) or ""), "at": timezone.now().isoformat()}


def _person(by):
    return by if getattr(by, "pk", None) else None


def queue(device):
    RecalcRequest.objects.create(kind=DEVICE, target_id=device.pk)


@transaction.atomic
def create(client, values, *, kind, by, actor):
    """A new device from checked values; ``by`` is the user (or import) it came from."""
    cleaned = clean(values)
    vendor = vendor_of(cleaned["vendor"])
    source = _source(kind, by)
    device = Device(client=client, **cleaned)
    device.model_listed = find_model(vendor, cleaned["model"]) is not None
    device.sources = {key: source for key in TRACKED if cleaned[key]}
    read_version(device)
    try:
        with transaction.atomic():
            device.save(force_insert=True)
    except IntegrityError:
        raise DeviceError(DUPLICATE) from None
    DeviceChange.objects.create(
        client=client,
        device=device,
        changed_by=_person(by),
        kind=kind,
        after={key: cleaned[key] for key in TRACKED},
    )
    record(
        "device.created",
        "success",
        actor=actor,
        client=client,
        target=device,
        details={"source": kind, **{key: cleaned[key] for key in TRACKED}},
    )
    queue(device)
    return device


@transaction.atomic
def update(device, values, *, kind, by, actor):
    """Change a device's values; returns the changed fields as {field: [old, new]}."""
    cleaned = clean({key: values.get(key, getattr(device, key)) for key in TRACKED})
    changed = {
        key: [getattr(device, key), cleaned[key]]
        for key in TRACKED
        if getattr(device, key) != cleaned[key]
    }
    if not changed:
        return {}
    source = _source(kind, by)
    sources = dict(device.sources)
    for key in changed:
        setattr(device, key, cleaned[key])
        sources[key] = source
    device.sources = sources
    device.model_listed = find_model(vendor_of(device.vendor), device.model) is not None
    read_version(device)
    try:
        with transaction.atomic():
            device.save()
    except IntegrityError:
        raise DeviceError(DUPLICATE) from None
    DeviceChange.objects.create(
        client=device.client,
        device=device,
        changed_by=_person(by),
        kind=kind,
        before={key: old for key, (old, _) in changed.items()},
        after={key: new for key, (_, new) in changed.items()},
    )
    record(
        "device.updated",
        "success",
        actor=actor,
        client=device.client,
        target=device,
        details={"source": kind, "changed": changed},
    )
    if "version" in changed:
        _clear_marks(device)
    queue(device)
    return changed


def _clear_marks(device):
    """A mark was made for one version; a new version needs a new look (data model, Mark)."""
    for mark in Mark.objects.filter(device=device, cleared_at=None).select_related("advisory"):
        mark.cleared_at = timezone.now()
        mark.cleared_reason = "version_changed"
        mark.save(update_fields=["cleared_at", "cleared_reason"])
        record(
            "match.mark_cleared",
            "success",
            actor=SYSTEM,
            client=device.client,
            target=("mark", mark.pk, f"{device.name} {mark.advisory.source_id}"),
            details={"reason": "version_changed"},
        )


# With permission checks, for the pages.


def listing(user, client, *, archived=False):
    permissions.check(user, DEVICE_VIEW, client)
    return list(
        Device.objects.filter(client=client, status=ARCHIVED if archived else ACTIVE).order_by(
            "name"
        )
    )


def get(user, device_id, action=DEVICE_VIEW):
    """A device the user may see; one they cannot see and one that does not exist look alike."""
    try:
        device_id = uuid.UUID(str(device_id))
    except ValueError:
        permissions.not_found()
    device = Device.objects.select_related("client").filter(pk=device_id).first()
    if device is None:
        permissions.not_found()
    permissions.check(user, action, device.client)
    return device


def add(user, client, values):
    permissions.check(user, DEVICE_MANAGE, client)
    return create(client, values, kind=PERSON, by=user, actor=user)


def edit(user, device, values):
    permissions.check(user, DEVICE_MANAGE, device.client)
    return update(device, values, kind=PERSON, by=user, actor=user)


def _set_status(user, device, status, action):
    permissions.check(user, DEVICE_MANAGE, device.client)
    with transaction.atomic():
        if device.status == status:
            return device
        device.status = status
        device.save(update_fields=["status", "updated_at"])
        record(action, "success", actor=user, client=device.client, target=device)
        queue(device)
    return device


def archive(user, device):
    return _set_status(user, device, ARCHIVED, "device.archived")


def restore(user, device):
    return _set_status(user, device, ACTIVE, "device.restored")
