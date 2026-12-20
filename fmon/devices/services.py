"""Devices of one client. Callers check permissions; this keeps the data rules.

Every change records its source per field (FR-024), keeps the device's history, and queues a
recalculation in the same transaction (FR-013).
"""

from django.db import transaction
from django.utils import timezone

from fmon import vendors
from fmon.audit.record import record
from fmon.matching.models import DEVICE, RecalcRequest
from fmon.vendors.base import Unparsed, find_model

from .models import MISSING, PARSED, TRACKED, UNKNOWN, Device, DeviceChange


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


def _clean(values):
    cleaned = {key: " ".join(str(values.get(key) or "").split()) for key in TRACKED}
    vendor = vendor_of(cleaned["vendor"])
    if cleaned["product"] not in vendor.products:
        raise DeviceError(f"Unknown product for {vendor.label}: {cleaned['product']}")
    if not cleaned["name"] or len(cleaned["name"]) > 150:
        raise DeviceError("The name must be 1 to 150 characters.")
    return cleaned


def queue(device):
    RecalcRequest.objects.create(kind=DEVICE, target_id=device.pk)


@transaction.atomic
def create(client, values, *, kind, by, actor):
    """A new device from checked values; ``by`` is the user (or import) it came from."""
    cleaned = _clean(values)
    vendor = vendor_of(cleaned["vendor"])
    now = timezone.now().isoformat()
    source = {"kind": kind, "by": str(getattr(by, "pk", by) or ""), "at": now}
    device = Device(client=client, **cleaned)
    device.model_listed = find_model(vendor, cleaned["model"]) is not None
    device.sources = {key: source for key in TRACKED if cleaned[key]}
    read_version(device)
    device.save(force_insert=True)
    DeviceChange.objects.create(
        client=client,
        device=device,
        changed_by=by if getattr(by, "pk", None) else None,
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
