"""Invented records for matching tests. Callers set a scope."""

import hashlib
from datetime import timedelta

from django.utils import timezone

from fmon.advisories.models import Advisory, AdvisoryRevision
from fmon.devices.models import Device, DeviceChange, ImportBatch
from fmon.matching.models import AFFECTED, Mark, Match


def advisory(source_id="FG-IR-99-901", vendor="fortinet"):
    now = timezone.now()
    made = Advisory.objects.create(
        vendor=vendor,
        source_id=source_id,
        title=f"Invented {source_id}",
        collected_at=now,
        collected_by="fetch",
    )
    revision = AdvisoryRevision.objects.create(
        advisory=made, number=1, content_hash="0" * 64, raw={}, normalized={}
    )
    made.current_revision = revision
    made.save(update_fields=["current_revision"])
    return made


def device(client, name, *, vendor="fortinet", product="FortiOS", version="7.4.1", **extra):
    return Device.objects.create(
        client=client, vendor=vendor, product=product, name=name, version=version, **extra
    )


def everything(client, user, adv, name):
    """One row in each scoped table for a client."""
    made = device(client, name)
    DeviceChange.objects.create(client=client, device=made, kind="person", after={"name": name})
    ImportBatch.objects.create(
        client=client,
        created_by=user,
        expires_at=timezone.now() + timedelta(hours=24),
        filename="devices.csv",
    )
    Match.objects.create(
        client=client,
        device=made,
        advisory=adv,
        result=AFFECTED,
        advisory_revision=adv.current_revision,
        computed_at=timezone.now(),
    )
    Mark.objects.create(
        client=client,
        device=made,
        advisory=adv,
        kind="mitigated",
        reason="Invented reason",
        created_by=user,
        advisory_revision=adv.current_revision,
    )
    return made


def stored_advisory(name="FG-IR-99-101"):
    """A known-answer advisory, stored as the worker would."""
    from fmon.advisories import services
    from fmon.vendors import get
    from tests.matching.known import ADVISORIES

    standard = get("fortinet").parse_advisory((ADVISORIES / f"{name}.json").read_bytes())
    return services.store("fortinet", standard, {}, "fetch")


def created_device(client, name, version="7.4.1"):
    """A device that FG-IR-99-101 affects, created as a person would."""
    from fmon.audit.record import CONSOLE
    from fmon.devices import services

    values = {
        "vendor": "fortinet",
        "product": "FortiOS",
        "model": "FortiGate-60F",
        "serial": "FGT60FTK" + hashlib.sha256(name.encode()).hexdigest()[:8].upper(),
        "name": name,
        "version": version,
    }
    return services.create(client, values, kind="person", by=None, actor=CONSOLE)
