"""Invented records for matching tests. Callers set a scope."""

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
