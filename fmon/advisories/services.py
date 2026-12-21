"""Storing advisories. Each change to product data or scores is a new revision (FR-005)."""

import hashlib
import json

from django.db import transaction
from django.db.models import F
from django.utils import timezone

from fmon.audit.record import SYSTEM, record
from fmon.matching.models import ADVISORY, RecalcRequest
from fmon.vendors.base import to_json

from .models import Advisory, AdvisoryCve, AdvisoryRevision, Catalogue, Cve


def content_hash(standard):
    data = json.dumps(standard.product_data(), sort_keys=True, default=str)
    return hashlib.sha256(data.encode()).hexdigest()


def bump_generation():
    Catalogue.objects.filter(id=1).update(generation=F("generation") + 1)


def generation():
    return Catalogue.objects.values_list("generation", flat=True).get(id=1)


def _link_cves(advisory, cve_ids):
    for cve_id in cve_ids:
        cve, _ = Cve.objects.get_or_create(cve_id=cve_id)
        AdvisoryCve.objects.get_or_create(advisory=advisory, cve=cve)


def _revision(advisory, standard, raw, digest, number):
    return AdvisoryRevision.objects.create(
        advisory=advisory,
        number=number,
        content_hash=digest,
        raw=raw,
        normalized=to_json(standard),
        vendor_score=standard.vendor_score,
        vendor_severity=standard.vendor_severity,
        notes=standard.notes,
    )


@transaction.atomic
def store(vendor, standard, raw, collected_by, *, actor=SYSTEM):
    """Save a vendor's standard advisory; return the Advisory. The caller sets a scope.

    An identical copy only updates when it was collected. A change makes a new revision,
    raises the catalogue generation and queues a recalculation, in this transaction.
    """
    now = timezone.now()
    digest = content_hash(standard)
    advisory = (
        Advisory.objects.select_for_update(of=("self",))
        .select_related("current_revision")
        .filter(vendor=vendor, source_id=standard.source_id)
        .first()
    )
    fields = {
        "title": standard.title[:500],
        # Shown as a link to every user: only an https address, never javascript: or data:.
        "url": standard.url[:500] if standard.url.lower().startswith("https://") else "",
        "published_at": standard.published_at,
        "source_changed_at": standard.source_changed_at,
        "collected_at": now,
        "collected_by": collected_by,
        "withdrawn": standard.withdrawn,
        "ranges_available": bool(standard.products),
    }
    if advisory is not None and advisory.current_revision.content_hash == digest:
        advisory.collected_at = now
        advisory.collected_by = collected_by
        advisory.save(update_fields=["collected_at", "collected_by"])
        _link_cves(advisory, standard.cves)
        return advisory

    if advisory is None:
        advisory = Advisory.objects.create(vendor=vendor, source_id=standard.source_id, **fields)
        revision = _revision(advisory, standard, raw, digest, 1)
        action, details = "advisory.created", {"revision": 1}
        was_withdrawn = False
    else:
        was_withdrawn = advisory.withdrawn
        previous = advisory.current_revision
        revision = _revision(advisory, standard, raw, digest, previous.number + 1)
        for name, value in fields.items():
            setattr(advisory, name, value)
        action = "advisory.revised"
        changed = sorted(
            key
            for key, value in revision.normalized.items()
            if previous.normalized.get(key) != value and key in standard.product_data()
        )
        details = {"revision": revision.number, "changed": changed}
    advisory.current_revision = revision
    advisory.save()
    _link_cves(advisory, standard.cves)
    target = ("advisory", advisory.pk, f"{vendor} {advisory.source_id}")
    record(action, "success", actor=actor, target=target, details=details)
    if standard.withdrawn and not was_withdrawn:
        record("advisory.withdrawn", "success", actor=actor, target=target)
    bump_generation()
    RecalcRequest.objects.create(kind=ADVISORY, target_id=advisory.pk)
    return advisory
