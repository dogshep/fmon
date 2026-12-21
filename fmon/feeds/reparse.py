"""Read the stored vendor files again with the current parsers (``fmon feeds reparse``).

After an upgrade that changes a vendor parser, advisories that were already stored keep the
records the old parser made, because an unchanged file is not fetched again. This reads each
advisory's stored CSAF file again and stores the result the same way a fetch would. Nothing is
fetched, and an advisory whose records come out the same is left alone.
"""

from dataclasses import dataclass, field

from django.db import transaction

from fmon import vendors
from fmon.advisories import nvd_ranges, services
from fmon.advisories.models import Advisory
from fmon.audit.record import SYSTEM, record
from fmon.scope import platform_scope
from fmon.vendors.base import Rejected

from .refresh import reject


@dataclass
class Outcome:
    counts: dict = field(
        default_factory=lambda: dict.fromkeys(
            ("read", "changed", "unchanged", "rejected", "no_file"), 0
        )
    )
    changed: list = field(default_factory=list)


def _vendor_revision(advisory):
    """The newest revision that holds the vendor's own file (NVD-range revisions do not)."""
    for revision in advisory.revisions.order_by("-number"):
        if isinstance(revision.raw, dict) and isinstance(revision.raw.get("document"), dict):
            return revision
    return None


def _reparse_one(advisory, actor, outcome):
    revision = _vendor_revision(advisory)
    if revision is None:
        outcome.counts["no_file"] += 1
        return
    vendor = vendors.get(advisory.vendor)
    parsed = vendor.parse_advisory(revision.raw)
    if isinstance(parsed, Rejected):
        outcome.counts["rejected"] += 1
        reject(advisory.vendor, advisory.source_id, advisory.source_url, parsed.reason, None, actor)
        return
    if services.content_hash(parsed) == revision.content_hash:
        outcome.counts["unchanged"] += 1
        return
    before = advisory.current_revision_id
    with transaction.atomic():
        services.store(advisory.vendor, parsed, revision.raw, advisory.collected_by, actor=actor)
        if nvd_ranges.needs_nvd(parsed):
            nvd_ranges.fill(
                Advisory.objects.select_related("current_revision").get(pk=advisory.pk),
                actor=actor,
            )
        # Reading the file again is not collecting it.
        Advisory.objects.filter(pk=advisory.pk).update(collected_at=advisory.collected_at)
    after = Advisory.objects.values_list("current_revision_id", flat=True).get(pk=advisory.pk)
    if after != before:
        outcome.counts["changed"] += 1
        outcome.changed.append(f"{advisory.vendor} {advisory.source_id}")
    else:
        outcome.counts["unchanged"] += 1


def run(vendor_keys=None, *, actor=SYSTEM):
    """Re-read every stored advisory of these vendors (all when None); return the Outcome."""
    keys = vendor_keys or [v.key for v in vendors.all()]
    outcome = Outcome()
    with platform_scope():
        advisories = (
            Advisory.objects.filter(vendor__in=keys)
            .select_related("current_revision")
            .order_by("vendor", "source_id")
        )
        for advisory in advisories:
            outcome.counts["read"] += 1
            _reparse_one(advisory, actor, outcome)
        record(
            "feed.reparsed",
            "success",
            actor=actor,
            details={"vendors": sorted(keys), "counts": outcome.counts},
        )
    return outcome
