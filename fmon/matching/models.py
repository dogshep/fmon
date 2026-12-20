"""Match results, marks and the recalculation queue."""

import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q

from fmon.devices.models import ClientScopedManager

AFFECTED = "affected"
CONDITIONAL = "conditional"
OLDER_BRANCH = "older_branch"
UNKNOWN = "unknown"
RESULTS = [
    (AFFECTED, "Affected"),
    (CONDITIONAL, "Affected if a feature is in use"),
    (OLDER_BRANCH, "Older branch, not listed"),
    (UNKNOWN, "Unknown"),
]

# Reasons for unknown.
VERSION_MISSING = "version_missing"
VERSION_UNPARSED = "version_unparsed"
RANGES_UNAVAILABLE = "ranges_unavailable"
PRODUCT_UNREADABLE = "product_unreadable"
MODEL_UNKNOWN = "model_unknown"
PLATFORM_NOT_NAMED = "platform_not_named"
BRANCH_NOT_LISTED = "branch_not_listed"
NOT_SETTLED = "not_settled"
CHECKING = "checking"
REASONS = {
    VERSION_MISSING: "No version entered",
    VERSION_UNPARSED: "Version could not be read",
    RANGES_UNAVAILABLE: "The advisory's version ranges are not available",
    PRODUCT_UNREADABLE: "The advisory's data for this product could not be read",
    MODEL_UNKNOWN: "The advisory names models and this device's model is not known",
    PLATFORM_NOT_NAMED: "The advisory does not name this device's platform",
    BRANCH_NOT_LISTED: "The advisory does not list this newer branch",
    NOT_SETTLED: "The advisory's ranges do not settle this version",
    CHECKING: "Not yet checked against the latest advisories",
}


class Match(models.Model):
    """One row per device and advisory, only when the result is not "not affected"."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client = models.ForeignKey("clients.Client", on_delete=models.PROTECT, related_name="+")
    device = models.ForeignKey("devices.Device", on_delete=models.CASCADE, related_name="matches")
    advisory = models.ForeignKey(
        "advisories.Advisory", on_delete=models.CASCADE, related_name="matches"
    )
    result = models.CharField(max_length=15, choices=RESULTS)
    # An unknown reason code, or the condition text of a conditional match.
    reason = models.TextField(blank=True)
    fixed_version = models.CharField(max_length=100, blank=True)
    fixed_other_branch = models.BooleanField(default=False)
    advisory_revision = models.ForeignKey(
        "advisories.AdvisoryRevision", on_delete=models.PROTECT, related_name="+"
    )
    device_version = models.CharField(max_length=100, blank=True)
    device_version_at = models.DateTimeField(null=True)
    computed_at = models.DateTimeField()

    objects = ClientScopedManager()

    class Meta:
        db_table = "match"
        constraints = [
            models.UniqueConstraint(fields=["device", "advisory"], name="match_once"),
            models.CheckConstraint(
                condition=Q(result__in=[AFFECTED, CONDITIONAL, OLDER_BRANCH, UNKNOWN]),
                name="match_result",
            ),
        ]


MITIGATED = "mitigated"
RISK_ACCEPTED = "risk_accepted"
MARK_KINDS = [(MITIGATED, "Mitigated"), (RISK_ACCEPTED, "Risk accepted")]
CLEARED_REASONS = ["version_changed", "ranges_changed", "by_person"]


class Mark(models.Model):
    """Never deleted (a database trigger refuses); only cleared."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client = models.ForeignKey("clients.Client", on_delete=models.PROTECT, related_name="+")
    device = models.ForeignKey("devices.Device", on_delete=models.PROTECT, related_name="marks")
    advisory = models.ForeignKey(
        "advisories.Advisory", on_delete=models.PROTECT, related_name="marks"
    )
    kind = models.CharField(max_length=15, choices=MARK_KINDS)
    reason = models.CharField(max_length=2000)
    review_on = models.DateField(null=True)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    advisory_revision = models.ForeignKey(
        "advisories.AdvisoryRevision", on_delete=models.PROTECT, related_name="+"
    )
    device_version = models.CharField(max_length=100, blank=True)
    cleared_at = models.DateTimeField(null=True)
    cleared_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT, related_name="+"
    )
    cleared_reason = models.CharField(max_length=20, blank=True)

    objects = ClientScopedManager()

    class Meta:
        db_table = "mark"
        constraints = [
            models.CheckConstraint(
                condition=Q(kind__in=[MITIGATED, RISK_ACCEPTED]), name="mark_kind"
            ),
            models.CheckConstraint(condition=~Q(reason=""), name="mark_reason_required"),
            models.CheckConstraint(
                condition=Q(cleared_reason="") | Q(cleared_reason__in=CLEARED_REASONS),
                name="mark_cleared_reason",
            ),
        ]


DEVICE = "device"
ADVISORY = "advisory"
ALL = "all"


class RecalcRequest(models.Model):
    """The recalculation queue. Platform-wide: it names records, never shows them."""

    id = models.BigAutoField(primary_key=True)
    kind = models.CharField(max_length=10)
    target_id = models.UUIDField(null=True)
    requested_at = models.DateTimeField(auto_now_add=True)
    taken_at = models.DateTimeField(null=True)

    class Meta:
        db_table = "recalc_request"
        constraints = [
            models.CheckConstraint(
                condition=Q(kind__in=[DEVICE, ADVISORY, ALL]), name="recalc_kind"
            ),
        ]
