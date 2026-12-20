"""Platform-wide advisory data: sources, settings, advisories with their revisions, CVEs.

Every signed-in user may read these. Only the worker, console commands and a Platform
Administrator's import write them.
"""

import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q

FORTINET = "fortinet"
PALOALTO = "paloalto"
NVD = "nvd"
KEV = "kev"
SOURCES = [
    (FORTINET, "Fortinet advisories"),
    (PALOALTO, "Palo Alto Networks advisories"),
    (NVD, "NVD CVE records"),
    (KEV, "CISA known exploited catalogue"),
]

PENDING, RUNNING, DONE = "pending", "running", "done"
BACKFILL_STATES = [(PENDING, "Pending"), (RUNNING, "Running"), (DONE, "Done")]

FETCH = "fetch"


class AdvisorySource(models.Model):
    key = models.CharField(primary_key=True, max_length=20, choices=SOURCES)
    last_success_at = models.DateTimeField(null=True)
    last_failure_at = models.DateTimeField(null=True)
    last_failure_reason = models.CharField(max_length=500, blank=True)
    backfill_state = models.CharField(max_length=10, choices=BACKFILL_STATES, default=PENDING)
    backfill_cursor = models.JSONField(default=dict)

    class Meta:
        db_table = "advisory_source"
        constraints = [
            models.CheckConstraint(
                condition=Q(key__in=[FORTINET, PALOALTO, NVD, KEV]), name="advisory_source_key"
            ),
        ]

    def __str__(self):
        return dict(SOURCES)[self.key]


class FeedSettings(models.Model):
    """One row. The NVD API key is encrypted like a credential and never shown again."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    refresh_hours = models.PositiveSmallIntegerField(default=6)
    # The NVD API key, encrypted; named like a credential's so key rotation moves it too.
    ciphertext = models.BinaryField(null=True)
    nonce = models.BinaryField(null=True)
    key_id = models.CharField(max_length=32, blank=True)
    next_refresh_at = models.DateTimeField(null=True)
    next_sweep_at = models.DateTimeField(null=True)

    class Meta:
        db_table = "feed_settings"
        constraints = [
            models.CheckConstraint(condition=Q(id=1), name="feed_settings_one_row"),
            models.CheckConstraint(
                condition=Q(refresh_hours__gte=1, refresh_hours__lte=168),
                name="feed_settings_refresh_hours",
            ),
        ]

    @property
    def nvd_key_set(self):
        return bool(self.ciphertext)


TRIGGERS = ["schedule", "manual", "backfill", "sweep", "import"]
OUTCOMES = ["success", "partial", "failed"]


class RefreshRun(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True)
    trigger = models.CharField(max_length=10, choices=[(t, t) for t in TRIGGERS])
    started_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT, related_name="+"
    )
    outcome = models.CharField(max_length=10, blank=True, choices=[(o, o) for o in OUTCOMES])
    # {source: {fetched, new, changed, unchanged, rejected}}
    counts = models.JSONField(default=dict)
    rejections = models.JSONField(default=list)

    class Meta:
        db_table = "refresh_run"


class Advisory(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    vendor = models.CharField(max_length=20)
    source_id = models.CharField(max_length=100)
    title = models.CharField(max_length=500, blank=True)
    url = models.URLField(max_length=500, blank=True)
    published_at = models.DateTimeField(null=True)
    source_changed_at = models.DateTimeField(null=True)
    collected_at = models.DateTimeField()
    # "fetch", or "import:<user id>"
    collected_by = models.CharField(max_length=60)
    current_revision = models.ForeignKey(
        "AdvisoryRevision", null=True, on_delete=models.PROTECT, related_name="+"
    )
    withdrawn = models.BooleanField(default=False)
    ranges_available = models.BooleanField(default=True)
    # Where the vendor file was fetched, with its cache headers, for the weekly sweep.
    source_url = models.URLField(max_length=500, blank=True, default="")
    etag = models.CharField(max_length=200, blank=True, default="")
    last_modified = models.CharField(max_length=100, blank=True, default="")

    class Meta:
        db_table = "advisory"
        constraints = [
            models.UniqueConstraint(fields=["vendor", "source_id"], name="advisory_per_vendor"),
        ]

    def __str__(self):
        return self.source_id


class AdvisoryRevision(models.Model):
    """Append-only: a database trigger rejects every change and delete."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    advisory = models.ForeignKey(Advisory, on_delete=models.PROTECT, related_name="revisions")
    number = models.PositiveIntegerField()
    created_at = models.DateTimeField(auto_now_add=True)
    content_hash = models.CharField(max_length=64)
    raw = models.JSONField()
    normalized = models.JSONField()
    vendor_score = models.FloatField(null=True)
    vendor_severity = models.CharField(max_length=10, blank=True)
    notes = models.TextField(blank=True)

    class Meta:
        db_table = "advisory_revision"
        constraints = [
            models.UniqueConstraint(fields=["advisory", "number"], name="revision_number"),
            models.CheckConstraint(condition=Q(number__gte=1), name="revision_from_one"),
        ]

    def __str__(self):
        return f"{self.advisory_id} revision {self.number}"


class Cve(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    cve_id = models.CharField(max_length=30, unique=True)
    description = models.TextField(blank=True)
    nvd_score = models.FloatField(null=True)
    nvd_severity = models.CharField(max_length=10, blank=True)
    cna_score = models.FloatField(null=True)
    nvd_changed_at = models.DateTimeField(null=True)
    # NVD's vulnerable CPE matches (feeds.nvd); None until read, [] when NVD lists none.
    nvd_ranges = models.JSONField(null=True, default=None)
    collected_at = models.DateTimeField(null=True)
    kev = models.BooleanField(default=False)
    kev_added_at = models.DateField(null=True)
    kev_ransomware = models.CharField(max_length=10, blank=True)
    kev_due_at = models.DateField(null=True)

    class Meta:
        db_table = "cve"

    def __str__(self):
        return self.cve_id


class AdvisoryCve(models.Model):
    advisory = models.ForeignKey(Advisory, on_delete=models.CASCADE, related_name="cve_links")
    cve = models.ForeignKey(Cve, on_delete=models.PROTECT, related_name="advisory_links")

    class Meta:
        db_table = "advisory_cve"
        constraints = [
            models.UniqueConstraint(fields=["advisory", "cve"], name="advisory_cve_once"),
        ]


class Catalogue(models.Model):
    """One row: rises each time a refresh or import changes any advisory or CVE."""

    id = models.PositiveSmallIntegerField(primary_key=True, default=1)
    generation = models.PositiveBigIntegerField(default=0)

    class Meta:
        db_table = "catalogue"
        constraints = [models.CheckConstraint(condition=Q(id=1), name="catalogue_one_row")]
