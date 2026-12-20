"""Devices of one client, entered by hand or from a spreadsheet; connectors fill them later."""

import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.db.models.functions import Lower

from fmon.scope import ScopedManager

ACTIVE = "active"
ARCHIVED = "archived"
STATUSES = [(ACTIVE, "Active"), (ARCHIVED, "Archived")]

PARSED = "parsed"
UNKNOWN = "unknown"
MISSING = "missing"
VERSION_STATES = [(PARSED, "Read"), (UNKNOWN, "Unknown"), (MISSING, "Missing")]

PERSON = "person"
IMPORT = "import"
CONNECTOR = "connector"
SOURCE_KINDS = [PERSON, IMPORT, CONNECTOR]

# The fields whose source and time are kept (FR-024).
TRACKED = ("vendor", "product", "model", "serial", "name", "version")


class ClientScopedManager(ScopedManager):
    def scope_filter(self, value):
        return Q(client_id__in=value.client_ids)


class Device(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # A database trigger rejects moving a device to another client.
    client = models.ForeignKey("clients.Client", on_delete=models.PROTECT, related_name="devices")
    vendor = models.CharField(max_length=20)
    product = models.CharField(max_length=50)
    model = models.CharField(max_length=100, blank=True)
    model_listed = models.BooleanField(default=False)
    serial = models.CharField(max_length=100, blank=True)
    name = models.CharField(max_length=150)
    version = models.CharField(max_length=100, blank=True)
    # {field: {"kind": "person" | "import" | "connector", "by": id or name, "at": ISO time}}
    sources = models.JSONField(default=dict)
    status = models.CharField(max_length=10, choices=STATUSES, default=ACTIVE)
    checked_generation = models.PositiveBigIntegerField(default=0)
    version_state = models.CharField(max_length=10, choices=VERSION_STATES, default=MISSING)
    version_reason = models.CharField(max_length=200, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    objects = ClientScopedManager()

    class Meta:
        db_table = "device"
        constraints = [
            models.UniqueConstraint("client", Lower("name"), name="device_name_per_client"),
            models.UniqueConstraint(
                "client", Lower("serial"), condition=~Q(serial=""), name="device_serial_per_client"
            ),
            models.CheckConstraint(
                condition=Q(status__in=[ACTIVE, ARCHIVED]), name="device_status"
            ),
            models.CheckConstraint(
                condition=Q(version_state__in=[PARSED, UNKNOWN, MISSING]),
                name="device_version_state",
            ),
        ]

    def __str__(self):
        return self.name


class DeviceChange(models.Model):
    """Append-only: a database trigger rejects every change and delete."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client = models.ForeignKey("clients.Client", on_delete=models.PROTECT, related_name="+")
    device = models.ForeignKey(Device, on_delete=models.PROTECT, related_name="changes")
    changed_at = models.DateTimeField(auto_now_add=True)
    changed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, null=True, on_delete=models.PROTECT, related_name="+"
    )
    kind = models.CharField(max_length=10)
    before = models.JSONField(default=dict)
    after = models.JSONField(default=dict)

    objects = ClientScopedManager()

    class Meta:
        db_table = "device_change"
        constraints = [
            models.CheckConstraint(condition=Q(kind__in=SOURCE_KINDS), name="device_change_kind"),
        ]


PREVIEW, CONFIRMED, CANCELLED, EXPIRED = "preview", "confirmed", "cancelled", "expired"
BATCH_STATES = [PREVIEW, CONFIRMED, CANCELLED, EXPIRED]


class ImportBatch(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    client = models.ForeignKey("clients.Client", on_delete=models.PROTECT, related_name="+")
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="+"
    )
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField()
    filename = models.CharField(max_length=255)
    rows = models.JSONField(default=list)
    state = models.CharField(max_length=10, default=PREVIEW)

    objects = ClientScopedManager()

    class Meta:
        db_table = "device_import_batch"
        constraints = [
            models.CheckConstraint(condition=Q(state__in=BATCH_STATES), name="import_batch_state"),
        ]
