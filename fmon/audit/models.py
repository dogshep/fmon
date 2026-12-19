import uuid

from django.db import models
from django.db.models import Q
from django.utils import timezone

from fmon.scope import ScopedManager


class AuditEntryManager(ScopedManager):
    def scope_filter(self, value):
        return Q(client_id__in=value.admin_client_ids)


class AuditEntry(models.Model):
    """Append-only. No foreign keys: an entry outlives whatever it names.

    All values are set in Python, so inserting never needs to read the row back.
    """

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    occurred_at = models.DateTimeField(default=timezone.now)
    actor_type = models.CharField(max_length=10)
    actor_id = models.UUIDField(null=True)
    actor_label = models.TextField(blank=True)
    client_id = models.UUIDField(null=True)
    client_label = models.TextField(blank=True)
    action = models.CharField(max_length=40)
    target_type = models.CharField(max_length=40, blank=True)
    target_id = models.CharField(max_length=64, blank=True)
    target_label = models.TextField(blank=True)
    outcome = models.CharField(max_length=10)
    source_ip = models.GenericIPAddressField(null=True)
    request_id = models.CharField(max_length=36, blank=True)
    details = models.JSONField(default=dict)

    objects = AuditEntryManager()

    class Meta:
        db_table = "audit_entry"
        indexes = [
            models.Index(fields=["occurred_at"], name="audit_time"),
            models.Index(fields=["client_id", "occurred_at"], name="audit_client_time"),
            models.Index(fields=["actor_id", "occurred_at"], name="audit_actor_time"),
            models.Index(fields=["action", "occurred_at"], name="audit_action_time"),
        ]
