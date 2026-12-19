import uuid

from django.conf import settings
from django.db import models
from django.db.models import Q
from django.db.models.functions import Lower

from fmon.scope import ScopedManager

ACTIVE = "active"
ARCHIVED = "archived"
REMOVED = "removed"
STATUSES = [(ACTIVE, "Active"), (ARCHIVED, "Archived"), (REMOVED, "Removed")]

CLIENT_ADMIN = "client_admin"
ENGINEER = "engineer"
VIEWER = "viewer"
ROLES = [(CLIENT_ADMIN, "Client Administrator"), (ENGINEER, "Engineer"), (VIEWER, "Viewer")]


class ClientManager(ScopedManager):
    def scope_filter(self, value):
        return Q(pk__in=value.client_ids)


class Client(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=150)
    status = models.CharField(max_length=10, choices=STATUSES, default=ACTIVE)
    created_at = models.DateTimeField(auto_now_add=True)

    objects = ClientManager()

    class Meta:
        db_table = "client"
        constraints = [
            models.UniqueConstraint(
                Lower("name"), condition=~Q(status=REMOVED), name="client_name_ci"
            ),
            models.CheckConstraint(
                condition=Q(status__in=[ACTIVE, ARCHIVED, REMOVED]), name="client_status"
            ),
        ]

    def __str__(self):
        return self.name


class RoleAssignmentManager(ScopedManager):
    def scope_filter(self, value):
        visible = Q(client_id__in=value.client_ids)
        if value.user_id:
            visible |= Q(user_id=value.user_id)
        return visible


class RoleAssignment(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.PROTECT, related_name="assignments"
    )
    client = models.ForeignKey(Client, on_delete=models.PROTECT, related_name="assignments")
    role = models.CharField(max_length=20, choices=ROLES)

    objects = RoleAssignmentManager()

    class Meta:
        db_table = "role_assignment"
        constraints = [
            models.UniqueConstraint(fields=["user", "client"], name="role_one_per_client"),
            models.CheckConstraint(
                condition=Q(role__in=[CLIENT_ADMIN, ENGINEER, VIEWER]), name="role_known"
            ),
        ]
