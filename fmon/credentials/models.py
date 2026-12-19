import uuid

from django.db import models
from django.db.models import Q
from django.db.models.functions import Lower

from fmon.scope import ScopedManager

USERNAME_PASSWORD = "username_password"
API_TOKEN = "api_token"
TYPES = [(USERNAME_PASSWORD, "Username and password"), (API_TOKEN, "API token")]


class CredentialManager(ScopedManager):
    def scope_filter(self, value):
        return Q(client_id__in=value.client_ids)


class Credential(models.Model):
    """A secret for reaching a client's firewalls or platforms. Never shown again."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    # A database trigger rejects moving a credential to another client.
    client = models.ForeignKey(
        "clients.Client", on_delete=models.PROTECT, related_name="credentials"
    )
    name = models.CharField(max_length=150)
    type = models.CharField(max_length=20, choices=TYPES)
    username = models.CharField(max_length=150, blank=True)
    ciphertext = models.BinaryField()
    nonce = models.BinaryField()
    key_id = models.CharField(max_length=32)
    created_at = models.DateTimeField(auto_now_add=True)
    replaced_at = models.DateTimeField(null=True)

    objects = CredentialManager()

    class Meta:
        db_table = "credential"
        constraints = [
            models.UniqueConstraint("client", Lower("name"), name="credential_name_per_client"),
            models.CheckConstraint(
                condition=Q(type__in=[USERNAME_PASSWORD, API_TOKEN]), name="credential_type"
            ),
            models.CheckConstraint(
                condition=Q(type=USERNAME_PASSWORD) | Q(username=""),
                name="credential_username_only_with_password",
            ),
        ]

    def __str__(self):
        return self.name
