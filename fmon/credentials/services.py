"""Credentials of one client. Secrets go in and are never handed back to a page.

As in the client services: check the permission, change, record, all in the
caller's transaction.
"""

import uuid

from django.db import IntegrityError, transaction
from django.utils import timezone
from django.views.decorators.debug import sensitive_variables

from fmon.audit.record import record
from fmon.clients import permissions
from fmon.clients.permissions import CREDENTIAL_MANAGE, CREDENTIAL_VIEW
from fmon.crypto.cipher import encrypt

from .models import TYPES, USERNAME_PASSWORD, Credential

NAME_LENGTH = 150
SECRET_LENGTH = 4096
TYPE_NAMES = dict(TYPES)


class CredentialError(Exception):
    """A request that is allowed but cannot be done as asked. Shown to the user."""


def record_id(credential):
    """What a secret's encryption is bound to, with the client ID."""
    return f"credential:{credential.id}"


def _clean_username(type, username):
    username = (username or "").strip()
    if type != USERNAME_PASSWORD:
        if username:
            raise CredentialError("Only a username and password credential has a username.")
    elif not username or len(username) > NAME_LENGTH:
        raise CredentialError(f"The username must be 1 to {NAME_LENGTH} characters.")
    return username


@sensitive_variables()
def _seal(credential, secret):
    """Encrypt the secret into the credential. Spaces are part of a secret."""
    if not secret or len(secret) > SECRET_LENGTH:
        raise CredentialError(f"The secret must be 1 to {SECRET_LENGTH} characters.")
    value = encrypt(
        secret.encode(), client_id=credential.client_id, record_id=record_id(credential)
    )
    credential.ciphertext = value.ciphertext
    credential.nonce = value.nonce
    credential.key_id = value.key_id


def _record(action, user, client, credential):
    details = {"type": credential.type}
    record(action, "success", actor=user, client=client, target=credential, details=details)


def listing(user, client):
    permissions.check(user, CREDENTIAL_VIEW, client)
    return list(Credential.objects.filter(client=client).order_by("name"))


def get(client, credential_id):
    """A credential of this client. One of another client does not exist here."""
    try:
        credential_id = uuid.UUID(str(credential_id))
    except ValueError:
        permissions.not_found()
    credential = Credential.objects.filter(client=client, pk=credential_id).first()
    if credential is None:
        permissions.not_found()
    return credential


@sensitive_variables()
def add(user, client, *, name, type, secret, username=""):
    permissions.check(user, CREDENTIAL_MANAGE, client)
    name = " ".join((name or "").split())
    if not name or len(name) > NAME_LENGTH:
        raise CredentialError(f"The name must be 1 to {NAME_LENGTH} characters.")
    if type not in TYPE_NAMES:
        raise CredentialError("Choose a type.")
    credential = Credential(
        client=client, name=name, type=type, username=_clean_username(type, username)
    )
    _seal(credential, secret)
    try:
        with transaction.atomic():
            credential.save(force_insert=True)
    except IntegrityError:
        raise CredentialError("This client already has a credential with that name.") from None
    _record("credential.created", user, client, credential)
    return credential


@sensitive_variables()
def replace(user, client, credential, *, secret, username=""):
    """Overwrite the secret. The old one is not kept."""
    permissions.check(user, CREDENTIAL_MANAGE, client)
    credential = get(client, credential.pk)
    credential.username = _clean_username(credential.type, username)
    _seal(credential, secret)
    credential.replaced_at = timezone.now()
    fields = ["username", "ciphertext", "nonce", "key_id", "replaced_at"]
    credential.save(update_fields=fields)
    _record("credential.replaced", user, client, credential)
    return credential


def delete(user, client, credential):
    permissions.check(user, CREDENTIAL_MANAGE, client)
    credential = get(client, credential.pk)
    _record("credential.deleted", user, client, credential)
    credential.delete()


def delete_all(user, client):
    """For removing a client, whose archived state refuses ordinary changes."""
    permissions.check(user, permissions.CLIENT_REMOVE, client)
    credentials = list(Credential.objects.filter(client=client))
    for credential in credentials:
        _record("credential.deleted", user, client, credential)
        credential.delete()
    return len(credentials)
