"""Invented credentials for tests."""

from fmon.credentials.models import Credential
from fmon.scope import platform_scope

SECRET = "invented-Zq7#device-secret-Plover"


def stored(client):
    with platform_scope():
        return list(Credential.objects.filter(client=client).order_by("name"))


def url(client, *parts):
    return "/".join([f"/clients/{client.pk}/credentials", *(str(p) for p in parts)])


def form(**changes):
    return {
        "name": "Edge firewall",
        "type": "username_password",
        "username": "fmon-reader",
        "secret": SECRET,
        **changes,
    }
