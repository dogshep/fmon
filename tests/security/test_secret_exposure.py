"""A saved secret appears nowhere but, encrypted, in its own row (SC-004).

The CSV export does not exist yet; its test (T067) has to cover it.
"""

import base64
import logging

import pytest
from django.conf import settings
from django.db import connection

from fmon.credentials import services
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol
from tests.credentials.helpers import form, stored, url

pytestmark = pytest.mark.django_db

SECRET = "invented-Xk9$only-in-this-test-Marigold"
REPLACEMENT = "invented-Jb4!replacement-Kestrel"


def forms_of(secret):
    """As text, as bytea hex, and base64."""
    raw = secret.encode()
    return [secret, raw.hex(), base64.b64encode(raw).decode().rstrip("=")]


def dump():
    with platform_scope(), connection.cursor() as cursor:
        cursor.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        tables = [row[0] for row in cursor.fetchall()]
        assert {"credential", "audit_entry", "app_session"} <= set(tables)
        rows = []
        for table in tables:
            cursor.execute(f'SELECT t::text FROM "{table}" t')
            rows += [row[0] for row in cursor.fetchall()]
    return "\n".join(rows)


def written_logs(caplog):
    """What the configured handlers would write.

    pytest also captures loggers that do not propagate. Django's request logger holds
    exception text, and settings.LOGGING drops it, so that is checked rather than read.
    """
    dropped = settings.LOGGING["loggers"]["django.request"]
    assert dropped == {"handlers": ["discard"], "propagate": False}
    assert settings.LOGGING["handlers"]["discard"] == {"class": "logging.NullHandler"}
    formatter = logging.Formatter()
    records = [r for r in caplog.records if r.name != "django.request"]
    assert any(r.name == "fmon" for r in records)
    return "\n".join(formatter.format(r) for r in records)


def test_a_secret_appears_nowhere(client, users, clients, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    a, _ = clients
    enrol(users["engineer"])
    client.force_login(users["engineer"])
    client.raise_request_exception = False
    bodies = []

    def call(method, path, data=None, status=200):
        response = getattr(client, method)(path, data or {})
        assert response.status_code == status, (path, response.status_code)
        bodies.append(response.content.decode() + repr(dict(response.headers)))
        return response

    # Refused input: the secret field comes back empty.
    call("post", url(a, "new"), form(name="", secret=SECRET))
    call("post", url(a, "new"), form(type="api_token", secret=SECRET))
    call("post", url(a, "new"), form(secret=SECRET), status=302)
    call("post", url(a, "new"), form(secret=SECRET))  # the name is taken
    [credential] = stored(a)
    call("get", url(a))
    call("get", url(a, credential.pk, "replace"))
    call("post", url(a, credential.pk, "replace"), {"username": "", "secret": REPLACEMENT})
    call("post", url(a, credential.pk, "replace"), form(secret=REPLACEMENT), status=302)
    call("get", url(a, credential.pk, "delete"))

    # Failures with the secret in hand.
    def boom(*args, **kwargs):
        raise RuntimeError(f"invented failure holding {args!r} {kwargs!r}")

    with monkeypatch.context() as patch:
        patch.setattr(services, "record", boom)
        response = client.post(url(a, "new"), form(name="Second", secret=SECRET))
        assert response.status_code >= 500
        bodies.append(response.content.decode())
    with monkeypatch.context() as patch:
        patch.setattr(services, "encrypt", boom)
        response = client.post(url(a, "new"), form(name="Third", secret=SECRET))
        assert response.status_code >= 500
        bodies.append(response.content.decode())

    everything = "\n".join([*bodies, written_logs(caplog), dump()])
    assert "Edge firewall" in everything
    for secret in (SECRET, REPLACEMENT):
        assert [text for text in forms_of(secret) if text in everything] == []
