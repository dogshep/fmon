import hashlib
import logging
import re
import time
from datetime import timedelta

import pytest
from django.conf import settings
from django.db import connection
from django.utils import timezone

from fmon.accounts import mfa
from fmon.accounts.models import Session
from fmon.scope import platform_scope
from tests.accounts.helpers import code, enrol, password_step, sign_in, signed_in
from tests.conftest import PASSWORD, make_user

pytestmark = pytest.mark.django_db


@pytest.fixture
def user():
    return make_user("person@example.com")


def dump():
    with platform_scope(), connection.cursor() as cursor:
        cursor.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")
        tables = [row[0] for row in cursor.fetchall()]
        text = []
        for table in tables:
            cursor.execute(f'SELECT t::text FROM "{table}" t')
            text += [row[0] for row in cursor.fetchall()]
    return "\n".join(text)


def test_nothing_secret_is_stored_or_logged(client, user, caplog):
    caplog.set_level(logging.DEBUG)
    password_step(client, user, "wrong-invented-password-value")
    password_step(client, user)
    client.get("/mfa/setup")
    seed = mfa.factor_secret(mfa.factor_of(user))
    used = code(seed)
    client.post("/mfa/setup", {"code": "999999x-invented-bad-code"})
    page = client.post("/mfa/setup", {"code": used}).content.decode()
    recovery = re.findall(r"<code>([A-Z2-7-]{19})</code>", page)
    assert len(recovery) == 10
    session_key = client.cookies["sessionid"].value

    stored, logged = dump(), caplog.text
    secrets = [PASSWORD, "wrong-invented-password-value", seed, session_key, "999999x-invented"]
    secrets += recovery + [value.replace("-", "") for value in recovery]
    for secret in secrets:
        assert secret not in stored
    # SQL debug logging is off in settings, so the logs hold no parameters either.
    for secret in secrets:
        assert secret not in logged


def test_how_secrets_are_stored(client, user):
    sign_in(client, user, enrol(user))
    user.refresh_from_db()
    assert user.password.startswith("argon2$")
    factor = mfa.factor_of(user)
    assert mfa.factor_secret(factor).encode() not in bytes(factor.ciphertext)
    codes = mfa.new_recovery_codes(user)
    assert all(len(row.code_hash) == 64 for row in user.recovery_codes.all())
    assert codes[0] not in {row.code_hash for row in user.recovery_codes.all()}
    cookie = client.cookies["sessionid"].value
    [session] = Session.objects.all()
    assert session.session_key == hashlib.sha256(cookie.encode()).hexdigest() != cookie
    assert session.user_id == user.pk


def test_cookie_flags(client, user):
    client.get("/login")
    response = password_step(client, user)
    session = response.cookies["sessionid"]
    assert session["secure"] and session["httponly"] and session["samesite"] == "Lax"
    assert client.cookies["csrftoken"]["secure"]


def test_idle_and_maximum_session_length(client, user):
    assert settings.SESSION_COOKIE_AGE == 30 * 60
    secret = enrol(user)
    sign_in(client, user, secret)
    [row] = Session.objects.all()
    assert abs(row.expire_date - timezone.now() - timedelta(minutes=30)) < timedelta(minutes=1)
    Session.objects.update(expire_date=timezone.now() - timedelta(seconds=1))
    assert not signed_in(client)

    sign_in(client, user, secret, offset=1)
    session = client.session
    session["fmon_started"] = time.time() - 12 * 3600 - 1
    session.save()
    assert not signed_in(client)


def test_error_page_shows_no_secret(client, user, monkeypatch, caplog):
    from fmon.accounts import views

    def explode(*args, **kwargs):
        raise RuntimeError(f"invented failure {PASSWORD}")

    monkeypatch.setattr(views.signin, "check_password", explode)
    client.raise_request_exception = False
    response = password_step(client, user)
    assert response.status_code == 500
    assert PASSWORD not in response.content.decode()
    # What FMON logs names the error and where it happened, never the exception's text.
    ours = [record.getMessage() for record in caplog.records if record.name == "fmon"]
    assert ours and all(PASSWORD not in message for message in ours)
    # Django's own logs, which do include it, are thrown away.
    for name in ("django.request", "django.server"):
        logger = logging.getLogger(name)
        handlers = [h for h in logger.handlers if not type(h).__module__.startswith("_pytest")]
        assert [type(h) for h in handlers] == [logging.NullHandler] and not logger.propagate
