import time

import pyotp
from django.utils import timezone

from fmon.accounts import mfa
from fmon.audit.models import AuditEntry
from fmon.scope import platform_scope
from tests.conftest import PASSWORD


def enrol(user):
    factor = mfa.enrolment(user)
    factor.confirmed_at = timezone.now()
    factor.save(update_fields=["confirmed_at"])
    return mfa.factor_secret(factor)


def code(secret, offset=0):
    return pyotp.TOTP(secret).at(int(time.time()), counter_offset=offset)


def password_step(browser, user, password=PASSWORD, **extra):
    return browser.post("/login", {"email": user.email, "password": password}, **extra)


def sign_in(browser, user, secret, offset=0):
    password_step(browser, user)
    return browser.post("/mfa/verify", {"code": code(secret, offset)})


def signed_in(browser):
    response = browser.get("/account")
    return response.status_code == 200


def actions():
    with platform_scope():
        return [
            e.action for e in AuditEntry.objects.exclude(action="request").order_by("occurred_at")
        ]


def entries(action):
    with platform_scope():
        return list(AuditEntry.objects.filter(action=action))
