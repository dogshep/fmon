from datetime import timedelta
from io import StringIO

import pytest
from axes.models import AccessAttempt
from django.core.management import call_command
from django.utils import timezone

from tests.accounts.helpers import code, enrol, entries, password_step, signed_in
from tests.conftest import make_user

pytestmark = pytest.mark.django_db

HERE = {"HTTP_X_FORWARDED_FOR": "192.0.2.10"}
ELSEWHERE = {"HTTP_X_FORWARDED_FOR": "198.51.100.20"}


@pytest.fixture
def user():
    return make_user("person@example.com")


def fail(client, user, times, **where):
    return [
        password_step(client, user, "wrong-invented-value", **where).status_code
        for _ in range(times)
    ]


def test_fifth_failure_blocks_that_account_and_address(client, user):
    enrol(user)
    assert fail(client, user, 5, **HERE) == [200, 200, 200, 200, 429]
    [locked] = entries("auth.locked")
    assert (locked.target_label, locked.source_ip) == (user.email, "192.0.2.10")
    assert password_step(client, user, **HERE).status_code == 429
    assert password_step(client, user, **ELSEWHERE).status_code == 302
    assert password_step(client, make_user("other@example.com"), **HERE).status_code == 302
    assert len(entries("auth.locked")) == 1


def test_block_ends_after_15_minutes(client, user):
    fail(client, user, 5, **HERE)
    AccessAttempt.objects.update(attempt_time=timezone.now() - timedelta(minutes=14))
    assert password_step(client, user, **HERE).status_code == 429
    AccessAttempt.objects.update(attempt_time=timezone.now() - timedelta(minutes=16))
    assert password_step(client, user, **HERE).status_code == 302


def test_second_factor_failures_count(client, user):
    secret = enrol(user)
    password_step(client, user)
    statuses = [client.post("/mfa/verify", {"code": "000000x"}).status_code for _ in range(5)]
    assert statuses == [200, 200, 200, 200, 429]
    assert client.post("/mfa/verify", {"code": code(secret)}).status_code == 429
    assert not signed_in(client)
    assert len(entries("auth.mfa_failed")) >= 5 and len(entries("auth.locked")) == 1


def test_password_success_does_not_reset_the_count(client, user):
    enrol(user)
    password_step(client, user)
    client.post("/mfa/verify", {"code": "000000x"})
    for _ in range(3):
        password_step(client, user)
        client.post("/mfa/verify", {"code": "000000x"})
    password_step(client, user)
    assert client.post("/mfa/verify", {"code": "000000x"}).status_code == 429


def test_unlock_clears_the_block(client, user):
    fail(client, user, 5)
    call_command("unlock", user.email, stdout=StringIO())
    assert password_step(client, user).status_code == 302
    [entry] = entries("user.unlocked")
    assert (entry.actor_type, entry.target_label) == ("console", user.email)
