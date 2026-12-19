"""Gaps found by the constitution and security reviews of the foundation."""

from io import StringIO

import pytest
from axes.models import AccessAttempt
from django.core.management import CommandError, call_command
from django.test import Client as Browser

from tests.accounts.helpers import enrol, entries, password_step, sign_in, signed_in
from tests.conftest import PASSWORD, make_user

pytestmark = pytest.mark.django_db


@pytest.fixture
def user():
    return make_user("person@example.com")


@pytest.mark.parametrize(
    "command, action",
    [
        ("reset_mfa", "user.reset"),
        ("reset_password", "user.password_reset"),
        ("unlock", "user.unlocked"),
    ],
)
def test_a_console_command_that_fails_is_recorded(command, action):
    with pytest.raises(CommandError):
        call_command(command, "ghost@example.com", stdout=StringIO())
    [entry] = entries(action)
    assert (entry.actor_type, entry.outcome) == ("console", "failed")
    assert entry.target_label == "ghost@example.com"


def test_a_rejected_password_is_recorded_without_it(user):
    with pytest.raises(CommandError):
        call_command("reset_password", user.email, stdin=StringIO("Tiny-77\n"), stdout=StringIO())
    [entry] = entries("user.password_reset")
    assert entry.outcome == "failed"
    assert "Tiny-77" not in repr(entry.__dict__)


def test_text_that_is_not_an_email_is_never_stored(client):
    """A password typed into the email field must not reach the log."""
    typed = "Invented passphrase typed in the wrong box"
    response = client.post("/login", {"email": typed, "password": "x"})
    assert response.status_code == 200
    assert b"do not match an active account" in response.content
    [entry] = entries("auth.login_failed")
    assert typed.lower() not in repr(entry.__dict__).lower()
    assert not AccessAttempt.objects.exists()


def test_wrong_current_passwords_on_account_are_limited(client, user):
    sign_in(client, user, enrol(user))
    data = {
        "action": "password",
        "current_password": "wrong-invented-value",
        "new_password": "another-invented-passphrase-4",
        "confirm": "another-invented-passphrase-4",
    }
    statuses = [client.post("/account", data).status_code for _ in range(5)]
    assert statuses == [200, 200, 200, 200, 429]
    assert len(entries("auth.locked")) == 1
    assert not signed_in(client)
    assert password_step(client, user).status_code == 429
    user.refresh_from_db()
    assert user.check_password(PASSWORD)


def test_pages_are_not_cached(client, user):
    sign_in(client, user, enrol(user))
    assert "no-store" in client.get("/clients")["Cache-Control"]
    assert "no-store" not in client.get("/static/fmon.css").get("Cache-Control", "")


def test_csrf_failure_page_keeps_to_the_policy():
    response = Browser(enforce_csrf_checks=True).post("/login", {})
    assert response.status_code == 403
    assert b"<style" not in response.content
    assert b"reload" in response.content.lower()
