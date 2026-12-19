from io import StringIO

import pytest
from django.core.management import CommandError, call_command

from fmon.accounts import mfa
from tests.accounts.helpers import enrol, entries, password_step, sign_in, signed_in
from tests.conftest import PASSWORD, make_user

pytestmark = pytest.mark.django_db

TEMPORARY = "temporary-invented-passphrase-9"


@pytest.fixture
def user():
    return make_user("person@example.com")


def reset_password(email, password, **extra):
    call_command(
        "reset_password", email, stdin=StringIO(password + "\n"), stdout=StringIO(), **extra
    )


def test_reset_mfa_removes_the_factor_and_ends_sessions(client, user):
    sign_in(client, user, enrol(user))
    mfa.new_recovery_codes(user)
    call_command("reset_mfa", user.email, stdout=StringIO())
    assert mfa.factor_of(user) is None and not user.recovery_codes.exists()
    assert not signed_in(client)
    assert password_step(client, user).url == "/mfa/setup"
    [entry] = entries("user.reset")
    assert (entry.actor_type, entry.target_label) == ("console", user.email)


def test_reset_password(client, user):
    secret = enrol(user)
    sign_in(client, user, secret)
    for _ in range(5):
        password_step(client, user, "wrong-invented-value")
    reset_password(user.email, TEMPORARY)
    user.refresh_from_db()
    assert user.check_password(TEMPORARY) and user.must_change_password
    assert mfa.factor_secret(mfa.factor_of(user)) == secret
    assert not signed_in(client)
    assert password_step(client, user, TEMPORARY).url == "/mfa/verify"
    [entry] = entries("user.password_reset")
    assert TEMPORARY not in repr(entry.__dict__)


def test_reset_password_is_validated_and_never_an_argument(user):
    with pytest.raises(CommandError):
        reset_password(user.email, "short")
    with pytest.raises(TypeError):
        reset_password(user.email, TEMPORARY, password=TEMPORARY)
    user.refresh_from_db()
    assert user.check_password(PASSWORD)


@pytest.mark.parametrize("command", ["reset_mfa", "unlock"])
def test_unknown_email_fails(command):
    with pytest.raises(CommandError):
        call_command(command, "ghost@example.com", stdout=StringIO())
