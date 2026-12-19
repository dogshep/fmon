"""Changes to accounts. Views and console commands call these, so each is recorded once."""

from axes.utils import reset as clear_attempts
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import connection, transaction

from fmon.audit.record import CONSOLE, record
from fmon.clients.models import Client
from fmon.scope import platform_scope

from . import mfa
from .models import User
from .sessions import end_user_sessions

# Any constant: it only has to be the same for every run of create-admin.
CREATE_ADMIN_LOCK = 4_607_817


class AccountError(Exception):
    pass


def find_user(email):
    user = User.objects.filter(email=User.clean_email(email)).first()
    if user is None:
        raise AccountError("no account has that email")
    return user


def check_new_password(password, user):
    try:
        validate_password(password, user)
    except ValidationError as error:
        raise AccountError(" ".join(error.messages)) from None


def create_admin(email, display_name, client_name, password):
    """The first platform administrator and client. Refused once any user exists."""
    email, display_name = User.clean_email(email), display_name.strip()
    client_name = client_name.strip()
    try:
        validate_email(email)
    except ValidationError:
        raise AccountError("that is not an email address") from None
    for label, value in (("name", display_name), ("client name", client_name)):
        if not value or len(value) > 150:
            raise AccountError(f"the {label} must be 1 to 150 characters")
    check_new_password(password, User(email=email, display_name=display_name))

    with platform_scope():
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_advisory_xact_lock(%s)", [CREATE_ADMIN_LOCK])
        created = not User.objects.exists()
        if created:
            user = User.objects.create_user(email, display_name, password, is_platform_admin=True)
            client = Client.objects.create(name=client_name)
            record("user.created", "success", actor=CONSOLE, target=user)
            record("client.created", "success", actor=CONSOLE, client=client, target=client)
    if not created:
        record("user.created", "refused", actor=CONSOLE, target=("user", "", email))
        raise AccountError("FMON is already set up")
    return user


@transaction.atomic
def reset_mfa(user, *, actor):
    mfa.remove(user)
    end_user_sessions(user)
    record("user.reset", "success", actor=actor, target=user)


@transaction.atomic
def reset_password(user, password, *, actor):
    """Set a temporary password. The second factor stays."""
    check_new_password(password, user)
    user.set_password(password)
    user.must_change_password = True
    user.save(update_fields=["password", "must_change_password"])
    end_user_sessions(user)
    clear_attempts(username=user.email)
    record("user.password_reset", "success", actor=actor, target=user)


@transaction.atomic
def unlock(user, *, actor):
    clear_attempts(username=user.email)
    record("user.unlocked", "success", actor=actor, target=user)


@transaction.atomic
def change_password(user, password, *, keep_session):
    user.set_password(password)
    user.must_change_password = False
    user.save(update_fields=["password", "must_change_password"])
    end_user_sessions(user, keep=keep_session)
    record("auth.password_changed", "success", actor=user, target=user)
