"""The two steps of signing in, and the block on repeated failures.

Nobody is signed in until the second factor is accepted; before that the session
only remembers who passed the password step.
"""

import time

from axes.handlers.proxy import AxesProxyHandler
from axes.signals import user_locked_out
from django.contrib.auth import login
from django.contrib.auth.signals import user_login_failed
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.dispatch import receiver
from django.utils.crypto import constant_time_compare

from fmon.audit.record import record

from .models import User
from .sessions import PENDING, STARTED

PENDING_SECONDS = 10 * 60


def _credentials(email):
    return {"email": User.clean_email(email)[:254]}


def is_email(text):
    try:
        validate_email(User.clean_email(text))
    except ValidationError:
        return False
    return True


def record_unreadable():
    """A failed sign-in whose email field held something else. The text is not kept."""
    record("auth.login_failed", "failed", actor=None, target=("user", "", "(not an email)"))


def is_blocked(request, email):
    return not AxesProxyHandler.is_allowed(request, _credentials(email))


def count_failure(request, email, action, user=None):
    """Record a failed step and count it; return True if this one starts a block."""
    record(action, "failed", actor=None, target=_target(email, user))
    user_login_failed.send(sender=__name__, credentials=_credentials(email), request=request)
    return getattr(request, "axes_locked_out", False)


def record_blocked(email, action, user=None):
    record(action, "refused", actor=None, target=_target(email, user))


def _target(email, user):
    return ("user", user.pk if user else "", User.clean_email(email)[:254])


@receiver(user_locked_out)
def record_lockout(sender, request, username, **kwargs):
    record("auth.locked", "refused", actor=None, target=("user", "", username or ""))


def check_password(email, password):
    """The active user with this email and password, or None."""
    user = User.objects.filter(email=User.clean_email(email)).first()
    if user is None:
        # Take as long as a real check, so timing does not reveal which emails exist.
        User().set_password(password)
        return None
    return user if user.check_password(password) and user.is_active else None


def begin(request, user):
    request.session.flush()
    request.session[PENDING] = {
        "user": str(user.pk),
        "at": time.time(),
        "hash": user.get_session_auth_hash(),
    }


def pending_user(request):
    """Who has passed the password step recently, if the account is unchanged since."""
    data = request.session.get(PENDING)
    if not data or time.time() - data["at"] > PENDING_SECONDS:
        return None
    user = User.objects.filter(pk=data["user"], is_active=True).first()
    if user and constant_time_compare(data["hash"], user.get_session_auth_hash()):
        return user
    return None


def complete(request, user):
    request.session.pop(PENDING, None)
    login(request, user)
    request.session[STARTED] = time.time()
    record("auth.login", "success", actor=user, target=user)
