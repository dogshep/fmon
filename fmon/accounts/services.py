"""Changes to accounts. Views and console commands call these, so each is recorded once."""

import uuid

from axes.utils import reset as clear_attempts
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import IntegrityError, connection, transaction
from django.db.models import Q

from fmon import scope
from fmon.audit.record import CONSOLE, record
from fmon.clients import permissions
from fmon.clients.models import ROLES, Client, RoleAssignment
from fmon.clients.permissions import ROLES_MANAGE
from fmon.scope import platform_scope

from . import mfa
from .models import User
from .sessions import end_user_sessions

# Any constants: each only has to be the same for every caller of its lock.
CREATE_ADMIN_LOCK = 4_607_817
LAST_ADMIN_LOCK = 4_607_818

ROLE_NAMES = dict(ROLES)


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
    _limit(actor, user)
    mfa.remove(user)
    end_user_sessions(user)
    record("user.reset", "success", actor=actor, target=user)


@transaction.atomic
def reset_password(user, password, *, actor):
    """Set a temporary password. The second factor stays."""
    _limit(actor, user, own_page="your account page")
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


# Administration from /users. Console commands pass CONSOLE as the actor, which is
# not limited; a signed-in administrator is.


def _is_person(actor):
    return isinstance(actor, User)


def is_user_admin(actor):
    """Platform administrators, and Client Administrators of at least one client."""
    if not _is_person(actor):
        return True
    value = scope.current()
    return actor.is_platform_admin or bool(value.admin_client_ids)


def require_user_admin(actor):
    if not is_user_admin(actor):
        permissions.refuse()


def _admin_clients():
    return scope.current().admin_client_ids


def _visible_users(actor):
    users = User.objects.all()
    if _is_person(actor) and not actor.is_platform_admin:
        users = users.filter(assignments__client_id__in=_admin_clients()).distinct()
    return users


def visible_users(actor, *, query="", client_id=None):
    """Platform administrators see everyone; others, users of the clients they administer."""
    require_user_admin(actor)
    users = _visible_users(actor)
    query = (query or "").strip()[:254]
    if query:
        users = users.filter(Q(email__icontains=query) | Q(display_name__icontains=query))
    if client_id:
        try:
            client_id = uuid.UUID(str(client_id))
        except ValueError:
            return []
        visible = Client.objects.filter(pk=client_id).exclude(status="removed").exists()
        if not visible or (not actor.is_platform_admin and client_id not in _admin_clients()):
            return []
        users = users.filter(assignments__client_id=client_id)
    return list(users.order_by("display_name", "email"))


def get_user(actor, user_id):
    """The account, if this administrator may see it; otherwise not found."""
    require_user_admin(actor)
    try:
        user_id = uuid.UUID(str(user_id))
    except ValueError:
        permissions.not_found()
    user = _visible_users(actor).filter(pk=user_id).first()
    if user is None:
        permissions.not_found()
    return user


def roles_of(actor, user):
    """The user's roles on clients this administrator manages."""
    assignments = RoleAssignment.objects.filter(user=user).exclude(client__status="removed")
    if not actor.is_platform_admin:
        assignments = assignments.filter(client_id__in=_admin_clients())
    return list(assignments.select_related("client").order_by("client__name"))


def role_clients(actor):
    """Clients where this administrator may give roles now."""
    clients = Client.objects.filter(status="active")
    if not actor.is_platform_admin:
        clients = clients.filter(pk__in=_admin_clients())
    return list(clients.order_by("name"))


def _limit(actor, target, own_page=None):
    """A Client Administrator may change only accounts wholly inside their clients."""
    if not _is_person(actor):
        return
    if target.pk == actor.pk:
        where = own_page or "another administrator"
        raise AccountError(f"You cannot do this to your own account here; use {where}.")
    if actor.is_platform_admin:
        return
    if not _visible_users(actor).filter(pk=target.pk).exists():
        permissions.not_found()
    if target.is_platform_admin or _has_other_clients(target):
        permissions.refuse()


def may_manage_account(actor, target):
    """Whether _limit would let this administrator disable, reset or set a password."""
    if target.pk == actor.pk:
        return False
    if actor.is_platform_admin:
        return True
    return not target.is_platform_admin and not _has_other_clients(target)


def _not_own_role(actor, user):
    """A Client Administrator cannot lower or remove their own role and lock themselves out."""
    if _is_person(actor) and not actor.is_platform_admin and user.pk == actor.pk:
        raise AccountError("You cannot change your own role; ask another administrator.")


def _has_other_clients(user):
    with connection.cursor() as cursor:
        cursor.execute("SELECT fmon_user_has_other_clients(%s)", [user.pk])
        return cursor.fetchone()[0]


def _clean_role(role):
    if role not in ROLE_NAMES:
        raise AccountError("Choose a role.")
    return role


def create_user(actor, *, email, display_name, password, client=None, role=None):
    """Create an account with a temporary password, and give it a role.

    For an email that already has an account, the account is left as it is and only
    the role is added. The caller answers both cases the same way, so a Client
    Administrator learns nothing about accounts outside their clients.
    """
    require_user_admin(actor)
    email, display_name = User.clean_email(email), " ".join((display_name or "").split())
    try:
        validate_email(email)
    except ValidationError:
        raise AccountError("Enter a valid email address.") from None
    if not display_name or len(display_name) > 150:
        raise AccountError("The name must be 1 to 150 characters.")
    if client is None and not actor.is_platform_admin:
        raise AccountError("Choose a client and a role.")
    if client is not None:
        _clean_role(role)
        permissions.check(actor, ROLES_MANAGE, client)
    check_new_password(password, User(email=email, display_name=display_name))

    user = User.objects.filter(email=email).first()
    if user is not None:
        # Take as long as creating one, so timing does not reveal which emails exist.
        User().set_password(password)
    else:
        try:
            with transaction.atomic():
                user = User.objects.create_user(
                    email, display_name, password, must_change_password=True
                )
        except IntegrityError:
            user = User.objects.get(email=email)
        else:
            # Platform-wide: only platform administrators see who was new.
            record("user.created", "success", actor=actor, target=user)
    if client is not None and not RoleAssignment.objects.filter(user=user, client=client).exists():
        RoleAssignment.objects.create(user=user, client=client, role=role)
        details = {"role": role}
        record("role.granted", "success", actor=actor, client=client, target=user, details=details)
    return user


def _lock_admins():
    with connection.cursor() as cursor:
        cursor.execute("SELECT pg_advisory_xact_lock(%s)", [LAST_ADMIN_LOCK])


def _is_last_admin(user):
    """Call with the lock held: the answer then holds until the transaction ends."""
    current = User.objects.get(pk=user.pk)
    if not (current.is_platform_admin and current.is_active):
        return False
    others = User.objects.filter(is_platform_admin=True, is_active=True).exclude(pk=user.pk)
    return not others.exists()


LAST_ADMIN = "The last active platform administrator cannot be {}."


def disable(actor, user):
    require_user_admin(actor)
    _limit(actor, user)
    with transaction.atomic():
        _lock_admins()
        last = _is_last_admin(user)
        if not last:
            User.objects.filter(pk=user.pk).update(is_active=False)
            user.is_active = False
            end_user_sessions(user)
            record("user.disabled", "success", actor=actor, target=user)
    if last:
        record("user.disabled", "refused", actor=actor, target=user, details={"last_admin": True})
        raise AccountError(LAST_ADMIN.format("disabled"))


def enable(actor, user):
    require_user_admin(actor)
    _limit(actor, user)
    User.objects.filter(pk=user.pk).update(is_active=True)
    user.is_active = True
    record("user.enabled", "success", actor=actor, target=user)


def reset(actor, user):
    """Remove the second factor and end sessions; the user enrols again."""
    require_user_admin(actor)
    reset_mfa(user, actor=actor)


def set_temporary_password(actor, user, password):
    require_user_admin(actor)
    reset_password(user, password, actor=actor)


def _assignment(user, client):
    return RoleAssignment.objects.filter(user=user, client=client).first()


def grant(actor, user, client, role):
    permissions.check(actor, ROLES_MANAGE, client)
    _clean_role(role)
    if _assignment(user, client) is not None:
        raise AccountError("They already have a role on that client; change it instead.")
    RoleAssignment.objects.create(user=user, client=client, role=role)
    details = {"role": role}
    record("role.granted", "success", actor=actor, client=client, target=user, details=details)


def change(actor, user, client, role):
    permissions.check(actor, ROLES_MANAGE, client)
    _not_own_role(actor, user)
    _clean_role(role)
    assignment = _assignment(user, client)
    if assignment is None:
        raise AccountError("They have no role on that client.")
    if assignment.role == role:
        return
    details = {"from": assignment.role, "to": role}
    assignment.role = role
    assignment.save(update_fields=["role"])
    record("role.changed", "success", actor=actor, client=client, target=user, details=details)


def revoke(actor, user, client):
    permissions.check(actor, ROLES_MANAGE, client)
    _not_own_role(actor, user)
    assignment = _assignment(user, client)
    if assignment is None:
        raise AccountError("They have no role on that client.")
    details = {"role": assignment.role}
    assignment.delete()
    record("role.revoked", "success", actor=actor, client=client, target=user, details=details)


PLATFORM_ROLE = {"role": "platform_admin"}


def promote(actor, user):
    if _is_person(actor) and not actor.is_platform_admin:
        permissions.refuse()
    if user.is_platform_admin:
        return
    User.objects.filter(pk=user.pk).update(is_platform_admin=True)
    user.is_platform_admin = True
    record("role.granted", "success", actor=actor, target=user, details=PLATFORM_ROLE)


def demote(actor, user):
    if _is_person(actor) and not actor.is_platform_admin:
        permissions.refuse()
    with transaction.atomic():
        _lock_admins()
        last = _is_last_admin(user)
        if not last and User.objects.filter(pk=user.pk, is_platform_admin=True).exists():
            User.objects.filter(pk=user.pk).update(is_platform_admin=False)
            user.is_platform_admin = False
            record("role.revoked", "success", actor=actor, target=user, details=PLATFORM_ROLE)
    if last:
        details = {**PLATFORM_ROLE, "last_admin": True}
        record("role.revoked", "refused", actor=actor, target=user, details=details)
        raise AccountError(LAST_ADMIN.format("demoted"))
