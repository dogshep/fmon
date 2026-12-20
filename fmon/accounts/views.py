from django.contrib.auth import logout, update_session_auth_hash
from django.db import transaction
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods, require_POST

from fmon.access import AFTER_PASSWORD, ANYONE, SIGNED_IN, access
from fmon.audit.record import record
from fmon.clients.permissions import ROLES_MANAGE

from . import mfa, services, signin
from .forms import CodeForm, LoginForm, PasswordForm

NO_MATCH = "That email and password do not match an active account."


def _blocked(request):
    response = render(request, "accounts/locked.html", status=429)
    response.fmon_keep = True
    return response


def _failed(request, template, context):
    response = render(request, template, context)
    response.fmon_keep = True
    return response


@access(ANYONE)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("password")
@sensitive_variables()
def login(request):
    form = LoginForm(request.POST or None)
    error = None
    if request.method == "POST" and form.is_valid():
        email = form.cleaned_data["email"]
        if not signin.is_email(email):
            # No account can match it, and it may be a password in the wrong box.
            signin.record_unreadable()
            error = NO_MATCH
        elif signin.is_blocked(request, email):
            signin.record_blocked(email, "auth.login_failed")
            return _blocked(request)
        else:
            user = signin.check_password(email, form.cleaned_data["password"])
            if user:
                signin.begin(request, user)
                return redirect("mfa_verify" if mfa.is_enrolled(user) else "mfa_setup")
            if signin.count_failure(request, email, "auth.login_failed"):
                return _blocked(request)
            error = NO_MATCH
    return _failed(request, "accounts/login.html", {"form": form, "error": error})


@access(AFTER_PASSWORD)
@require_POST
def logout_view(request):
    user = request.user if request.user.is_authenticated else signin.pending_user(request)
    record("auth.logout", "success", actor=user, target=user)
    logout(request)
    return redirect("login")


@access(AFTER_PASSWORD)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("code")
@sensitive_variables()
def mfa_setup(request):
    user = signin.pending_user(request)
    if user is None:
        return redirect("account")
    if mfa.is_enrolled(user):
        return redirect("mfa_verify")
    factor = mfa.enrolment(user)
    secret = mfa.factor_secret(factor)
    form = CodeForm(request.POST or None)
    error = None
    if request.method == "POST" and form.is_valid():
        if signin.is_blocked(request, user.email):
            signin.record_blocked(user.email, "auth.mfa_failed", user)
            return _blocked(request)
        with transaction.atomic():
            accepted = mfa.verify_totp(factor, form.cleaned_data["code"])
            if accepted:
                factor.confirmed_at = timezone.now()
                factor.save(update_fields=["confirmed_at"])
                codes = mfa.new_recovery_codes(user)
                record("auth.mfa_enrolled", "success", actor=user, target=user)
                signin.complete(request, user)
        if accepted:
            return render(request, "accounts/recovery_codes.html", {"codes": codes})
        if signin.count_failure(request, user.email, "auth.mfa_failed", user):
            return _blocked(request)
        error = "That code is not correct."
    context = {"form": form, "error": error, "secret": secret, "qr": mfa.qr_svg(user, secret)}
    return _failed(request, "accounts/mfa_setup.html", context)


@access(AFTER_PASSWORD)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("code")
@sensitive_variables()
def mfa_verify(request):
    user = signin.pending_user(request)
    if user is None:
        return redirect("account")
    if not mfa.is_enrolled(user):
        return redirect("mfa_setup")
    form = CodeForm(request.POST or None)
    error = None
    if request.method == "POST" and form.is_valid():
        if signin.is_blocked(request, user.email):
            signin.record_blocked(user.email, "auth.mfa_failed", user)
            return _blocked(request)
        value = form.cleaned_data["code"].strip()
        if value.replace(" ", "").isdigit():
            accepted = mfa.verify_totp(mfa.factor_of(user), value)
        else:
            accepted = mfa.use_recovery_code(user, value)
            if accepted:
                record("auth.recovery_code_used", "success", actor=user, target=user)
        if accepted:
            signin.complete(request, user)
            return redirect("account")
        if signin.count_failure(request, user.email, "auth.mfa_failed", user):
            return _blocked(request)
        error = "That code is not correct."
    return _failed(request, "accounts/mfa_verify.html", {"form": form, "error": error})


@access(SIGNED_IN)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("current_password", "new_password", "confirm")
@sensitive_variables()
def account(request):
    user = request.user
    action = request.POST.get("action")
    if action == "codes":
        codes = mfa.new_recovery_codes(user)
        record("auth.recovery_codes_created", "success", actor=user, target=user)
        return render(request, "accounts/recovery_codes.html", {"codes": codes})
    # A borrowed session must not be a way to guess the password without limit.
    if action == "password" and signin.is_blocked(request, user.email):
        signin.record_blocked(user.email, "auth.login_failed", user)
        logout(request)
        return _blocked(request)
    form = PasswordForm(user, request.POST if action == "password" else None)
    if form.is_valid():
        services.change_password(
            user, form.cleaned_data["new_password"], keep_session=request.session.session_key
        )
        update_session_auth_hash(request, user)
        return redirect("account")
    if form.has_error("current_password", "wrong"):
        if signin.count_failure(request, user.email, "auth.login_failed", user):
            logout(request)
            return _blocked(request)
        return _failed(request, "accounts/account.html", {"form": form})
    return render(request, "accounts/account.html", {"form": form})


# Account administration. The services check every permission; these only show pages.


def _client_from(request, actor):
    """The client named in the form, if the actor may manage roles there."""
    from fmon.clients import services as client_services

    return client_services.get(actor, request.POST.get("client", ""), ROLES_MANAGE)


@access(ROLES_MANAGE)
@require_http_methods(["GET"])
def user_list(request):
    actor = request.user
    query, client_id = request.GET.get("q", ""), request.GET.get("client", "")
    context = {
        "people": services.visible_users(actor, query=query, client_id=client_id),
        "query": query,
        "client_id": client_id,
        "clients": services.role_clients(actor),
    }
    return render(request, "accounts/users/list.html", context)


@access(ROLES_MANAGE)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("password")
@sensitive_variables()
def user_new(request):
    actor = request.user
    services.require_user_admin(actor)
    form = request.POST
    error = None
    if request.method == "POST":
        client = _client_from(request, actor) if form.get("client") else None
        try:
            services.create_user(
                actor,
                email=form.get("email", ""),
                display_name=form.get("display_name", ""),
                password=form.get("password", ""),
                client=client,
                role=form.get("role"),
            )
        except services.AccountError as problem:
            error = str(problem)
        else:
            context = {
                "email": services.User.clean_email(form.get("email")),
                "client": client,
                "role": services.ROLE_NAMES.get(form.get("role")),
            }
            return render(request, "accounts/users/created.html", context)
    context = {
        "error": error,
        "email": form.get("email", ""),
        "display_name": form.get("display_name", ""),
        "client_id": form.get("client", ""),
        "role": form.get("role", ""),
        "clients": services.role_clients(actor),
        "roles": services.ROLE_NAMES.items(),
        "platform": actor.is_platform_admin,
    }
    return render(request, "accounts/users/new.html", context)


def _change(request, actor, person, action):
    form = request.POST
    if action == "disable":
        services.disable(actor, person)
    elif action == "enable":
        services.enable(actor, person)
    elif action == "reset":
        services.reset(actor, person)
    elif action == "password":
        services.set_temporary_password(actor, person, form.get("password", ""))
    elif action == "promote":
        services.promote(actor, person)
    elif action == "demote":
        services.demote(actor, person)
    elif action in ("grant", "change", "revoke"):
        client = _client_from(request, actor)
        if action == "revoke":
            services.revoke(actor, person, client)
        else:
            getattr(services, action)(actor, person, client, form.get("role"))
    else:
        raise services.AccountError("Choose an action.")


@access(ROLES_MANAGE)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("password")
@sensitive_variables()
def user_detail(request, user_id):
    actor = request.user
    person = services.get_user(actor, user_id)
    error = None
    if request.method == "POST":
        try:
            _change(request, actor, person, request.POST.get("action", ""))
        except services.AccountError as problem:
            error = str(problem)
        else:
            return redirect("user", person.pk)
    context = {
        "person": person,
        "enrolled": mfa.is_enrolled(person),
        "assignments": services.roles_of(actor, person),
        "clients": services.role_clients(actor),
        "roles": services.ROLE_NAMES.items(),
        "platform": actor.is_platform_admin,
        "is_self": person.pk == actor.pk,
        "own_roles_locked": person.pk == actor.pk and not actor.is_platform_admin,
        "manage_account": services.may_manage_account(actor, person),
        "error": error,
    }
    return render(request, "accounts/users/detail.html", context)
