"""Each view says who may use it. A route that says nothing is refused."""

from django.contrib.auth import logout
from django.core.exceptions import PermissionDenied
from django.shortcuts import redirect

from fmon.accounts import mfa, signin
from fmon.clients import permissions

ANYONE = "anyone"
# The password step is done; the second factor may not be.
AFTER_PASSWORD = "after_password"
SIGNED_IN = "signed_in"
# A permission name also means signed in; the view's service checks it against the client.
RULES = frozenset({ANYONE, AFTER_PASSWORD, SIGNED_IN, *permissions.TABLE})

# What someone with a temporary password can reach.
WHILE_PASSWORD_TEMPORARY = {"account", "logout"}


def access(rule):
    if rule not in RULES:
        raise ValueError(f"unknown access rule: {rule}")

    def declare(view):
        view.fmon_access = rule
        return view

    return declare


class AccessMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        return self.get_response(request)

    def process_view(self, request, view, args, kwargs):
        rule = getattr(view, "fmon_access", None)
        if rule not in RULES:
            raise PermissionDenied
        if rule == ANYONE:
            return None
        signed_in = request.user.is_authenticated
        pending = None if signed_in else signin.pending_user(request)
        if rule == AFTER_PASSWORD:
            return None if signed_in or pending else redirect("login")
        if pending:
            return redirect("mfa_verify" if mfa.is_enrolled(pending) else "mfa_setup")
        if not signed_in:
            return redirect("login")
        if not mfa.is_enrolled(request.user):
            logout(request)
            return redirect("login")
        url_name = request.resolver_match.url_name
        if request.user.must_change_password and url_name not in WHILE_PASSWORD_TEMPORARY:
            return redirect("account")
        return None
