"""Credential pages. No page is ever given a saved secret, and no form is re-filled with one."""

from django.shortcuts import redirect, render
from django.views.decorators.cache import never_cache
from django.views.decorators.debug import sensitive_post_parameters, sensitive_variables
from django.views.decorators.http import require_http_methods

from fmon.access import access
from fmon.clients import permissions as p
from fmon.clients import services as client_services

from . import services
from .models import USERNAME_PASSWORD
from .services import CredentialError


@access(p.CREDENTIAL_VIEW)
@require_http_methods(["GET"])
def credential_list(request, client_id):
    client = client_services.get(request.user, client_id, p.CREDENTIAL_VIEW)
    context = {
        "client": client,
        "credentials": services.listing(request.user, client),
        "can_manage": p.allows(request.user, p.CREDENTIAL_MANAGE, client),
    }
    return render(request, "credentials/list.html", context)


@access(p.CREDENTIAL_MANAGE)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("secret")
@sensitive_variables()
def credential_new(request, client_id):
    client = client_services.get(request.user, client_id, p.CREDENTIAL_MANAGE)
    fields = {key: request.POST.get(key, "") for key in ("name", "type", "username")}
    error = None
    if request.method == "POST":
        try:
            services.add(request.user, client, secret=request.POST.get("secret", ""), **fields)
            return redirect("credentials", client.pk)
        except CredentialError as problem:
            error = str(problem)
    context = {"client": client, "error": error, "types": services.TYPES, **fields}
    return render(request, "credentials/new.html", context)


@access(p.CREDENTIAL_MANAGE)
@never_cache
@require_http_methods(["GET", "POST"])
@sensitive_post_parameters("secret")
@sensitive_variables()
def credential_replace(request, client_id, credential_id):
    client = client_services.get(request.user, client_id, p.CREDENTIAL_MANAGE)
    credential = services.get(client, credential_id)
    username = request.POST.get("username", credential.username)
    error = None
    if request.method == "POST":
        try:
            services.replace(
                request.user,
                client,
                credential,
                username=username,
                secret=request.POST.get("secret", ""),
            )
            return redirect("credentials", client.pk)
        except CredentialError as problem:
            error = str(problem)
    context = {
        "client": client,
        "credential": credential,
        "has_username": credential.type == USERNAME_PASSWORD,
        "username": username,
        "error": error,
    }
    return render(request, "credentials/replace.html", context)


@access(p.CREDENTIAL_MANAGE)
@require_http_methods(["GET", "POST"])
def credential_delete(request, client_id, credential_id):
    client = client_services.get(request.user, client_id, p.CREDENTIAL_MANAGE)
    credential = services.get(client, credential_id)
    if request.method == "POST":
        services.delete(request.user, client, credential)
        return redirect("credentials", client.pk)
    return render(request, "credentials/delete.html", {"client": client, "credential": credential})
