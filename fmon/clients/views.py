"""Client pages. Each view calls a service, which checks the permission (FR-016)."""

from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods, require_POST

from fmon.access import SIGNED_IN, access
from fmon.credentials import services as credential_services

from . import permissions as p
from . import services
from .services import ClientError


def _actions(user, client):
    return {
        "rename": p.allows(user, p.CLIENT_RENAME, client),
        "archive": p.allows(user, p.CLIENT_ARCHIVE, client),
        "remove": p.allows(user, p.CLIENT_REMOVE, client),
    }


@access(SIGNED_IN)
@require_http_methods(["GET"])
def client_list(request):
    query = request.GET.get("q", "")
    archived = request.GET.get("archived") == "1"
    context = {
        "clients": services.visible(request.user, query=query, archived=archived),
        "query": query,
        "archived": archived,
        "can_create": p.allows(request.user, p.CLIENT_CREATE),
    }
    return render(request, "clients/list.html", context)


@access(p.CLIENT_CREATE)
@require_http_methods(["GET", "POST"])
def client_new(request):
    p.check(request.user, p.CLIENT_CREATE)
    error = None
    name = request.POST.get("name", "")
    if request.method == "POST":
        try:
            client = services.create(request.user, name)
            return redirect("client", client.pk)
        except ClientError as problem:
            error = str(problem)
    return render(request, "clients/new.html", {"name": name, "error": error})


@access(p.CLIENT_VIEW)
@require_http_methods(["GET"])
def client_detail(request, client_id):
    client = services.get(request.user, client_id)
    context = {
        "client": client,
        "assignments": services.assignments(request.user, client),
        "actions": _actions(request.user, client),
    }
    return render(request, "clients/detail.html", context)


@access(p.CLIENT_RENAME)
@require_http_methods(["GET", "POST"])
def client_rename(request, client_id):
    client = services.get(request.user, client_id, p.CLIENT_RENAME)
    error = None
    name = request.POST.get("name", client.name)
    if request.method == "POST":
        try:
            services.rename(request.user, client, name)
            return redirect("client", client.pk)
        except ClientError as problem:
            error = str(problem)
    return render(request, "clients/rename.html", {"client": client, "name": name, "error": error})


def _state_change(request, client_id, change):
    client = services.get(request.user, client_id, p.CLIENT_ARCHIVE)
    try:
        change(request.user, client)
    except ClientError as problem:
        context = {
            "client": client,
            "assignments": services.assignments(request.user, client),
            "actions": _actions(request.user, client),
            "message": str(problem),
        }
        return render(request, "clients/detail.html", context)
    return redirect("client", client.pk)


@access(p.CLIENT_ARCHIVE)
@require_http_methods(["GET", "POST"])
def client_archive(request, client_id):
    """GET asks for confirmation; POST archives."""
    if request.method == "POST":
        return _state_change(request, client_id, services.archive)
    client = services.get(request.user, client_id, p.CLIENT_ARCHIVE)
    if client.status != "active":
        return redirect("client", client.pk)
    context = {"client": client, "assignments": services.assignments(request.user, client)}
    return render(request, "clients/archive.html", context)


@access(p.CLIENT_ARCHIVE)
@require_POST
def client_restore(request, client_id):
    return _state_change(request, client_id, services.restore)


@access(p.CLIENT_REMOVE)
@require_http_methods(["GET", "POST"])
def client_remove(request, client_id):
    client = services.get(request.user, client_id, p.CLIENT_REMOVE)
    error = None
    if request.method == "POST":
        try:
            services.remove(request.user, client, request.POST.get("confirm_name", ""))
            return redirect("clients")
        except ClientError as problem:
            error = str(problem)
    context = {
        "client": client,
        "error": error,
        "assignments": services.assignments(request.user, client),
        "credentials": credential_services.listing(request.user, client),
    }
    return render(request, "clients/remove.html", context)
