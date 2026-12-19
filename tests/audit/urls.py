"""Throwaway routes for exercising the request middleware."""

from django.core.exceptions import PermissionDenied
from django.http import Http404, HttpResponse
from django.urls import path

from fmon.clients.models import Client
from fmon.scope import platform_scope
from fmon.urls import urlpatterns as real_patterns


def _create():
    with platform_scope():
        Client.objects.create(name="Cedar Bakery")


def read(request, number):
    return HttpResponse("invented data")


def change(request):
    _create()
    return HttpResponse("changed")


def refused(request):
    _create()
    raise PermissionDenied


def missing(request):
    _create()
    raise Http404


def boom(request):
    _create()
    raise RuntimeError("invented failure")


def health(request):
    return HttpResponse(status=503 if request.GET.get("fail") else 200)


urlpatterns = [
    path("t/read/<int:number>", read),
    path("t/change", change),
    path("t/refused", refused),
    path("t/missing", missing),
    path("t/boom", boom),
    path("healthz", health),
    *[p for p in real_patterns if str(p.pattern) != "healthz"],
]
