"""Feeds pages for Platform Administrators: source status, settings, refresh now, import.

The web app has no network: "refresh now" only asks the worker to refresh on its next pass,
and an import reads the uploaded file.
"""

from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from fmon import vendors
from fmon.access import access
from fmon.advisories.models import AdvisorySource, FeedSettings, RefreshRun
from fmon.audit.record import record
from fmon.clients import permissions as p
from fmon.matching.models import RecalcRequest

from . import settings as feed_settings
from .importing import MAX_UPLOAD, ImportRefused, import_file

RECENT_RUNS = 20


def _page(request, **extra):
    context = {
        "sources": AdvisorySource.objects.order_by("key"),
        "vendor_keys": vendors.keys(),
        "settings": FeedSettings.objects.get(id=1),
        "runs": RefreshRun.objects.select_related("started_by").order_by("-started_at")[
            :RECENT_RUNS
        ],
        "queue": RecalcRequest.objects.filter(taken_at=None).count(),
        **extra,
    }
    return render(request, "feeds/status.html", context, status=400 if "error" in extra else 200)


@access(p.FEEDS_MANAGE)
@require_http_methods(["GET"])
def feeds(request):
    p.check(request.user, p.FEEDS_MANAGE)
    return _page(request)


@access(p.FEEDS_MANAGE)
@require_http_methods(["POST"])
def feeds_settings(request):
    p.check(request.user, p.FEEDS_MANAGE)
    try:
        hours = int(request.POST.get("refresh_hours", ""))
    except ValueError:
        return _page(request, error="The refresh interval must be a whole number of hours.")
    try:
        feed_settings.change(
            request.user,
            refresh_hours=hours,
            nvd_key=request.POST.get("nvd_key", ""),
            remove_key=request.POST.get("remove_key") == "1",
        )
    except feed_settings.SettingsError as error:
        return _page(request, error=str(error))
    return _page(request, notice="Feed settings saved.")


@access(p.FEEDS_MANAGE)
@require_http_methods(["POST"])
def feeds_refresh(request):
    p.check(request.user, p.FEEDS_MANAGE)
    FeedSettings.objects.filter(id=1).update(next_refresh_at=timezone.now())
    record("feed.refresh_requested", "success", actor=request.user)
    return _page(request, notice="A refresh starts on the worker's next pass, within a minute.")


@access(p.FEEDS_MANAGE)
@require_http_methods(["GET", "POST"])
def feeds_import(request):
    p.check(request.user, p.FEEDS_MANAGE)
    if request.method == "GET":
        return render(request, "feeds/import.html")
    upload = request.FILES.get("file")
    if upload is None:
        return render(request, "feeds/import.html", {"error": "Choose a file."}, status=400)
    data = upload.read(MAX_UPLOAD + 1)
    try:
        outcome = import_file(upload.name, data, user=request.user)
    except ImportRefused as error:
        return render(request, "feeds/import.html", {"error": str(error)}, status=400)
    return render(request, "feeds/import.html", {"outcome": outcome, "name": upload.name})
