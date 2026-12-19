"""The audit log page and its CSV export."""

from urllib.parse import urlencode

from django.http import StreamingHttpResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_http_methods

from fmon.access import access
from fmon.clients import permissions as p

from . import export, services
from .record import ACTIONS, record


def _page(request, *, filters=None, page=None, error=None):
    given = filters.given if filters else request.GET.dict()
    context = {
        "page": page,
        "error": error,
        "given": given,
        "query": urlencode(filters.given) if filters else "",
        "clients": services.client_choices(request.user),
        "people": services.people_choices(request.user),
        "actions": sorted(ACTIONS),
    }
    return render(request, "audit/list.html", context)


@access(p.AUDIT_VIEW)
@never_cache
@require_http_methods(["GET"])
def audit_list(request):
    services.require_auditor(request.user)
    try:
        filters = services.parse_filters(request.GET)
        page = services.search(request.user, filters, before=request.GET.get("before", ""))
    except services.AuditError as problem:
        return _page(request, error=str(problem))
    return _page(request, filters=filters, page=page)


@access(p.AUDIT_VIEW)
@never_cache
@require_http_methods(["GET"])
def audit_export(request):
    user = request.user
    services.require_auditor(user)
    try:
        filters = services.parse_filters(request.GET)
    except services.AuditError as problem:
        return _page(request, error=str(problem))
    # Taken before this export's own entries, which are not part of the file.
    cutoff = timezone.now()
    # Put the entry on the client asked about, so that its administrators see it.
    clients = services.client_choices(user)
    client = next((c for c in clients if str(c.pk) == filters.client), None)
    record("audit.exported", "success", actor=user, client=client, details=filters.given)
    response = StreamingHttpResponse(
        export.lines(user, filters, cutoff), content_type="text/csv; charset=utf-8"
    )
    response["Content-Disposition"] = f'attachment; filename="fmon-audit-{cutoff:%Y%m%dT%H%MZ}.csv"'
    return response
