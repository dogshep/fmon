"""The fleet view and its export (user story 3)."""

from urllib.parse import urlencode

from django.shortcuts import render
from django.views.decorators.http import require_http_methods

from fmon import vendors
from fmon.access import SIGNED_IN, access
from fmon.feeds import freshness

from . import export, fleet, results


@access(SIGNED_IN)
@require_http_methods(["GET"])
def fleet_summary(request):
    found = fleet.summary(request.GET, request.GET.get("page"))
    filters = found["filters"]
    by_result = found["by_result"]
    context = {
        **found,
        "given": filters.given,
        "query": urlencode(filters.given),
        "error": filters.error,
        "result_rows": [(key, results.LABELS[key], by_result[key]) for key in fleet.RESULTS],
        "severity_rows": list(found["by_severity"].items()),
        "results": [(key, results.LABELS[key]) for key in fleet.RESULTS],
        "severities": (*fleet.SEVERITIES, fleet.NO_SCORE),
        "vendors": vendors.all(),
        "products": sorted({p for v in vendors.all() for p in v.products}),
        "freshness": freshness.sources(),
    }
    return render(request, "fleet/summary.html", context)


@access(SIGNED_IN)
@require_http_methods(["GET"])
def fleet_export(request):
    clients = fleet.clients()
    filters = fleet.parse(request.GET, clients)
    return export.respond(
        request.user,
        "fleet",
        filters.given,
        export.FLEET_COLUMNS,
        export.fleet_rows(filters),
        clients,
        "fleet",
    )
