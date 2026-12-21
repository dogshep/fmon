"""The fleet view and its export (user story 3), and marking a match (user story 4)."""

from urllib.parse import urlencode

from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

from fmon import vendors
from fmon.access import SIGNED_IN, access
from fmon.clients import permissions as p
from fmon.feeds import freshness

from . import export, fleet, marks, results
from .marks import MarkError
from .models import MITIGATED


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


def _mark_form(request, match, values, error=None):
    mine = marks.latest(match.device).get(match.advisory_id)
    context = {
        "match": match,
        "device": match.device,
        "advisory": match.advisory,
        "client": match.client,
        "label": results.LABELS[match.result],
        "markable": match.result in marks.MARKABLE,
        "kinds": list(marks.KINDS.items()),
        "values": values,
        "error": error,
        "mark": mine,
        "mark_state": marks.state(mine) if mine else None,
        "today": timezone.localdate().isoformat(),
        "limit": marks.REASON_LIMIT,
    }
    return render(request, "matches/mark.html", context)


@access(p.MATCH_MARK)
@require_http_methods(["GET", "POST"])
def match_mark(request, match_id):
    match = marks.get_match(request.user, match_id, p.MATCH_MARK)
    if request.method == "GET":
        return _mark_form(request, match, {"kind": MITIGATED})
    values = {
        "kind": request.POST.get("kind", ""),
        "reason": request.POST.get("reason", ""),
        "review_on": request.POST.get("review_on", ""),
    }
    try:
        if request.POST.get("action") == "clear":
            marks.clear(request.user, match)
        elif request.POST.get("action") == "mark":
            marks.mark(request.user, match, values["kind"], values["reason"], values["review_on"])
        else:
            raise MarkError("Choose to mark the match or to clear its mark.")
    except MarkError as error:
        return _mark_form(request, match, values, str(error))
    return redirect("device", match.device_id)
