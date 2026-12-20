"""Advisories: a list for every signed-in user, and a page with the user's clients' devices."""

from urllib.parse import urlencode

from django.http import Http404
from django.shortcuts import render
from django.views.decorators.http import require_http_methods

from fmon import vendors
from fmon.access import SIGNED_IN, access
from fmon.feeds import freshness
from fmon.matching import export, results
from fmon.vendors.base import from_json

from . import listing
from .models import Advisory, Cve


@access(SIGNED_IN)
@require_http_methods(["GET"])
def advisory_list(request):
    page, given, error = listing.search(request.GET)
    context = {
        "page": page,
        "advisories": list(page.object_list),
        "given": given,
        "query": urlencode(given),
        "error": error,
        "vendors": vendors.all(),
        "products": sorted(listing.products()),
        "severities": listing.SEVERITIES,
        "freshness": freshness.sources(),
    }
    return render(request, "advisories/list.html", context)


def _advisory(advisory_id):
    advisory = Advisory.objects.select_related("current_revision").filter(pk=advisory_id).first()
    if advisory is None or advisory.current_revision is None:
        raise Http404
    return advisory


@access(SIGNED_IN)
@require_http_methods(["GET"])
def advisory_export(request, advisory_id):
    advisory = _advisory(advisory_id)
    groups, _ = listing.device_groups(advisory)
    return export.respond(
        request.user,
        "advisory",
        {"advisory": advisory.source_id},
        export.ADVISORY_COLUMNS,
        export.advisory_rows(groups),
        [group.client for group in groups],
        "advisory",
    )


@access(SIGNED_IN)
@require_http_methods(["GET"])
def advisory_detail(request, advisory_id):
    advisory = _advisory(advisory_id)
    standard = from_json(advisory.current_revision.normalized)
    # Two short reads rather than a join, whose plan can go wrong on stale statistics.
    cve_ids = list(advisory.cve_links.values_list("cve_id", flat=True))
    cves = list(Cve.objects.filter(pk__in=cve_ids).order_by("cve_id"))
    groups, counts = listing.device_groups(advisory)
    try:
        vendor_label = vendors.get(advisory.vendor).label
    except KeyError:
        vendor_label = advisory.vendor
    context = {
        "advisory": advisory,
        "revision": advisory.current_revision,
        "revisions": advisory.revisions.order_by("-number"),
        "standard": standard,
        "vendor_label": vendor_label,
        "cves": cves,
        "known_exploited": any(cve.kev for cve in cves),
        "groups": groups,
        "counts": counts,
        "count_rows": [(key, results.LABELS[key], counts[key]) for key in results.ORDER],
        "freshness": freshness.sources(),
    }
    return render(request, "advisories/detail.html", context)
