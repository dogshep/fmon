"""The advisory list with its filters, and the facts the advisory page shows."""

from dataclasses import dataclass, field

from django.core.paginator import Paginator
from django.db.models import Exists, OuterRef, Q

from fmon import vendors
from fmon.accounts.models import User
from fmon.matching import results

from .models import Advisory, AdvisoryCve

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
PER_PAGE = 50


class FilterError(Exception):
    pass


def _known_exploited():
    return Exists(AdvisoryCve.objects.filter(advisory=OuterRef("pk"), cve__kev=True))


def products():
    """Every product name a vendor module handles, with the platforms it covers."""
    return {name: platforms for v in vendors.all() for name, platforms in v.products.items()}


def search(params):
    """(page, filters as given, error). A bad value is dropped and named in the error."""
    given = {k: params.get(k, "").strip() for k in ("vendor", "product", "severity", "kev", "q")}
    rows = Advisory.objects.filter(current_revision__isnull=False).annotate(
        known_exploited=_known_exploited()
    )
    problems = []
    if given["vendor"]:
        if given["vendor"] in {v.key for v in vendors.all()}:
            rows = rows.filter(vendor=given["vendor"])
        else:
            problems.append("vendor")
    if given["product"]:
        platforms = products().get(given["product"])
        if platforms:
            wanted = Q()
            for name in platforms:
                wanted |= Q(current_revision__normalized__products__contains=[{"product": name}])
                wanted |= Q(current_revision__normalized__problems__contains=[{"product": name}])
            rows = rows.filter(wanted)
        else:
            problems.append("product")
    if given["severity"]:
        if given["severity"].upper() in SEVERITIES:
            rows = rows.filter(current_revision__vendor_severity=given["severity"].upper())
        else:
            problems.append("severity")
    if given["kev"]:
        if given["kev"] == "1":
            rows = rows.filter(known_exploited=True)
        else:
            problems.append("known exploited")
    if given["q"]:
        text = given["q"][:100]
        rows = rows.filter(
            Q(source_id__icontains=text)
            | Q(title__icontains=text)
            | Q(
                Exists(
                    AdvisoryCve.objects.filter(advisory=OuterRef("pk"), cve__cve_id__iexact=text)
                )
            )
        )
    rows = rows.select_related("current_revision").order_by("-published_at", "-source_id")
    page = Paginator(rows, PER_PAGE).get_page(params.get("page"))
    error = (
        f"Ignored a filter value that is not offered: {', '.join(problems)}." if problems else None
    )
    return page, {k: v for k, v in given.items() if v}, error


@dataclass
class Group:
    client: object
    rows: list = field(default_factory=list)
    counts: dict = field(default_factory=dict)


def empty_counts():
    return dict.fromkeys(results.ORDER, 0)


def device_groups(advisory):
    """The devices of the user's clients the advisory is about, per client, with counts."""
    groups, totals = {}, empty_counts()
    for item in results.for_advisory(advisory):
        group = groups.setdefault(
            item.device.client_id, Group(item.device.client, [], empty_counts())
        )
        group.rows.append(item)
        group.counts[item.result] += 1
        totals[item.result] += 1
    _name_people([row for g in groups.values() for row in g.rows])
    return list(groups.values()), totals


def _name_people(rows):
    """Who entered each hand-entered version, by display name."""
    ids = {
        row.version_source.get("by") for row in rows if row.version_source.get("kind") == "person"
    }
    ids.discard(None)
    ids.discard("")
    names = dict(User.objects.filter(pk__in=ids).values_list("pk", "display_name")) if ids else {}
    for row in rows:
        by = row.version_source.get("by")
        row.entered_by = next((name for pk, name in names.items() if str(pk) == by), "")
