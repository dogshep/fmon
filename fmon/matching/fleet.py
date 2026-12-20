"""The fleet view: open matches of the user's clients, worst device first (user story 3).

Every query runs in the caller's scope, so a user only ever counts their own clients' rows.
A match's score and severity are the advisory revision's vendor values, or the highest NVD
values of its CVEs when the vendor gives none. Known exploited means any of its CVEs is in the
CISA catalogue. A match with a mark in force is out of the open list; ``marked`` shows those.
"""

from dataclasses import dataclass, field

from django.core.paginator import Paginator
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from fmon import vendors
from fmon.advisories.models import AdvisoryCve
from fmon.clients.models import ACTIVE as CLIENT_ACTIVE
from fmon.clients.models import Client
from fmon.devices.models import ACTIVE, Device

from . import models as m

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE")
NO_SCORE = "unscored"
RESULTS = (m.AFFECTED, m.CONDITIONAL, m.OLDER_BRANCH, m.UNKNOWN)
PER_PAGE = 50
FILTERS = ("client", "vendor", "product", "severity", "result", "kev", "marked")
# Affected and conditional first, then older branch, then unknown (contracts/web.md).
RANK = {m.AFFECTED: 0, m.CONDITIONAL: 0, m.OLDER_BRANCH: 1, m.UNKNOWN: 2}


def mark_in_force(today=None):
    """Marks not cleared whose review date, if any, has not passed."""
    today = today or timezone.localdate()
    return m.Mark.objects.filter(
        device=OuterRef("device_id"), advisory=OuterRef("advisory_id"), cleared_at=None
    ).filter(Q(review_on=None) | Q(review_on__gte=today))


@dataclass
class Row:
    """One stored match with what the fleet view sorts and filters on."""

    device_id: object
    client_id: object
    advisory_id: object
    result: str
    score: float | None
    severity: str
    kev: bool


def _cve_facts(advisory_ids):
    """Per advisory: the highest NVD score with its severity, and whether any CVE is KEV."""
    facts = {}
    rows = AdvisoryCve.objects.filter(advisory_id__in=advisory_ids).values_list(
        "advisory_id", "cve__nvd_score", "cve__nvd_severity", "cve__kev"
    )
    for advisory_id, score, severity, kev in rows.iterator(chunk_size=5000):
        best_score, best_severity, any_kev = facts.get(advisory_id, (None, "", False))
        if score is not None and (best_score is None or score > best_score):
            best_score, best_severity = score, severity
        facts[advisory_id] = (best_score, best_severity, any_kev or kev)
    return facts


def matches(filters):
    """Stored matches of active devices of active clients that pass the filters."""
    given = filters.given
    rows = m.Match.objects.filter(device__status=ACTIVE, client__status=CLIENT_ACTIVE).annotate(
        marked=Exists(mark_in_force())
    )
    rows = rows.filter(marked=given.get("marked") == "1")
    if "client" in given:
        rows = rows.filter(client_id=given["client"])
    if "vendor" in given:
        rows = rows.filter(device__vendor=given["vendor"])
    if "product" in given:
        rows = rows.filter(device__product=given["product"])
    if "result" in given:
        rows = rows.filter(result=given["result"])
    found = list(
        rows.values_list(
            "device_id",
            "client_id",
            "advisory_id",
            "result",
            "advisory_revision__vendor_score",
            "advisory_revision__vendor_severity",
        ).iterator(chunk_size=5000)
    )
    facts = _cve_facts({row[2] for row in found})
    kept = []
    for (
        device_id,
        client_id,
        advisory_id,
        result,
        score,
        severity,
    ) in found:
        nvd_score, nvd_severity, kev = facts.get(advisory_id, (None, "", False))
        if score is None:
            score, severity = nvd_score, severity or nvd_severity
        row = Row(device_id, client_id, advisory_id, result, score, severity or "", kev)
        if "severity" in given and (row.severity or NO_SCORE) != given["severity"]:
            continue
        if given.get("kev") == "1" and not kev:
            continue
        kept.append(row)
    return kept


@dataclass
class Filters:
    given: dict = field(default_factory=dict)
    problems: list = field(default_factory=list)

    @property
    def error(self):
        if not self.problems:
            return None
        return f"Ignored a filter value that is not offered: {', '.join(self.problems)}."


def parse(params, clients):
    """The filters as given, keeping only offered values."""
    filters = Filters()
    offered = {
        "client": {str(c.pk) for c in clients},
        "vendor": {v.key for v in vendors.all()},
        "product": {p for v in vendors.all() for p in v.products},
        "severity": {*SEVERITIES, NO_SCORE},
        "result": set(RESULTS),
        "kev": {"1"},
        "marked": {"1"},
    }
    for name in FILTERS:
        value = (params.get(name) or "").strip()
        if not value:
            continue
        if name == "severity" and value.upper() in SEVERITIES:
            value = value.upper()
        if value in offered[name]:
            filters.given[name] = value
        else:
            filters.problems.append(name.replace("kev", "known exploited"))
    return filters


def counts(rows):
    """Matches by result and by severity."""
    by_result = dict.fromkeys(RESULTS, 0)
    by_severity = dict.fromkeys((*SEVERITIES, NO_SCORE), 0)
    for row in rows:
        by_result[row.result] += 1
        by_severity[row.severity if row.severity in by_severity else NO_SCORE] += 1
    return by_result, by_severity


def devices(rows):
    """One dict per device, worst first: known exploited, score, result, number of matches."""
    found = {}
    for row in rows:
        item = found.get(row.device_id)
        if item is None:
            item = found[row.device_id] = {
                "device_id": row.device_id,
                "client_id": row.client_id,
                "any_kev": False,
                "top_score": None,
                "rank": 2,
                "total": 0,
                **dict.fromkeys(RESULTS, 0),
            }
        item["any_kev"] = item["any_kev"] or row.kev
        if row.score is not None and (item["top_score"] is None or row.score > item["top_score"]):
            item["top_score"] = row.score
        item["rank"] = min(item["rank"], RANK[row.result])
        item["total"] += 1
        item[row.result] += 1
    info = {
        d["id"]: d
        for d in Device.objects.filter(pk__in=list(found)).values(
            "id", "name", "product", "model", "version", "client__name"
        )
    }
    listed = []
    for item in found.values():
        device = info.get(item["device_id"])
        if device is None:
            continue
        item.update(
            device__name=device["name"],
            device__product=device["product"],
            device__model=device["model"],
            device__version=device["version"],
            client__name=device["client__name"],
        )
        listed.append(item)
    listed.sort(
        key=lambda d: (
            not d["any_kev"],
            -(d["top_score"] if d["top_score"] is not None else -1),
            d["rank"],
            -d["total"],
            d["client__name"].casefold(),
            d["device__name"].casefold(),
        )
    )
    return listed


def clients():
    """The active clients in the caller's scope."""
    return list(Client.objects.filter(status=CLIENT_ACTIVE).order_by("name"))


def summary(params, page=None):
    """Everything the page shows, for the caller's scope."""
    clients_seen = clients()
    filters = parse(params, clients_seen)
    rows = matches(filters)
    by_result, by_severity = counts(rows)
    return {
        "filters": filters,
        "clients": clients_seen,
        "by_result": by_result,
        "by_severity": by_severity,
        "page": Paginator(devices(rows), PER_PAGE).get_page(page),
    }
