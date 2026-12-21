"""Refreshing advisories from the outside sources (research sections 5 and 6).

Each run has two phases. The fetch phase makes every outside call and writes nothing but the
``feed.fetched`` audit entries, each committed on its own. The store phase then writes
everything in one transaction under ``platform_scope()``. A source that fails in the fetch phase
is left out of the store phase, so its stored advisories, CVEs and matches stay as they were; a
run stopped during the fetch phase stores nothing.
"""

from dataclasses import dataclass, field
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from fmon import vendors
from fmon.advisories import nvd_ranges, services
from fmon.advisories.models import (
    FETCH,
    KEV,
    NVD,
    PENDING,
    RUNNING,
    Advisory,
    AdvisoryCve,
    AdvisorySource,
    Cve,
    FeedSettings,
    RefreshRun,
)
from fmon.audit.record import SYSTEM, record
from fmon.scope import platform_scope
from fmon.vendors.base import Problem, Ref, Rejected, StandardAdvisory

from . import kev, nvd
from .http import Client, FetchError
from .settings import nvd_key

SWEEP_EVERY = timedelta(days=7)
# Advisories the backfill fetches in one step, between queue checks.
BACKFILL_STEP = 10
BACKFILL_TRIES = 3
# NVD calls that may fail one after another before a refresh stops asking NVD.
NVD_FAILURES_IN_A_ROW = 3
NO_CSAF = (
    "The vendor offers no CSAF file for this advisory, so its version ranges are not available."
)
UNREADABLE_FILE = "The vendor's file for this advisory could not be read: {}"


def all_sources():
    """Every source: the registered vendors, then NVD and KEV."""
    return (*vendors.keys(), NVD, KEV)


class Stopped(Exception):
    """The worker was asked to stop during the fetch phase."""


@dataclass
class Item:
    """One fetched advisory file, waiting for the store phase."""

    ref: Ref
    fetched: object
    parsed: object = None


@dataclass
class Collected:
    source: str
    items: list = field(default_factory=list)
    error: str = ""
    failures: list = field(default_factory=list)
    # NVD: the records to save and the known CVEs that changed there. KEV: the catalogue.
    records: list = field(default_factory=list)
    changed_ids: set = field(default_factory=set)
    entries: dict = field(default_factory=dict)
    # True when changes since the last success were not all read: keep that time.
    behind: bool = False


def _never():
    return False


class _Calls:
    """The outside calls of one run, with a stop check before each."""

    def __init__(self, transport, stop, actor, sleep):
        self.transport = transport
        self.stop = stop or _never
        self.actor = actor
        self.sleep = sleep
        self._nvd = None

    def check(self):
        if self.stop():
            raise Stopped

    def client(self, source, hosts, api_key=None):
        return _Checked(
            Client(source, hosts, transport=self.transport, actor=self.actor, api_key=api_key),
            self,
        )

    def nvd(self):
        if self._nvd is None:
            with platform_scope():
                key = nvd_key()
            self._nvd = nvd.Nvd(self.client("nvd", nvd.HOSTS, key or None), has_key=bool(key))
            if self.sleep is not None:
                self._nvd.sleep = self.sleep
        return self._nvd


class _Checked:
    def __init__(self, http, calls):
        self.http = http
        self.calls = calls

    def get(self, url, **options):
        self.calls.check()
        return self.http.get(url, **options)


def handled(vendor, standard):
    """Whether the advisory names a product FMON matches for this vendor."""
    names = {name for family in vendor.products.values() for name in family}
    return any(s.product in names for s in (*standard.products, *standard.problems))


def _known(vendor_key):
    with platform_scope():
        return {
            a.source_id: a
            for a in Advisory.objects.filter(vendor=vendor_key).only(
                "source_id", "etag", "last_modified", "source_url"
            )
        }


def _fetch_refs(vendor, http, refs, known, collected):
    for ref in refs:
        stored = known.get(ref.source_id)
        etag = stored.etag if stored and stored.source_url == ref.url else ""
        modified = stored.last_modified if stored and stored.source_url == ref.url else ""
        try:
            fetched = vendor.fetch(http, ref, etag, modified)
        except FetchError as error:
            collected.failures.append(f"{ref.source_id}: {error}")
            continue
        item = Item(ref, fetched)
        if not fetched.not_modified:
            item.parsed = vendor.parse_advisory(fetched.document)
        collected.items.append(item)


def _collect_vendor(calls, vendor, extra_refs=()):
    collected = Collected(vendor.key)
    http = calls.client(vendor.key, vendor.hosts)
    try:
        refs = list(vendor.discover(http))
    except FetchError as error:
        collected.error = str(error)
        return collected
    seen = {r.source_id for r in refs}
    refs += [r for r in extra_refs if r.source_id not in seen]
    _fetch_refs(vendor, http, refs, _known(vendor.key), collected)
    return collected


def _store_items(vendor, collected, run, collected_by, actor):
    counts = dict.fromkeys(("fetched", "new", "changed", "unchanged", "rejected", "skipped"), 0)
    counts["failed"] = len(collected.failures)
    for item in collected.items:
        counts["fetched"] += 1
        if item.fetched.not_modified:
            counts["unchanged"] += 1
            Advisory.objects.filter(vendor=vendor.key, source_id=item.ref.source_id).update(
                collected_at=timezone.now()
            )
            continue
        parsed = item.parsed
        if isinstance(parsed, Rejected):
            counts["rejected"] += 1
            reject(vendor.key, item.ref.source_id, item.ref.url, parsed.reason, run, actor)
            continue
        if not handled(vendor, parsed):
            counts["skipped"] += 1
            continue
        before = (
            Advisory.objects.filter(vendor=vendor.key, source_id=parsed.source_id)
            .values_list("current_revision__number", flat=True)
            .first()
        )
        advisory = services.store(
            vendor.key, parsed, _raw(item.fetched.document), collected_by, actor=actor
        )
        if nvd_ranges.needs_nvd(parsed):
            nvd_ranges.fill(
                Advisory.objects.select_related("current_revision").get(pk=advisory.pk), actor=actor
            )
        Advisory.objects.filter(pk=advisory.pk).update(
            source_url=item.fetched.url[:500],
            etag=item.fetched.etag[:200],
            last_modified=item.fetched.last_modified[:100],
        )
        number = Advisory.objects.values_list("current_revision__number", flat=True).get(
            pk=advisory.pk
        )
        if before is None:
            counts["new"] += 1
        elif number != before:
            counts["changed"] += 1
        else:
            counts["unchanged"] += 1
    return counts


def _raw(document):
    if isinstance(document, dict | list):
        return document
    return {"unreadable": True}


def reject(vendor_key, source_id, url, reason, run=None, actor=SYSTEM):
    """Record a file the parser could not read; the stored copy, if any, stays."""
    record(
        "advisory.rejected",
        "failed",
        actor=actor,
        target=("advisory", source_id or "unknown", f"{vendor_key} {source_id}".strip()),
        details={"url": url, "reason": str(reason)[:500]},
    )
    if run is not None:
        run.rejections.append({"source": vendor_key, "id": source_id, "reason": str(reason)})


def _cve_ids_of(collected_vendors):
    ids = set()
    for collected in collected_vendors:
        for item in collected.items:
            if isinstance(item.parsed, StandardAdvisory):
                ids.update(item.parsed.cves)
    return ids


def _collect_nvd(calls, new_cve_ids, since, now):
    collected = Collected(NVD)
    with platform_scope():
        known = set(AdvisoryCve.objects.values_list("cve__cve_id", flat=True))
        never_read = Q(collected_at=None) | Q(nvd_ranges__isnull=True)
        uncollected = set(Cve.objects.filter(never_read).values_list("cve_id", flat=True)) & known
    wanted = sorted(uncollected | (new_cve_ids - known))
    records = []
    client = calls.nvd()
    in_a_row = 0
    for cve_id in wanted:
        # One CVE that fails stays unread for the next run; the rest are still saved.
        try:
            found = client.by_id(cve_id)
        except (FetchError, nvd.NvdError) as error:
            collected.failures.append(f"{cve_id}: {error}")
            in_a_row += 1
            if in_a_row >= NVD_FAILURES_IN_A_ROW:
                break
            continue
        in_a_row = 0
        records.append(found or nvd.CveRecord(cve_id))
    if in_a_row >= NVD_FAILURES_IN_A_ROW:
        collected.behind = True
    elif since is not None:
        try:
            records += [r for r in client.changed(since, now) if r.cve_id in known]
        except (FetchError, nvd.NvdError) as error:
            collected.failures.append(f"changes: {error}")
            collected.behind = True
    if collected.failures and not records:
        collected.error = collected.failures[0]
        return collected
    collected.records = records
    collected.changed_ids = {
        r.cve_id for r in records if r.cve_id in known and r.cve_id not in uncollected
    }
    return collected


def _collect_kev(calls):
    collected = Collected(KEV)
    try:
        collected.entries = kev.fetch(calls.client(KEV, kev.HOSTS))
    except (FetchError, kev.KevError) as error:
        collected.error = str(error)
    return collected


def _refs_for_cves(vendor_key, cve_ids):
    if not cve_ids:
        return []
    with platform_scope():
        rows = Advisory.objects.filter(
            vendor=vendor_key, cve_links__cve__cve_id__in=cve_ids
        ).exclude(source_url="")
        vendor = vendors.get(vendor_key)
        return [vendor.stored_ref(a.source_id, a.source_url) for a in rows.distinct()]


def _outcome(results):
    failed = [r for r in results if r.error]
    if not failed and not any(r.failures for r in results):
        return "success"
    return "failed" if len(failed) == len(results) else "partial"


def _start(trigger, started_by):
    with platform_scope():
        return RefreshRun.objects.create(trigger=trigger, started_by=started_by)


def _finish(run, outcome, counts, actor):
    with platform_scope():
        run.finished_at = timezone.now()
        run.outcome = outcome
        run.counts = counts
        run.save()
        record(
            "feed.refreshed",
            "success" if outcome == "success" else "failed",
            actor=actor,
            target=("refresh", run.pk, run.trigger),
            details={"trigger": run.trigger, "outcome": outcome, "counts": counts},
        )
    return run


def _mark_sources(results, now):
    for result in results:
        source = AdvisorySource.objects.get(key=result.source)
        if result.error or result.failures:
            source.last_failure_at = now
            source.last_failure_reason = (result.error or "; ".join(result.failures))[:500]
        if not result.error and not result.behind:
            source.last_success_at = now
        source.save()


def run(
    trigger="schedule",
    sources=None,
    started_by=None,
    *,
    transport=None,
    stop=None,
    actor=SYSTEM,
    sleep=None,
):
    """One refresh of the named sources (all by default); returns the RefreshRun."""
    wanted = tuple(sources or all_sources())
    refresh_run = _start(trigger, started_by)
    calls = _Calls(transport, stop, actor, sleep)
    now = timezone.now()
    with platform_scope():
        last_nvd = AdvisorySource.objects.get(key=NVD).last_success_at
    try:
        vendor_results = [
            _collect_vendor(calls, vendors.get(key)) for key in vendors.keys() if key in wanted
        ]
        results = list(vendor_results)
        if NVD in wanted:
            nvd_result = _collect_nvd(calls, _cve_ids_of(vendor_results), last_nvd, now)
            results.append(nvd_result)
            # Advisories whose CVE changed at NVD: re-read their vendor file (research 6).
            for collected in vendor_results:
                if collected.error:
                    continue
                listed = {i.ref.source_id for i in collected.items}
                refs = [
                    r
                    for r in _refs_for_cves(collected.source, nvd_result.changed_ids)
                    if r.source_id not in listed
                ]
                vendor = vendors.get(collected.source)
                _fetch_refs(
                    vendor,
                    calls.client(vendor.key, vendor.hosts),
                    refs,
                    _known(vendor.key),
                    collected,
                )
        if KEV in wanted:
            results.append(_collect_kev(calls))
    except Stopped:
        return _finish(refresh_run, "partial", {"stopped": True}, actor)

    counts = _store(results, refresh_run, actor, now)
    return _finish(refresh_run, _outcome(results), counts, actor)


def _store(results, refresh_run, actor, now, collected_by=FETCH):
    counts = {}
    with platform_scope(), transaction.atomic():
        cve_changes = 0
        for result in results:
            if result.error:
                counts[result.source] = {"error": result.error[:300]}
                continue
            if result.source == NVD:
                changed = sum(nvd.save(r, now) for r in result.records)
                cve_changes += changed
                nvd_ranges.fill_for({r.cve_id for r in result.records}, actor=actor)
                counts[NVD] = {"fetched": len(result.records), "changed": changed}
            elif result.source == KEV:
                changed = kev.apply(result.entries)
                cve_changes += changed
                counts[KEV] = {"listed": len(result.entries), "changed": changed}
            else:
                vendor = vendors.get(result.source)
                counts[result.source] = _store_items(
                    vendor, result, refresh_run, collected_by, actor
                )
        if cve_changes:
            services.bump_generation()
        _mark_sources(results, now)
        refresh_run.save(update_fields=["rejections"])
    return counts


# The weekly sweep: every stored vendor file again, with conditional requests.


def sweep(*, transport=None, stop=None, actor=SYSTEM):
    refresh_run = _start("sweep", None)
    calls = _Calls(transport, stop, actor, None)
    now = timezone.now()
    results = []
    try:
        for key in vendors.keys():
            vendor = vendors.get(key)
            collected = Collected(key)
            known = _known(key)
            refs = [
                vendor.stored_ref(a.source_id, a.source_url) for a in known.values() if a.source_url
            ]
            _fetch_refs(vendor, calls.client(key, vendor.hosts), refs, known, collected)
            results.append(collected)
    except Stopped:
        return _finish(refresh_run, "partial", {"stopped": True}, actor)
    counts = _store(results, refresh_run, actor, now)
    with platform_scope():
        FeedSettings.objects.filter(id=1).update(next_sweep_at=now + SWEEP_EVERY)
    return _finish(refresh_run, _outcome(results), counts, actor)


# The backfill (research section 5): NVD's CPE match finds older advisories, a few per step.


def backfill_step(
    vendor_key, *, transport=None, stop=None, actor=SYSTEM, sleep=None, limit=BACKFILL_STEP
):
    """Do one small step of a vendor's backfill. Returns True while there is more to do."""
    vendor = vendors.get(vendor_key)
    with platform_scope():
        source = AdvisorySource.objects.get(key=vendor_key)
        if source.backfill_state not in (PENDING, RUNNING):
            return False
        cursor = dict(source.backfill_cursor or {})
    cursor.setdefault("cpe", 0)
    cursor.setdefault("start", 0)
    cursor.setdefault("pending", {})
    cpes = list(vendor.backfill_cpes)
    calls = _Calls(transport, stop, actor, sleep)
    try:
        if not cursor["pending"] and cursor["cpe"] < len(cpes):
            _backfill_find(calls, vendor, cpes, cursor)
            _save_cursor(vendor_key, cursor, RUNNING)
            return True
        if not cursor["pending"]:
            _save_cursor(vendor_key, cursor, "done")
            return False
        _backfill_fetch(calls, vendor, cursor, actor, limit)
    except Stopped:
        return True
    except (FetchError, nvd.NvdError) as error:
        with platform_scope():
            AdvisorySource.objects.filter(key=vendor_key).update(
                last_failure_at=timezone.now(),
                last_failure_reason=f"backfill: {error}"[:500],
            )
        return True
    return True


def _save_cursor(vendor_key, cursor, state):
    with platform_scope():
        AdvisorySource.objects.filter(key=vendor_key).update(
            backfill_cursor=cursor, backfill_state=state
        )


def _backfill_find(calls, vendor, cpes, cursor):
    """Read one NVD page for the current CPE; note the advisory IDs its references name."""
    cpe = cpes[cursor["cpe"]]
    records, following = calls.nvd().by_cpe(cpe, cursor["start"])
    with platform_scope():
        stored = set(Advisory.objects.filter(vendor=vendor.key).values_list("source_id", flat=True))
    for found in records:
        for url in found.references:
            for source_id in vendor.advisory_ids(url):
                if source_id in stored:
                    continue
                entry = cursor["pending"].setdefault(
                    source_id, {"product": vendor.backfill_cpes[cpe], "cves": []}
                )
                if found.cve_id not in entry["cves"]:
                    entry["cves"].append(found.cve_id)
                entry.setdefault("nvd", {})[found.cve_id] = [dict(r) for r in found.ranges]
    if following is None:
        cursor["cpe"] += 1
        cursor["start"] = 0
    else:
        cursor["start"] = following


def _backfill_fetch(calls, vendor, cursor, actor, limit):
    """Fetch and store a few pending advisories; each is stored and its cursor saved alone."""
    http = calls.client(vendor.key, vendor.hosts)
    run = None
    for source_id in list(cursor["pending"])[:limit]:
        entry = cursor["pending"][source_id]
        collected = Collected(vendor.key)
        try:
            ref = vendor.backfill_ref(http, source_id)
            if ref is not None:
                _fetch_refs(vendor, http, [ref], _known(vendor.key), collected)
                if collected.failures:
                    raise FetchError(collected.failures[0])
        except FetchError:
            # Tried again in later steps; given up after a few tries so the backfill ends.
            entry["tries"] = entry.get("tries", 0) + 1
            if entry["tries"] >= BACKFILL_TRIES:
                del cursor["pending"][source_id]
                cursor.setdefault("gave_up", []).append(source_id)
            _save_cursor(vendor.key, cursor, RUNNING)
            raise
        if run is None:
            run = _start("backfill", None)
        with platform_scope(), transaction.atomic():
            problem = NO_CSAF if ref is None else _unreadable(vendor, collected, run, actor)
            if problem:
                standard = StandardAdvisory(
                    source_id=source_id,
                    title=source_id,
                    cves=tuple(entry["cves"]),
                    problems=(Problem(entry["product"], problem),),
                )
                raw = {"no_csaf": True} if ref is None else {"unreadable": True}
                advisory = services.store(vendor.key, standard, raw, FETCH, actor=actor)
                _keep_nvd_ranges(entry.get("nvd") or {})
                filled = nvd_ranges.fill(
                    Advisory.objects.select_related("current_revision").get(pk=advisory.pk),
                    actor=actor,
                )
                counts = {"new": 1, "ranges_from_nvd" if filled else "ranges_unavailable": 1}
            else:
                counts = _store_items(vendor, collected, run, FETCH, actor)
            run.counts = _add(run.counts, {vendor.key: counts})
            run.save(update_fields=["counts", "rejections"])
            del cursor["pending"][source_id]
            AdvisorySource.objects.filter(key=vendor.key).update(
                backfill_cursor=cursor, backfill_state=RUNNING
            )
    if run is not None:
        _finish(run, "success", run.counts, actor)


def _unreadable(vendor, collected, run, actor):
    """The problem to store when the backfill's one file was rejected, else ""."""
    item = collected.items[0] if collected.items else None
    if item is None or not isinstance(item.parsed, Rejected):
        return ""
    reject(vendor.key, item.ref.source_id, item.ref.url, item.parsed.reason, run, actor)
    return UNREADABLE_FILE.format(item.parsed.reason)


def _keep_nvd_ranges(found):
    """Save the ranges the backfill read from NVD onto CVEs not read from NVD yet."""
    for cve_id, ranges in found.items():
        Cve.objects.filter(cve_id=cve_id, nvd_ranges__isnull=True).update(nvd_ranges=ranges)


def _add(total, more):
    total = {k: dict(v) for k, v in (total or {}).items()}
    for source, counts in more.items():
        mine = total.setdefault(source, {})
        for name, value in counts.items():
            mine[name] = mine.get(name, 0) + value
    return total


def due(now=None):
    """Whether a scheduled refresh is due."""
    now = now or timezone.now()
    with platform_scope():
        settings = FeedSettings.objects.get(id=1)
    return settings.next_refresh_at is None or settings.next_refresh_at <= now


def schedule_next(now=None):
    now = now or timezone.now()
    with platform_scope():
        settings = FeedSettings.objects.select_for_update().get(id=1)
        settings.next_refresh_at = now + timedelta(hours=settings.refresh_hours)
        if settings.next_sweep_at is None:
            settings.next_sweep_at = now + SWEEP_EVERY
        settings.save(update_fields=["next_refresh_at", "next_sweep_at"])


def sweep_due(now=None):
    now = now or timezone.now()
    with platform_scope():
        settings = FeedSettings.objects.get(id=1)
    return settings.next_sweep_at is not None and settings.next_sweep_at <= now
