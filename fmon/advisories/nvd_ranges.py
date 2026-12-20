"""Version ranges from NVD, for advisories whose vendor file gives none.

Some vendor advisories have no machine-readable file, or one that lists no products. NVD
lists the vulnerable versions of most CVEs as CPE matches. This turns those matches into the
same product records a vendor file gives, so the matching rules treat both alike. A result
built on them says so, and a later vendor file with ranges replaces them.
"""

from dataclasses import replace

from fmon import vendors
from fmon.audit.record import SYSTEM
from fmon.vendors.base import NVD_RANGES, Interval, ProductStatus, Unparsed, from_json

from . import services
from .models import Advisory, Cve

NVD = NVD_RANGES
# CPE parts that mean "any" or "not applicable" rather than a value.
_ANY = ("*", "-", "")


def cpe_version(version, update):
    """The version a CPE names, with its update part (such as a hotfix) when it has one."""
    if version in _ANY:
        return ""
    return version if update in _ANY else f"{version}-{update}"


def _readable(vendor, product, text):
    return not text or not isinstance(vendor.parse_version(product, text), Unparsed)


def statuses(vendor, cve_ranges):
    """Product records from NVD CPE matches, for the products this vendor has.

    ``cve_ranges`` is a list of ``Cve.nvd_ranges`` lists. A match whose versions the vendor
    module cannot read is left out; so is a product left with nothing readable.
    """
    found = {}
    for ranges in cve_ranges:
        for entry in ranges or ():
            product = vendor.backfill_cpes.get(entry.get("cpe"))
            if product is None:
                continue
            intervals, fixed = found.setdefault(product, ([], []))
            exact = cpe_version(entry.get("version", ""), entry.get("update", ""))
            start = entry.get("versionStartIncluding") or entry.get("versionStartExcluding", "")
            end = entry.get("versionEndIncluding") or entry.get("versionEndExcluding", "")
            if exact:
                interval = Interval(start=exact, end=exact)
            else:
                interval = Interval(
                    start=start,
                    start_inclusive="versionStartExcluding" not in entry,
                    end=end,
                    end_inclusive="versionEndExcluding" not in entry,
                )
            if not all(_readable(vendor, product, t) for t in (interval.start, interval.end)):
                continue
            if interval not in intervals:
                intervals.append(interval)
            fix = entry.get("versionEndExcluding", "")
            if fix and not exact and fix not in fixed:
                fixed.append(fix)
    return tuple(
        ProductStatus(product=product, intervals=tuple(intervals), fixed=tuple(fixed))
        for product, (intervals, fixed) in sorted(found.items())
        if intervals
    )


def needs_nvd(standard):
    """Whether the advisory's ranges come, or should come, from NVD."""
    return standard.ranges_from == NVD or not standard.products


def fill(advisory, *, actor=SYSTEM):
    """Give an advisory without vendor ranges NVD's ranges; True when a revision was made.

    Waits while any of its CVEs has not been read from NVD. The caller sets a scope.
    """
    standard = from_json(advisory.current_revision.normalized)
    if standard.withdrawn or not needs_nvd(standard):
        return False
    ranges = list(
        Cve.objects.filter(advisory_links__advisory=advisory).values_list("nvd_ranges", flat=True)
    )
    if not ranges or any(r is None for r in ranges):
        return False
    products = statuses(vendors.get(advisory.vendor), ranges)
    if not products:
        return False
    updated = replace(standard, products=products, problems=(), ranges_from=NVD)
    if updated.product_data() == standard.product_data():
        return False
    raw = {"nvd_ranges": ranges, "previous_revision": advisory.current_revision.number}
    services.store(advisory.vendor, updated, raw, advisory.collected_by, actor=actor)
    return True


def fill_for(cve_ids, *, actor=SYSTEM):
    """``fill`` for every advisory that names one of these CVEs; how many were revised."""
    advisories = (
        Advisory.objects.filter(cve_links__cve__cve_id__in=list(cve_ids))
        .select_related("current_revision")
        .distinct()
    )
    return sum(fill(a, actor=actor) for a in advisories)
