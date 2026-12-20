"""The result rules of data-model.md (FR-010 to FR-012, FR-023). Principle VII: never guess.

Only the standard records and a vendor module's version functions are used, so the rules are
the same for every vendor. ``decide`` answers for one device and one advisory: a Result, or
None for "not affected" or "not about this device".
"""

from dataclasses import dataclass

from fmon.vendors.base import (
    AFFECTED,
    NOT_AFFECTED,
    NVD_RANGES,
    Unparsed,
    contains,
    find_model,
    from_json,
)

from . import models as m


@dataclass(frozen=True)
class Result:
    result: str
    reason: str = ""
    fixed_version: str = ""
    fixed_other_branch: bool = False
    # Missing or unreadable version: shown once on the device, not stored per advisory.
    device_level: bool = False


def _unknown(reason, **extra):
    return Result(m.UNKNOWN, reason, **extra)


def _merge(statuses):
    """Several entries for one product read as one."""
    first = statuses[0]
    return {
        "intervals": [i for s in statuses for i in s.intervals],
        "fixed": [f for s in statuses for f in s.fixed],
        "models": tuple(name for s in statuses for name in s.models),
        "condition": next((s.condition for s in statuses if s.condition), ""),
        "eol_presumed": any(s.eol_presumed for s in statuses),
        "product": first.product,
    }


class _Versions:
    """Parsed versions and branches of one product's records, through the vendor module."""

    def __init__(self, vendor, product, status):
        self.vendor = vendor
        self.product = product
        self.status = status
        self.fixes = [v for v in (self.parse(f) for f in status["fixed"]) if v is not None]

    def parse(self, text):
        value = self.vendor.parse_version(self.product, text)
        return None if isinstance(value, Unparsed) else value

    def branch_of(self, interval):
        value = self.parse(interval.start) if interval.start else None
        if value is None and interval.end:
            value = self.parse(interval.end)
        return None if value is None else self.vendor.branch(value)

    def intervals(self, status=None, branch=None):
        return [
            i
            for i in self.status["intervals"]
            if (status is None or i.status == status)
            and (branch is None or self.branch_of(i) == branch)
        ]

    def listed_branches(self, status=None):
        found = {self.branch_of(i) for i in self.intervals(status)}
        if status in (None, AFFECTED):
            found |= {self.vendor.branch(f) for f in self.fixes}
        return {b for b in found if b is not None}

    def newest(self, branches):
        newest = None
        for branch in branches:
            if newest is None or self.vendor.branch_order(branch, newest) > 0:
                newest = branch
        return newest

    def nearest_fix(self, version):
        """The lowest fix above the version on its fix line, else on its branch."""
        above = sorted(f for f in self.fixes if f > version)
        for key in (self.vendor.fix_line, self.vendor.branch):
            same = [f for f in above if key(f) == key(version)]
            if same:
                return same[0]
        return None

    def oldest_fix(self):
        return min(self.fixes, default=None)

    def text(self, version):
        """A fix as the vendor wrote it."""
        for written in self.status["fixed"]:
            if self.parse(written) == version:
                return written
        return ""


def _past_with_fix(versions, version, branch):
    """Rule 6: above the affected range below it, with a fix named in between."""
    below = []
    for interval in versions.intervals(AFFECTED, branch):
        start = versions.parse(interval.start) if interval.start else None
        if start is None or start <= version:
            end = versions.parse(interval.end) if interval.end else None
            if end is None:
                return False
            below.append(end)
    if not below:
        return False
    last_end = max(below)
    return any(
        last_end <= fix <= version and versions.vendor.branch(fix) == branch
        for fix in versions.fixes
    )


def concerns(device, standard, vendor):
    """Whether the advisory is about the device's product or one of its platforms."""
    family = vendor.products.get(device.product, (device.product,))
    return any(s.product in family for s in (*standard.products, *standard.problems))


def decide(device, standard, vendor, *, ranges_available=True):
    # Rule 1: withdrawn, or not about this product or platform.
    if standard.withdrawn:
        return None
    family = vendor.products.get(device.product, (device.product,))
    platform = vendor.platform(device.product, device.model)
    statuses = [s for s in standard.products if s.product == platform]
    problems = [p for p in standard.problems if p.product == platform]
    if not statuses and not problems:
        names_family = any(s.product in family for s in (*standard.products, *standard.problems))
        if platform != device.product and names_family:
            return _unknown(m.PLATFORM_NOT_NAMED)
        return None

    # Rule 2: no readable version.
    if not (device.version or "").strip():
        return _unknown(m.VERSION_MISSING, device_level=True)
    version = vendor.parse_version(device.product, device.version)
    if isinstance(version, Unparsed):
        return _unknown(m.VERSION_UNPARSED, device_level=True)

    # Rule 3: the advisory's data for this product cannot be read.
    if not ranges_available:
        return _unknown(m.RANGES_UNAVAILABLE)
    if problems or not statuses:
        return _unknown(m.PRODUCT_UNREADABLE)

    status = _merge(statuses)
    versions = _Versions(vendor, device.product, status)

    # Rule 4: limited to some models.
    if status["models"]:
        entry = find_model(vendor, device.model)
        if entry is None:
            return _unknown(m.MODEL_UNKNOWN)
        if entry.short_name not in status["models"]:
            return None

    # Rules 5 and 6: inside the listed intervals.
    inside_affected = any(
        contains(vendor, device.product, i, version) for i in versions.intervals(AFFECTED)
    )
    inside_clear = any(
        contains(vendor, device.product, i, version) for i in versions.intervals(NOT_AFFECTED)
    )
    if inside_clear:
        return None
    if inside_affected:
        fix = versions.nearest_fix(version)
        result = m.CONDITIONAL if status["condition"] else m.AFFECTED
        return Result(
            result,
            status["condition"] if result == m.CONDITIONAL else "",
            fixed_version=versions.text(fix) if fix is not None else "",
        )

    branch = vendor.branch(version)
    if branch in versions.listed_branches():
        # NVD lists the vulnerable versions themselves: on a listed branch, any other version
        # is not affected (an "and lower" range ends at the last affected version).
        if standard.ranges_from == NVD_RANGES or _past_with_fix(versions, version, branch):
            return None
        return _unknown(m.NOT_SETTLED)

    # Rule 7: a branch the advisory does not list.
    listed = versions.listed_branches()
    newest_affected = versions.newest(versions.listed_branches(AFFECTED))
    newest_listed = versions.newest(listed)
    older = (newest_affected and vendor.branch_order(branch, newest_affected) < 0) or (
        status["eol_presumed"] and newest_listed and vendor.branch_order(branch, newest_listed) < 0
    )
    if older:
        oldest = versions.oldest_fix()
        return Result(
            m.OLDER_BRANCH,
            fixed_version=versions.text(oldest) if oldest is not None else "",
            fixed_other_branch=oldest is not None,
        )
    if newest_listed and vendor.branch_order(branch, newest_listed) > 0:
        if vendor.unlisted_newer == NOT_AFFECTED:
            return None
        return _unknown(m.BRANCH_NOT_LISTED)

    # Rule 8: anything else.
    return _unknown(m.NOT_SETTLED)


def evaluate(device, revision, vendor):
    """``decide`` for a stored device and advisory revision."""
    advisory = revision.advisory
    standard = from_json(revision.normalized)
    if advisory.withdrawn and not standard.withdrawn:
        return None
    return decide(device, standard, vendor, ranges_available=advisory.ranges_available)
