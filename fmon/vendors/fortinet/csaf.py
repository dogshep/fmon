"""Fortinet PSIRT advisories in CSAF 2.0 (research sections 1 and 11).

Ranges are product IDs such as ``FortiOS >=7.4.0|<=7.4.5``, inclusive at both ends; the first
fixed version per branch is in ``known_not_affected``. The remediation text only checks those
fixes: when it disagrees, the fix is left out (unknown). Conditions are never taken from text.
"""

import re
from collections import defaultdict

from fmon.vendors import csaf
from fmon.vendors.base import (
    NOT_AFFECTED,
    Interval,
    Problem,
    ProductStatus,
    Rejected,
    StandardAdvisory,
    Unparsed,
    find_in,
)

from . import versions
from .models import MODELS

_BOUND = re.compile(r"(>=|<=|>|<|=)\s*(\S+)")
_REMEDIATION = re.compile(
    r"^\s*(?P<product>[\w-]+)\s+(?P<branch>\d+\.\d+)\s*:\s*upgrade to\s+(?P<version>v?[\d.]+)",
    re.I | re.M,
)
# A whole branch, as Fortinet writes it for branches that get no fix: "FortiOS 7.2 all versions".
_WHOLE_BRANCH = re.compile(r"(?:^|\s)v?(\d{1,3})\.(\d{1,3})\s+all\s+versions\s*$", re.I)
_AFFECTED_LISTS = ("known_affected", "first_affected", "last_affected")
_FIXED_LISTS = ("known_not_affected", "fixed", "first_fixed")


class _Unreadable(Exception):
    pass


def _check(text):
    if isinstance(versions.parse(text), Unparsed):
        raise _Unreadable(text)
    return text.lstrip("vV")


def _range(text):
    """``>=7.4.0|<=7.4.5`` as an Interval; _Unreadable for anything else."""
    start, start_inclusive, end, end_inclusive = "", True, "", True
    parts = [part.strip() for part in text.split("|") if part.strip()]
    if not parts:
        raise _Unreadable(text)
    for part in parts:
        found = _BOUND.fullmatch(part)
        if not found:
            raise _Unreadable(text)
        operator, value = found.groups()
        value = _check(value)
        if operator in (">=", ">") and not start:
            start, start_inclusive = value, operator == ">="
        elif operator in ("<=", "<") and not end:
            end, end_inclusive = value, operator == "<="
        elif operator == "=" and not start and not end:
            start = end = value
        else:
            raise _Unreadable(text)
    return Interval(start, start_inclusive, end, end_inclusive)


def _whole_branch(text):
    """``7.2 all versions`` as every version from 7.2.0 up to, not including, 7.3.0."""
    found = _WHOLE_BRANCH.search(text)
    if not found:
        return None
    major, minor = (int(part) for part in found.groups())
    return Interval(f"{major}.{minor}.0", True, f"{major}.{minor + 1}.0", False)


def _cap_at_fix(interval, fixes):
    """End a whole-branch interval before the lowest fix the advisory names on that branch."""
    start = versions.parse(interval.start)
    on_branch = sorted(
        parsed
        for parsed in (versions.parse(fix) for fix in fixes)
        if not isinstance(parsed, Unparsed) and parsed[:2] == start[:2]
    )
    if not on_branch:
        return interval
    return Interval(interval.start, True, versions.text(on_branch[0]), False, interval.status)


def _leaf_value(leaf):
    """("range", Interval), ("branch", Interval) or ("version", text) for a product tree entry."""
    name = leaf.leaf_name or leaf.product_id
    whole = _whole_branch(name)
    if whole is not None:
        return "branch", whole
    if leaf.category == "product_version_range" or _BOUND.search(name):
        return "range", _range(name)
    return "version", _check(name.strip())


def _product_of(leaf):
    return leaf.product_name or leaf.product_id.split(" ")[0]


def _remediation_fixes(vulnerability):
    stated = {}
    for remediation in vulnerability.get("remediations") or ():
        if isinstance(remediation, dict):
            for found in _REMEDIATION.finditer(str(remediation.get("details") or "")):
                key = (found["product"], found["branch"])
                stated[key] = found["version"].lstrip("vV")
    return stated


def _model_names(leaf):
    names = []
    for number in leaf.model_numbers:
        entry = find_in(MODELS, number)
        names.append(entry.short_name if entry else number)
    return names


def parse(document):
    try:
        data = csaf.load(document)
        source_id = csaf.tracking_id(data)
        leaves = csaf.leaves(data)
    except csaf.CsafError as error:
        return Rejected(str(error))

    intervals = defaultdict(list)
    whole_branches = set()
    fixed = defaultdict(list)
    models = defaultdict(list)
    scores = defaultdict(list)
    problems = {}
    stated_fixes = {}
    cves = []
    notes = csaf.notes(data["document"].get("notes"))

    for vulnerability in csaf.vulnerabilities(data):
        cve = vulnerability.get("cve")
        if isinstance(cve, str) and cve and cve not in cves:
            cves.append(cve)
        for text in csaf.notes(vulnerability.get("notes")):
            if text not in notes:
                notes.append(text)
        status = vulnerability.get("product_status") or {}
        stated = _remediation_fixes(vulnerability)
        for lists, affected in ((_AFFECTED_LISTS, True), (_FIXED_LISTS, False)):
            for product_id in (pid for key in lists for pid in status.get(key) or ()):
                leaf = leaves.get(product_id)
                if leaf is None:
                    continue
                product = _product_of(leaf)
                for (named, branch), version in stated.items():
                    if named == product:
                        stated_fixes[(product, branch)] = version
                try:
                    kind, value = _leaf_value(leaf)
                except _Unreadable as error:
                    problems[product] = f"unreadable version range: {error}"
                    continue
                if affected:
                    if kind == "version":
                        value = Interval(value, True, value, True)
                    elif kind == "branch":
                        whole_branches.add(value)
                    intervals[product].append(value)
                    models[product] += _model_names(leaf)
                elif kind == "version":
                    fixed[product].append(value)
                else:
                    intervals[product].append(
                        Interval(
                            value.start,
                            value.start_inclusive,
                            value.end,
                            value.end_inclusive,
                            NOT_AFFECTED,
                        )
                    )
        for score in vulnerability.get("scores") or ():
            if not isinstance(score, dict):
                continue
            for product_id in score.get("products") or ():
                leaf = leaves.get(product_id)
                if leaf is not None:
                    scores[_product_of(leaf)] += csaf.base_scores(score)

    statuses = []
    for product in sorted(set(intervals) | set(fixed)):
        if product in problems:
            continue
        kept = []
        for version in dict.fromkeys(fixed[product]):
            branch = versions.branch(versions.parse(version))
            stated = stated_fixes.get((product, branch))
            if stated is None or stated == version:
                kept.append(version)
        listed = [
            _cap_at_fix(i, kept) if i in whole_branches else i
            for i in dict.fromkeys(intervals[product])
        ]
        best = max(scores[product], default=(None, ""))
        statuses.append(
            ProductStatus(
                product=product,
                intervals=tuple(dict.fromkeys(listed)),
                fixed=tuple(kept),
                models=tuple(dict.fromkeys(models[product])),
                score=best[0],
                severity=(best[1] or csaf.severity_of(best[0])).upper(),
            )
        )
    published, changed = csaf.dates(data)
    vendor_score = max((s.score for s in statuses if s.score is not None), default=None)
    return StandardAdvisory(
        source_id=source_id,
        title=str(data["document"].get("title") or ""),
        url=csaf.self_url(data),
        published_at=published,
        source_changed_at=changed,
        cves=tuple(cves),
        vendor_score=vendor_score,
        vendor_severity=csaf.severity_of(vendor_score),
        notes="\n\n".join(notes),
        products=tuple(statuses),
        problems=tuple(Problem(p, reason) for p, reason in sorted(problems.items())),
        withdrawn=csaf.withdrawn(data),
    )
