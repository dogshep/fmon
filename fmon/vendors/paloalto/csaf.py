"""Palo Alto Networks advisories in CSAF 2.0, with conditions from CVE JSON 5 (research 2, 11).

Ranges are ``vers:generic`` strings, under a product name that carries the branch
(``PAN-OS 11.1``) or under the plain product name (``PAN-OS``), where the branch comes from
the versions themselves. One product ID can carry both the affected and the fixed half, so the
ranges are read from the strings, not from the status lists. The end of an affected range
(``<11.1.6-h1``) is the first fixed version on that line. ``PAN-OS 10.1 All`` stands for a
whole branch.

The files Palo Alto publishes list one affected range per branch (``<10.2.7-h24``) and the
hotfix fixes of later maintenance lines only as fixed (``>=10.2.10-h14``). Each such fix ends
an affected stretch of its own line: 10.2.10 up to 10.2.10-h14 is affected, 10.2.10-h14 up to
10.2.11 is not. ``_complete`` turns that into explicit intervals, the same ones the advisory's
own table shows, so that a later line is never read as fixed by an earlier line's hotfix.
"""

import re
from collections import defaultdict

from fmon.vendors import csaf
from fmon.vendors.base import (
    AFFECTED,
    NOT_AFFECTED,
    Interval,
    Problem,
    ProductStatus,
    Rejected,
    StandardAdvisory,
    Unparsed,
)

from . import versions

_BRANCH = re.compile(r"^(?P<product>.*?)\s+(?P<branch>\d+\.\d+)$")
_CONSTRAINT = re.compile(r"(>=|<=|>|<|=)\s*(\S+)")
_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9 _-]*?(?=[<>=*])")
_EOL = re.compile(r"end[- ]of[- ]life", re.I)
_WHOLE = re.compile(r"^(?P<product>.*?)\s*(?P<branch>\d+\.\d+)?\s+All$", re.I)
_AFFECTED_LISTS = ("known_affected", "first_affected", "last_affected")
_OTHER_LISTS = ("fixed", "first_fixed", "known_not_affected")


class _Unreadable(Exception):
    pass


def _check(text):
    if isinstance(versions.parse(text), Unparsed):
        raise _Unreadable(text)
    return text


def _branch_of(text):
    value = versions.parse(text)
    return "" if isinstance(value, Unparsed) else versions.branch(value)


def _whole_branch(branch, status):
    major, minor = branch.split(".")
    return Interval(f"{branch}.0", True, f"{major}.{int(minor) + 1}.0", False, status)


def _ranges(text, branch, whole_branch_status):
    """(intervals, fixes) from one vers:generic string, or ``<product> <branch> All``."""
    whole = _WHOLE.match(text)
    if whole and not text.startswith("vers:"):
        named = whole["branch"] or branch
        if named:
            return [_whole_branch(named, whole_branch_status)], []
        return [Interval("", True, "", True, whole_branch_status)], []
    if not text.startswith("vers:generic/"):
        raise _Unreadable(text)
    body = _PREFIX.sub("", text[len("vers:generic/") :]).strip()
    if not branch:
        first = _CONSTRAINT.search(body)
        branch = _branch_of(first.group(2)) if first else ""
    start_of_branch = f"{branch}.0" if branch else ""
    if body == "*":
        if not branch:
            raise _Unreadable(text)
        return [_whole_branch(branch, whole_branch_status)], []
    intervals, fixes = [], []
    start = None
    for part in (p.strip() for p in body.split("|")):
        found = _CONSTRAINT.fullmatch(part)
        if not found:
            raise _Unreadable(text)
        operator, value = found.groups()
        value = _check(value)
        if operator in (">=", ">"):
            if start is not None:
                raise _Unreadable(text)
            start = (value, operator == ">=")
        elif operator in ("<", "<="):
            begin, inclusive = start or (start_of_branch, True)
            intervals.append(Interval(begin, inclusive, value, operator == "<="))
            if operator == "<":
                fixes.append(value)
            start = None
        else:
            intervals.append(Interval(value, True, value, True))
    if start is not None:
        if not start[1]:
            raise _Unreadable(text)
        fixes.append(start[0])
    return intervals, fixes


def _line_end(version):
    """The first release of the next maintenance line: 10.2.10-h14 -> 10.2.11."""
    major, minor, patch, _ = versions.parse(version)
    return f"{major}.{minor}.{patch + 1}"


def _key(text):
    return versions.parse(text)


def _complete(intervals, fixes):
    """Explicit affected intervals for branches whose fixes stand alone (module docstring).

    A branch is rebuilt only when it has an affected interval and a fix that ends none of
    them; a branch already written out in full is left as it is.
    """
    by_branch = {}
    for interval in intervals:
        if interval.status != AFFECTED or not interval.end:
            continue
        by_branch.setdefault(_branch_of(interval.end), []).append(interval)
    kept = [i for i in intervals if i.status != AFFECTED or not i.end]
    for branch, affected in by_branch.items():
        ends = {i.end for i in affected}
        own = sorted({f for f in fixes if _branch_of(f) == branch}, key=_key)
        if not branch or all(f in ends for f in own):
            kept += affected
            continue
        top = max([*own, *ends], key=_key)
        start = min(affected, key=lambda i: _key(i.start) if i.start else (0, 0, 0, 0))
        begin, begin_inclusive = start.start, start.start_inclusive
        for fix in own:
            if _key(fix) >= _key(top):
                break
            if begin and _key(fix) <= _key(begin):
                continue
            kept.append(Interval(begin, begin_inclusive, fix, False))
            begin, begin_inclusive = _line_end(fix), True
            if _key(begin) >= _key(top):
                break
        if _key(begin) < _key(top):
            kept.append(Interval(begin, begin_inclusive, top, False))
    return kept


def _condition(record):
    if not isinstance(record, dict):
        return ""
    cna = (record.get("containers") or {}).get("cna") or {}
    texts = [
        str(item.get("value") or "").strip()
        for item in cna.get("configurations") or ()
        if isinstance(item, dict) and item.get("lang", "en").startswith("en")
    ]
    return " ".join(t for t in texts if t)


def parse(document):
    record = None
    if isinstance(document, dict) and "csaf" in document:
        record = document.get("cve")
        document = document["csaf"]
    try:
        data = csaf.load(document)
        source_id = csaf.tracking_id(data)
        leaves = csaf.all_leaves(data)
    except csaf.CsafError as error:
        return Rejected(str(error))

    affected_ids, other_ids, cves, scores = set(), set(), [], defaultdict(list)
    notes = csaf.notes(data["document"].get("notes"))
    for vulnerability in csaf.vulnerabilities(data):
        cve = vulnerability.get("cve")
        if isinstance(cve, str) and cve and cve not in cves:
            cves.append(cve)
        status = vulnerability.get("product_status") or {}
        affected_ids.update(pid for key in _AFFECTED_LISTS for pid in status.get(key) or ())
        other_ids.update(pid for key in _OTHER_LISTS for pid in status.get(key) or ())
        for text in csaf.notes(vulnerability.get("notes")):
            if text not in notes:
                notes.append(text)
        for score in vulnerability.get("scores") or ():
            if isinstance(score, dict):
                for product_id in score.get("products") or ():
                    scores[product_id] += csaf.base_scores(score)

    eol = any(
        _EOL.search(f"{note.get('title', '')} {note.get('text', '')}")
        for note in data["document"].get("notes") or ()
        if isinstance(note, dict) and note.get("category") != "legal_disclaimer"
    ) or any(
        # Palo Alto states it in the revision history ("end-of-life (EoL) versions are
        # presumed to be affected").
        _EOL.search(str(entry.get("summary") or "")) and "presumed" in str(entry.get("summary"))
        for entry in (data["document"].get("tracking") or {}).get("revision_history") or ()
        if isinstance(entry, dict)
    )
    condition = _condition(record)

    intervals, fixed, product_scores, problems = (
        defaultdict(list),
        defaultdict(list),
        defaultdict(list),
        {},
    )
    for leaf in leaves:
        if leaf.product_id not in affected_ids | other_ids:
            continue
        found = _BRANCH.match(leaf.product_name)
        product, branch = (found["product"], found["branch"]) if found else (leaf.product_name, "")
        product = product or leaf.product_id
        status = AFFECTED if leaf.product_id in affected_ids else NOT_AFFECTED
        try:
            found_intervals, found_fixes = _ranges(leaf.leaf_name.strip(), branch, status)
        except _Unreadable as error:
            problems[product] = f"unreadable version range: {error}"
            continue
        intervals[product] += found_intervals
        fixed[product] += found_fixes
        product_scores[product] += scores.get(leaf.product_id, [])

    statuses = []
    for product in sorted(set(intervals) | set(fixed)):
        if product in problems:
            continue
        best = max(product_scores[product], default=(None, ""))
        statuses.append(
            ProductStatus(
                product=product,
                intervals=tuple(dict.fromkeys(_complete(intervals[product], fixed[product]))),
                fixed=tuple(dict.fromkeys(fixed[product])),
                condition=condition,
                eol_presumed=eol,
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
