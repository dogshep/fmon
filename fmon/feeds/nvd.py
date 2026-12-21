"""CVE details from the NVD CVE API 2.0 (research sections 3 and 5).

Only CVEs that stored advisories name are fetched: new ones by ``cveId``, changes by
``lastModStartDate``/``lastModEndDate``. The backfill pages ``virtualMatchString``. NVD allows 5
calls in 30 seconds without a key and 50 with one, so calls are spaced 6 or 0.6 seconds apart.
"""

import json
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

from django.utils import timezone

from fmon.advisories.models import Cve

from .http import BIG_LIMIT

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HOSTS = frozenset({"services.nvd.nist.gov"})
WAIT_WITHOUT_KEY = 6.0
WAIT_WITH_KEY = 0.6
PAGE_SIZE = 2000
# NVD refuses a lastModified range longer than 120 days.
MAX_RANGE = timedelta(days=120)
NVD_SOURCE = "nvd@nist.gov"
RANGE_ENDS = (
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)
_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")


class NvdError(Exception):
    pass


@dataclass(frozen=True)
class CveRecord:
    cve_id: str
    description: str = ""
    nvd_score: float | None = None
    nvd_severity: str = ""
    cna_score: float | None = None
    changed_at: datetime | None = None
    references: tuple = field(default=())
    # The vulnerable CPE matches NVD lists, as plain dicts (see ``_ranges``).
    ranges: tuple = field(default=())


def _time(text):
    try:
        value = datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _score(metrics, wanted):
    """The newest CVSS version's base score and severity from the source ``wanted`` picks."""
    for name in _METRICS:
        for entry in metrics.get(name) or ():
            if not isinstance(entry, dict) or not wanted(entry):
                continue
            data = entry.get("cvssData") or {}
            score = data.get("baseScore")
            if isinstance(score, int | float):
                severity = data.get("baseSeverity") or entry.get("baseSeverity") or ""
                return float(score), str(severity).upper()
    return None, ""


def _ranges(cve):
    """NVD's vulnerable CPE matches: product prefix, exact version, and range ends."""
    found = []
    for config in cve.get("configurations") or ():
        for node in (config.get("nodes") or ()) if isinstance(config, dict) else ():
            if not isinstance(node, dict) or node.get("negate"):
                continue
            for match in node.get("cpeMatch") or ():
                if not isinstance(match, dict) or not match.get("vulnerable"):
                    continue
                parts = str(match.get("criteria") or "").split(":")
                if len(parts) < 7 or parts[0] != "cpe" or parts[1] != "2.3":
                    continue
                entry = {
                    "cpe": ":".join(parts[:5]),
                    "version": parts[5],
                    "update": parts[6],
                }
                for name in RANGE_ENDS:
                    if match.get(name):
                        entry[name] = str(match[name])
                if entry not in found:
                    found.append(entry)
    return tuple(found)


def parse(item):
    """One ``vulnerabilities`` entry as a CveRecord, or None when it has no CVE ID."""
    cve = item.get("cve") if isinstance(item, dict) else None
    if not isinstance(cve, dict) or not isinstance(cve.get("id"), str):
        return None
    english = [
        d.get("value", "")
        for d in cve.get("descriptions") or ()
        if isinstance(d, dict) and d.get("lang") == "en"
    ]
    metrics = cve.get("metrics") or {}
    nvd_score, nvd_severity = _score(metrics, lambda e: e.get("source") == NVD_SOURCE)
    cna_score, _ = _score(metrics, lambda e: e.get("source") != NVD_SOURCE)
    references = tuple(
        r["url"] for r in cve.get("references") or () if isinstance(r, dict) and r.get("url")
    )
    return CveRecord(
        cve_id=cve["id"],
        description=english[0] if english else "",
        nvd_score=nvd_score,
        nvd_severity=nvd_severity,
        cna_score=cna_score,
        changed_at=_time(cve.get("lastModified")),
        references=references,
        ranges=_ranges(cve),
    )


def read(body):
    """An NVD API 2.0 response: (records, start index, results on the page, total)."""
    try:
        data = json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise NvdError("the NVD response is not JSON") from None
    if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities"), list):
        raise NvdError("the NVD response has no vulnerabilities list")
    records = [r for r in (parse(i) for i in data["vulnerabilities"]) if r is not None]
    start = int(data.get("startIndex") or 0)
    total = int(data.get("totalResults") or 0)
    return records, start, len(data["vulnerabilities"]), total


def _stamp(value):
    return value.astimezone(UTC).isoformat(timespec="milliseconds")


class Nvd:
    """Spaced calls to the API through an audited client (which carries any key)."""

    def __init__(self, http, *, has_key, sleep=time.sleep, clock=time.monotonic):
        self.http = http
        self.wait = WAIT_WITH_KEY if has_key else WAIT_WITHOUT_KEY
        self.sleep = sleep
        self.clock = clock
        self._last = None

    def _get(self, **params):
        if self._last is not None:
            left = self.wait - (self.clock() - self._last)
            if left > 0:
                self.sleep(left)
        try:
            return read(self.http.get(f"{API}?{urlencode(params)}", limit=BIG_LIMIT).body)
        finally:
            self._last = self.clock()

    def by_id(self, cve_id):
        records, *_ = self._get(cveId=cve_id)
        return next((r for r in records if r.cve_id == cve_id), None)

    def changed(self, start, end):
        """Every CVE changed between two times, in ranges NVD accepts."""
        found = []
        while start < end:
            stop = min(end, start + MAX_RANGE)
            index = 0
            while True:
                records, first, count, total = self._get(
                    lastModStartDate=_stamp(start),
                    lastModEndDate=_stamp(stop),
                    startIndex=index,
                    resultsPerPage=PAGE_SIZE,
                )
                found += records
                index = first + count
                if count == 0 or index >= total:
                    break
            start = stop
        return found

    def by_cpe(self, cpe, start_index=0):
        """One page of CVEs for a CPE match string, and the next index (None at the end)."""
        records, first, count, total = self._get(
            virtualMatchString=cpe, startIndex=start_index, resultsPerPage=PAGE_SIZE
        )
        following = first + count
        return records, (following if count and following < total else None)


def save(record, now=None):
    """Write one record onto the known CVE row; True when anything changed. Caller scopes."""
    cve = Cve.objects.filter(cve_id=record.cve_id).first()
    if cve is None:
        return False
    values = {
        "description": record.description,
        "nvd_score": record.nvd_score,
        "nvd_severity": record.nvd_severity[:10],
        "cna_score": record.cna_score,
        "nvd_changed_at": record.changed_at,
        "nvd_ranges": [dict(r) for r in record.ranges],
    }
    changed = any(getattr(cve, name) != value for name, value in values.items())
    for name, value in values.items():
        setattr(cve, name, value)
    cve.collected_at = now or timezone.now()
    cve.save()
    return changed
