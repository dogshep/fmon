"""CISA's Known Exploited Vulnerabilities catalogue (research section 4): one file per refresh."""

import json
from dataclasses import dataclass
from datetime import date

from fmon.advisories.models import Cve

from .http import BIG_LIMIT, FetchError

URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # The catalogue's official GitHub mirror, if the cisa.gov file cannot be read.
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
HOSTS = frozenset({"www.cisa.gov", "raw.githubusercontent.com"})


class KevError(Exception):
    pass


@dataclass(frozen=True)
class Entry:
    added: date | None
    ransomware: str
    due: date | None


def _date(text):
    try:
        return date.fromisoformat(str(text))
    except ValueError:
        return None


def looks_like(data):
    return (
        isinstance(data, dict)
        and isinstance(data.get("vulnerabilities"), list)
        and "catalogVersion" in data
    )


def read(body):
    """cve ID -> Entry. Raises KevError for anything that is not the catalogue."""
    try:
        data = json.loads(body) if isinstance(body, bytes | str) else body
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise KevError("the KEV file is not JSON") from None
    if not looks_like(data):
        raise KevError("the file is not the KEV catalogue")
    entries = {}
    for item in data["vulnerabilities"]:
        if isinstance(item, dict) and isinstance(item.get("cveID"), str):
            entries[item["cveID"].strip().upper()] = Entry(
                added=_date(item.get("dateAdded")),
                ransomware=str(item.get("knownRansomwareCampaignUse") or "")[:10],
                due=_date(item.get("dueDate")),
            )
    if not entries:
        raise KevError("the KEV catalogue lists no CVEs")
    return entries


def fetch(http):
    """Download and read the catalogue, from the mirror when cisa.gov fails."""
    problem = None
    for url in URLS:
        try:
            return read(http.get(url, limit=BIG_LIMIT).body)
        except (FetchError, KevError) as error:
            problem = error
    raise problem


def apply(entries):
    """Mark the known CVEs on the list and clear those that left it; return how many changed.
    The caller sets a platform scope."""
    changed = 0
    for cve in Cve.objects.filter(kev=True).exclude(cve_id__in=list(entries)):
        cve.kev, cve.kev_added_at, cve.kev_ransomware, cve.kev_due_at = False, None, "", None
        cve.save(update_fields=["kev", "kev_added_at", "kev_ransomware", "kev_due_at"])
        changed += 1
    for cve in Cve.objects.filter(cve_id__in=list(entries)):
        entry = entries[cve.cve_id]
        values = (True, entry.added, entry.ransomware, entry.due)
        if (cve.kev, cve.kev_added_at, cve.kev_ransomware, cve.kev_due_at) != values:
            cve.kev, cve.kev_added_at, cve.kev_ransomware, cve.kev_due_at = values
            cve.save(update_fields=["kev", "kev_added_at", "kev_ransomware", "kev_due_at"])
            changed += 1
    return changed
