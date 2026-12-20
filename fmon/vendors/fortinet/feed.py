"""Finding and fetching Fortinet PSIRT advisories (research sections 1 and 5).

New advisories come from the PSIRT RSS feed, whose items carry a ``csaf:link`` to the CSAF
file. For the backfill, the advisory page is read once, only to find its CSAF link.
"""

import re

from fmon.feeds.http import FetchError
from fmon.feeds.rss import parse
from fmon.vendors.base import Fetched, Ref
from fmon.vendors.csaf import as_json

RSS = (
    "https://filestore.fortinet.com/fortiguard/rss/ir.xml",
    "https://www.fortiguard.com/rss/ir.xml",
)
PAGE = "https://fortiguard.fortinet.com/psirt/{}"
HOSTS = frozenset({"filestore.fortinet.com", "www.fortiguard.com", "fortiguard.fortinet.com"})
CSAF_LINK = "{https://fortiguard.fortinet.com/rss/ns/csaf}link"
ADVISORY_ID = re.compile(r"FG-IR-\d{2}-\d{3,5}", re.I)
_PAGE_CSAF = re.compile(
    r"""href=["'](https://filestore\.fortinet\.com/fortiguard/psirt/[^"'<>\s]*csaf[^"'<>\s]*\.json)["']""",
    re.I,
)
_REFERENCE_HOSTS = re.compile(
    r"^https?://(www\.)?(fortiguard\.fortinet\.com|fortiguard\.com)/", re.I
)


def discover(http, since=None):
    """Advisories in the RSS feed, with their CSAF file addresses. Tries the fallback feed."""
    error = None
    for url in RSS:
        try:
            body = http.get(url, accept="application/rss+xml, application/xml").body
        except FetchError as problem:
            error = problem
            continue
        refs = []
        for item in parse(body):
            found = ADVISORY_ID.search(item.link or item.guid)
            link = item.extra.get(CSAF_LINK, "")
            if found and link:
                refs.append(Ref(found.group(0).upper(), link))
        return refs
    raise error


def fetch(http, ref, etag="", modified=""):
    response = http.get(ref.url, etag=etag, modified=modified)
    if response.not_modified:
        return Fetched(None, ref.url, etag, modified)
    return Fetched(as_json(response.body), ref.url, response.etag, response.last_modified)


def backfill_ref(http, source_id):
    """The CSAF address from the advisory page, or None when the page has no CSAF link."""
    body = http.get(PAGE.format(source_id), accept="text/html").body
    found = _PAGE_CSAF.search(body.decode("utf-8", "replace"))
    return Ref(source_id, found.group(1)) if found else None


def advisory_ids(url):
    if not _REFERENCE_HOSTS.match(url or ""):
        return []
    return sorted({m.upper() for m in ADVISORY_ID.findall(url)})


def claims(document):
    from fmon.vendors.csaf import vendor_names

    return "Fortinet" in vendor_names(document)


def stored_ref(source_id, url):
    return Ref(source_id, url)
