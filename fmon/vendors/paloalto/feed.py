"""Finding and fetching Palo Alto Networks advisories (research sections 2 and 5).

The RSS feed lists every product; only PAN-OS advisories are fetched. The CSAF file and the
CVE JSON 5 record (for conditions) have predictable addresses.
"""

import re

from fmon.feeds.http import FetchError
from fmon.feeds.rss import parse
from fmon.vendors.base import Fetched, Ref
from fmon.vendors.csaf import as_json, vendor_names

BASE = "https://security.paloaltonetworks.com"
RSS = f"{BASE}/rss.xml"
HOSTS = frozenset({"security.paloaltonetworks.com"})
ADVISORY_ID = re.compile(r"(CVE-\d{4}-\d{4,7}|PAN-SA-\d{4}-\d{4})", re.I)
_REFERENCE = re.compile(r"^https?://security\.paloaltonetworks\.com/", re.I)


def ref_for(source_id):
    extra = {"cve": f"{BASE}/json/{source_id}"} if source_id.startswith("CVE-") else {}
    return Ref(source_id, f"{BASE}/csaf/{source_id}", extra)


def discover(http, since=None):
    body = http.get(RSS, accept="application/rss+xml, application/xml").body
    refs = []
    for item in parse(body):
        found = ADVISORY_ID.search(item.link or item.guid)
        if found and "PAN-OS" in item.title:
            refs.append(ref_for(found.group(1).upper()))
    return refs


def fetch(http, ref, etag="", modified=""):
    response = http.get(ref.url, etag=etag, modified=modified)
    if response.not_modified:
        return Fetched(None, ref.url, etag, modified)
    document = as_json(response.body)
    record = None
    if ref.extra.get("cve"):
        try:
            record = as_json(http.get(ref.extra["cve"]).body)
        except FetchError:
            record = None  # no condition record: matches stay plain affected
    bundle = {"csaf": document, "cve": record} if isinstance(document, dict) else document
    return Fetched(bundle, ref.url, response.etag, response.last_modified)


def backfill_ref(http, source_id):
    return ref_for(source_id)


def advisory_ids(url):
    if not _REFERENCE.match(url or ""):
        return []
    return sorted({m.upper() for m in ADVISORY_ID.findall(url)})


def claims(document):
    if isinstance(document, dict) and "csaf" in document:
        document = document["csaf"]
    return "Palo Alto Networks" in vendor_names(document)


def stored_ref(source_id, url):
    return Ref(source_id, url, ref_for(source_id).extra)
