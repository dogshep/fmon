"""Offline import (research section 9): a CSAF file, a ZIP of CSAF files, the KEV file or an
NVD API response, recognised from the content and stored exactly as fetched ones are."""

import io
import json
import zipfile
from dataclasses import dataclass, field
from pathlib import PurePosixPath

from django.db import transaction
from django.utils import timezone

from fmon import vendors
from fmon.advisories import nvd_ranges, services
from fmon.advisories.models import Advisory, RefreshRun
from fmon.audit.record import record
from fmon.clients import permissions
from fmon.scope import platform_scope
from fmon.vendors.base import Rejected

from . import kev, nvd
from .refresh import handled, reject

MAX_FILES = 5000
MAX_UNPACKED = 200 * 1024 * 1024
MAX_UPLOAD = 200 * 1024 * 1024

CSAF, ZIP, KEV_FILE, NVD_FILE = "csaf", "zip", "kev", "nvd"


class ImportRefused(Exception):
    pass


@dataclass
class Outcome:
    kind: str
    counts: dict = field(default_factory=dict)
    rejected: list = field(default_factory=list)


def _json(data):
    try:
        return json.loads(data)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None


def _is_csaf(document):
    if isinstance(document, dict) and isinstance(document.get("csaf"), dict):
        document = document["csaf"]
    return isinstance(document, dict) and isinstance(document.get("document"), dict)


def _is_nvd(document):
    return (
        isinstance(document, dict)
        and isinstance(document.get("vulnerabilities"), list)
        and ("resultsPerPage" in document or document.get("format") == "NVD_CVE")
    )


def detect(data):
    """The kind of an uploaded file, from its content; ImportRefused when it is none of them."""
    if data[:4] == b"PK\x03\x04":
        return ZIP, None
    document = _json(data)
    if document is None:
        raise ImportRefused("The file is neither JSON nor a ZIP archive.")
    if kev.looks_like(document):
        return KEV_FILE, document
    if _is_nvd(document):
        return NVD_FILE, document
    if _is_csaf(document):
        return CSAF, document
    raise ImportRefused("The file is not a CSAF advisory, the KEV catalogue or an NVD response.")


def _members(data):
    """The JSON files of a ZIP, after checking its size, count and paths."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise ImportRefused("The ZIP archive cannot be read.") from None
    entries = archive.infolist()
    if len(entries) > MAX_FILES:
        raise ImportRefused(f"The archive holds more than {MAX_FILES:,} files.")
    if sum(e.file_size for e in entries) > MAX_UNPACKED:
        raise ImportRefused("The archive is larger than 200 MB unpacked.")
    for entry in entries:
        path = PurePosixPath(entry.filename.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts or ":" in entry.filename:
            raise ImportRefused("The archive has a path outside the archive.")
    files = []
    for entry in entries:
        if entry.is_dir() or not entry.filename.lower().endswith(".json"):
            continue
        with archive.open(entry) as member:
            body = member.read(entry.file_size + 1)
        if len(body) > entry.file_size:
            raise ImportRefused("The archive's sizes are not what it says.")
        files.append((entry.filename, body))
    return files


def _store_csaf(name, document, collected_by, actor, counts, run, outcome):
    vendor = next((v for v in vendors.all() if v.claims(document)), None)
    if vendor is None:
        counts["skipped"] += 1
        return
    parsed = vendor.parse_advisory(document)
    if isinstance(parsed, Rejected):
        counts["rejected"] += 1
        reject(vendor.key, "", name, parsed.reason, run, actor)
        outcome.rejected.append(f"{name}: {parsed.reason}")
        return
    if not handled(vendor, parsed):
        counts["skipped"] += 1
        return
    before = (
        Advisory.objects.filter(vendor=vendor.key, source_id=parsed.source_id)
        .values_list("current_revision__number", flat=True)
        .first()
    )
    advisory = services.store(vendor.key, parsed, document, collected_by, actor=actor)
    if nvd_ranges.needs_nvd(parsed):
        nvd_ranges.fill(
            Advisory.objects.select_related("current_revision").get(pk=advisory.pk), actor=actor
        )
    number = Advisory.objects.values_list("current_revision__number", flat=True).get(pk=advisory.pk)
    key = "new" if before is None else "changed" if number != before else "unchanged"
    counts[key] += 1


def import_file(name, data, *, user=None, actor=None):
    """Import one file. A person must be a Platform Administrator; the console passes actor."""
    if user is not None:
        permissions.check(user, permissions.FEEDS_MANAGE, None)
    actor = actor or user
    if len(data) > MAX_UPLOAD:
        raise ImportRefused("The file is larger than 200 MB.")
    kind, document = detect(data)
    files = _members(data) if kind == ZIP else None
    collected_by = f"import:{user.pk if user is not None else 'console'}"
    outcome = Outcome(kind)
    with platform_scope(), transaction.atomic():
        run = RefreshRun.objects.create(trigger="import", started_by=user)
        if kind in (CSAF, ZIP):
            counts = dict.fromkeys(
                ("files", "new", "changed", "unchanged", "rejected", "skipped"), 0
            )
            for member, body in files if files is not None else [(name, data)]:
                counts["files"] += 1
                parsed = _json(body)
                if not _is_csaf(parsed):
                    counts["rejected"] += 1
                    reject("import", "", member, "not a CSAF file", run, actor)
                    outcome.rejected.append(f"{member}: not a CSAF file")
                    continue
                _store_csaf(member, parsed, collected_by, actor, counts, run, outcome)
        elif kind == KEV_FILE:
            changed = kev.apply(kev.read(document))
            counts = {"listed": len(document["vulnerabilities"]), "changed": changed}
            if changed:
                services.bump_generation()
        else:
            records, *_ = nvd.read(data)
            changed = sum(nvd.save(r) for r in records)
            nvd_ranges.fill_for({r.cve_id for r in records}, actor=actor)
            counts = {"records": len(records), "changed": changed}
            if changed:
                services.bump_generation()
        outcome.counts = counts
        run.finished_at = timezone.now()
        run.outcome = "partial" if outcome.rejected else "success"
        run.counts = {kind: counts}
        run.save()
        record(
            "feed.imported",
            "success",
            actor=actor,
            target=("refresh", run.pk, "import"),
            details={"file": name[:200], "kind": kind, "counts": counts},
        )
    return outcome
