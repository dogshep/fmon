"""What every vendor module provides, and the standard records the core reads.

The core (advisories, devices, matching, feeds) imports only this module and the registry.
Versions are opaque: the core gets them from a module's ``parse_version`` and only compares
them, or hands them back to the same module.
"""

from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable

AFFECTED = "affected"
NOT_AFFECTED = "not_affected"
INTERVAL_STATUSES = (AFFECTED, NOT_AFFECTED)

# What a branch newer than every branch an advisory lists means for a vendor.
UNLISTED_NEWER = (NOT_AFFECTED, "unknown")

# StandardAdvisory.ranges_from when the ranges come from NVD, not the vendor's file.
NVD_RANGES = "nvd"

# Bumped when the shape of the standard records changes; stored with each revision.
RECORDS_VERSION = 1


@dataclass(frozen=True)
class Unparsed:
    """A version string the module does not accept."""

    reason: str

    def __bool__(self):
        return False


@dataclass(frozen=True)
class Rejected:
    """An advisory document the module could not read at all."""

    reason: str


@dataclass(frozen=True)
class Interval:
    """Versions between two ends, in the vendor's own spelling. An empty end is open."""

    start: str = ""
    start_inclusive: bool = True
    end: str = ""
    end_inclusive: bool = True
    status: str = AFFECTED

    def __post_init__(self):
        if self.status not in INTERVAL_STATUSES:
            raise ValueError(f"unknown interval status: {self.status}")


@dataclass(frozen=True)
class ProductStatus:
    product: str
    intervals: tuple = ()
    fixed: tuple = ()
    # Model short names the advisory limits itself to; empty means every model.
    models: tuple = ()
    # Only from the vendor's structured data, never guessed from text.
    condition: str = ""
    # The vendor presumes branches it no longer evaluates to be affected.
    eol_presumed: bool = False
    score: float | None = None
    severity: str = ""


@dataclass(frozen=True)
class Problem:
    """A product the advisory names whose data could not be read."""

    product: str
    reason: str


@dataclass(frozen=True)
class StandardAdvisory:
    source_id: str
    title: str = ""
    url: str = ""
    published_at: datetime | None = None
    source_changed_at: datetime | None = None
    cves: tuple = ()
    vendor_score: float | None = None
    vendor_severity: str = ""
    notes: str = ""
    products: tuple = ()
    problems: tuple = ()
    withdrawn: bool = False
    # "nvd" when the products' ranges come from NVD because the vendor's file has none.
    ranges_from: str = ""

    def product_data(self):
        """What decides matches: the records that a new revision is made for."""
        data = {
            "products": [asdict(p) for p in self.products],
            "problems": [asdict(p) for p in self.problems],
            "withdrawn": self.withdrawn,
            "vendor_score": self.vendor_score,
            "vendor_severity": self.vendor_severity,
            "notes": self.notes,
        }
        if self.ranges_from:
            data["ranges_from"] = self.ranges_from
        return data


@dataclass(frozen=True)
class Model:
    name: str
    short_name: str
    family: str
    platform: str
    product: str
    # Other spellings people type, such as the order code ("FG-60F").
    aliases: tuple = ()


@dataclass(frozen=True)
class Ref:
    """An advisory a feed says is new or changed, and where its file is."""

    source_id: str
    url: str
    extra: dict = field(default_factory=dict)


@dataclass(frozen=True)
class Fetched:
    """An advisory document as fetched; ``document`` is None when it had not changed."""

    document: object
    url: str
    etag: str = ""
    last_modified: str = ""

    @property
    def not_modified(self):
        return self.document is None


@runtime_checkable
class Vendor(Protocol):
    key: str
    label: str
    # product name -> the platform names it covers, the product itself first
    products: dict
    models: tuple
    unlisted_newer: str
    hosts: frozenset
    # CPE match string -> the product it stands for, for the NVD backfill
    backfill_cpes: dict

    def parse_version(self, product, text): ...
    def branch(self, version): ...
    def fix_line(self, version): ...
    def branch_order(self, a, b): ...
    def platform(self, product, model): ...
    def parse_advisory(self, document): ...
    def discover(self, http, since): ...
    def fetch(self, http, ref, etag="", modified=""): ...
    def backfill_ref(self, http, source_id): ...
    def stored_ref(self, source_id, url): ...
    def advisory_ids(self, url): ...
    def claims(self, document): ...


def to_json(standard):
    """The standard records as plain JSON values, for AdvisoryRevision.normalized."""
    data = asdict(standard)
    for key in ("published_at", "source_changed_at"):
        data[key] = data[key].isoformat() if data[key] else None
    data["records_version"] = RECORDS_VERSION
    return data


def from_json(data):
    def interval(value):
        return Interval(**value)

    def product(value):
        value = dict(value)
        value["intervals"] = tuple(interval(i) for i in value.get("intervals", ()))
        value["fixed"] = tuple(value.get("fixed", ()))
        value["models"] = tuple(value.get("models", ()))
        return ProductStatus(**value)

    data = {k: v for k, v in data.items() if k != "records_version"}
    for key in ("published_at", "source_changed_at"):
        data[key] = datetime.fromisoformat(data[key]) if data.get(key) else None
    data["cves"] = tuple(data.get("cves", ()))
    data["products"] = tuple(product(p) for p in data.get("products", ()))
    data["problems"] = tuple(Problem(**p) for p in data.get("problems", ()))
    return StandardAdvisory(**data)


def find_model(vendor, text):
    """The model list entry a typed model refers to, by full or short name, or None."""
    return find_in(vendor.models, text)


def find_in(models, text):
    wanted = (text or "").strip().casefold()
    if not wanted:
        return None
    for entry in models:
        names = (entry.name, entry.short_name, *entry.aliases)
        if wanted in (name.casefold() for name in names):
            return entry
    return None


def contains(vendor, product, interval, version):
    """Whether a parsed version lies inside an interval. Unreadable ends make it False."""
    if interval.start:
        start = vendor.parse_version(product, interval.start)
        if isinstance(start, Unparsed):
            return False
        if version < start or (version == start and not interval.start_inclusive):
            return False
    if interval.end:
        end = vendor.parse_version(product, interval.end)
        if isinstance(end, Unparsed):
            return False
        if version > end or (version == end and not interval.end_inclusive):
            return False
    return True
