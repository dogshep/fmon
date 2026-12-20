"""Advisory history: changes make new revisions and nothing is overwritten (FR-005)."""

from dataclasses import replace

import pytest
from django.db import DatabaseError, transaction

from fmon.advisories import services
from fmon.advisories.models import Advisory, AdvisoryRevision, Catalogue
from fmon.audit.models import AuditEntry
from fmon.matching.models import RecalcRequest
from fmon.scope import platform_scope
from fmon.vendors.base import AFFECTED, Interval, ProductStatus, StandardAdvisory

pytestmark = pytest.mark.django_db

STANDARD = StandardAdvisory(
    source_id="FAKE-99-001",
    title="Invented advisory",
    cves=("CVE-2099-0001",),
    products=(
        ProductStatus("Widget", (Interval("2.4.0", True, "2.4.5", True, AFFECTED),), ("2.4.6",)),
    ),
)


def generation():
    return Catalogue.objects.get().generation


def actions():
    return list(AuditEntry.objects.order_by("occurred_at").values_list("action", flat=True))


@pytest.fixture
def scoped(db):
    with platform_scope():
        yield


def test_first_save_makes_revision_one(scoped):
    advisory = services.store("fake", STANDARD, {"raw": 1}, "fetch")
    assert advisory.current_revision.number == 1
    assert advisory.current_revision.raw == {"raw": 1}
    assert advisory.current_revision.normalized["source_id"] == "FAKE-99-001"
    assert [c.cve.cve_id for c in advisory.cve_links.all()] == ["CVE-2099-0001"]
    assert advisory.ranges_available
    assert generation() == 1
    assert "advisory.created" in actions()
    assert RecalcRequest.objects.filter(kind="advisory", target_id=advisory.pk).exists()


def test_an_identical_copy_changes_only_the_collection_time(scoped):
    first = services.store("fake", STANDARD, {}, "fetch")
    collected = first.collected_at
    again = services.store("fake", replace(STANDARD, title="Retitled only"), {}, "import:someone")
    assert again.pk == first.pk
    assert again.collected_at > collected
    assert AdvisoryRevision.objects.filter(advisory=first).count() == 1
    assert generation() == 1
    assert RecalcRequest.objects.count() == 1


def test_changed_product_data_makes_revision_two_and_keeps_one(scoped):
    first = services.store("fake", STANDARD, {"v": 1}, "fetch")
    changed = replace(
        STANDARD,
        products=(
            ProductStatus(
                "Widget", (Interval("2.4.0", True, "2.4.6", True, AFFECTED),), ("2.4.7",)
            ),
        ),
    )
    second = services.store("fake", changed, {"v": 2}, "fetch")
    numbers = list(
        AdvisoryRevision.objects.filter(advisory=first)
        .order_by("number")
        .values_list("number", "raw")
    )
    assert numbers == [(1, {"v": 1}), (2, {"v": 2})]
    assert second.current_revision.number == 2
    assert generation() == 2
    assert "advisory.revised" in actions()
    assert RecalcRequest.objects.filter(kind="advisory").count() == 2


def test_withdrawal_is_recorded(scoped):
    services.store("fake", STANDARD, {}, "fetch")
    advisory = services.store("fake", replace(STANDARD, withdrawn=True), {}, "fetch")
    assert advisory.withdrawn
    assert "advisory.withdrawn" in actions()


def test_no_readable_product_data_means_ranges_not_available(scoped):
    advisory = services.store("fake", replace(STANDARD, products=()), {}, "fetch")
    assert not advisory.ranges_available


def test_revisions_cannot_be_changed_or_deleted(scoped):
    advisory = services.store("fake", STANDARD, {}, "fetch")
    revision = advisory.current_revision
    revision.notes = "rewritten"
    with pytest.raises(DatabaseError), transaction.atomic():
        revision.save()
    with pytest.raises(DatabaseError), transaction.atomic():
        AdvisoryRevision.objects.filter(pk=revision.pk).delete()
    assert Advisory.objects.get().current_revision.notes == ""
