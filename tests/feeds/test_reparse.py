"""``fmon feeds reparse``: stored vendor files are read again with the current parsers."""

import io

import pytest
from django.core.management import call_command

from fmon.advisories.models import Advisory
from fmon.audit.models import AuditEntry
from fmon.audit.record import CONSOLE
from fmon.feeds import reparse
from fmon.feeds.importing import import_file
from fmon.matching.models import RecalcRequest
from fmon.scope import platform_scope
from fmon.vendors.fortinet import csaf as fortinet_csaf
from tests.feeds import helpers as h

pytestmark = pytest.mark.django_db


def stored(source_id):
    with platform_scope():
        return Advisory.objects.select_related("current_revision").get(source_id=source_id)


def import_with_old_parser(monkeypatch):
    """Store FG-IR-99-005 as a parser that cannot read "7.0 all versions" did."""
    with monkeypatch.context() as patch:
        patch.setattr(fortinet_csaf, "_whole_branch", lambda text: None)
        import_file("all-versions.json", h.advisory("fortinet", "all-versions.json"), actor=CONSOLE)
    old = stored("FG-IR-99-005")
    assert old.current_revision.normalized["problems"]
    return old


def recalc_requests():
    with platform_scope():
        return RecalcRequest.objects.count()


def test_a_changed_parse_makes_a_new_revision(monkeypatch):
    old = import_with_old_parser(monkeypatch)
    waiting = recalc_requests()

    outcome = reparse.run(actor=CONSOLE)

    assert outcome.counts == {"read": 1, "changed": 1, "unchanged": 0, "rejected": 0, "no_file": 0}
    assert outcome.changed == ["fortinet FG-IR-99-005"]
    new = stored("FG-IR-99-005")
    assert new.current_revision.number == old.current_revision.number + 1
    assert new.current_revision.normalized["problems"] == []
    assert new.current_revision.raw == old.current_revision.raw
    assert new.collected_at == old.collected_at
    assert new.collected_by == old.collected_by
    assert recalc_requests() == waiting + 1
    with platform_scope():
        (entry,) = AuditEntry.objects.filter(action="feed.reparsed")
    assert entry.actor_type == "console"
    assert entry.details["counts"]["changed"] == 1


def test_a_second_run_changes_nothing(monkeypatch):
    import_with_old_parser(monkeypatch)
    reparse.run(actor=CONSOLE)
    number = stored("FG-IR-99-005").current_revision.number

    outcome = reparse.run(actor=CONSOLE)

    assert outcome.counts["unchanged"] == 1 and outcome.counts["changed"] == 0
    assert stored("FG-IR-99-005").current_revision.number == number


def test_reads_the_vendor_file_behind_a_later_revision_without_one(monkeypatch):
    import_with_old_parser(monkeypatch)
    with platform_scope():
        advisory = Advisory.objects.get(source_id="FG-IR-99-005")
        vendor_file = advisory.current_revision
        later = advisory.revisions.create(
            number=vendor_file.number + 1,
            content_hash="x" * 64,
            raw={"nvd_ranges": [], "previous_revision": vendor_file.number},
            normalized=vendor_file.normalized,
        )
        Advisory.objects.filter(pk=advisory.pk).update(current_revision=later)

    assert reparse.run(actor=CONSOLE).counts["changed"] == 1
    assert stored("FG-IR-99-005").current_revision.raw == vendor_file.raw


def test_only_the_named_vendor(monkeypatch):
    import_with_old_parser(monkeypatch)
    assert reparse.run(["paloalto"], actor=CONSOLE).counts["read"] == 0


def test_command(monkeypatch):
    import_with_old_parser(monkeypatch)
    out = io.StringIO()
    call_command("feeds", "reparse", "--vendor", "fortinet", stdout=out)
    assert "Changed fortinet FG-IR-99-005" in out.getvalue()
    assert "'changed': 1" in out.getvalue()
