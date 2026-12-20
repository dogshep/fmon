"""Offline import: recognised by content, ZIP limits, same parser and storage (T046)."""

import io
import json
import zipfile

import pytest

from fmon.advisories.models import Advisory, Cve
from fmon.audit.models import AuditEntry
from fmon.audit.record import CONSOLE
from fmon.clients.permissions import Refused
from fmon.feeds import importing
from fmon.feeds.importing import ImportRefused, import_file
from fmon.scope import platform_scope
from tests.feeds import helpers as h

pytestmark = pytest.mark.django_db


def zipped(files, **options):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, body in files.items():
            archive.writestr(name, body)
    return buffer.getvalue()


def stored():
    with platform_scope():
        return {a.source_id: a for a in Advisory.objects.all()}


def test_a_csaf_file_is_stored_as_an_import(users):
    admin = users["platform_admin"]
    outcome = import_file(
        "FG-IR-99-001.json", h.advisory("fortinet", "FG-IR-99-001.json"), user=admin
    )
    assert outcome.kind == "csaf" and outcome.counts["new"] == 1
    advisory = stored()["FG-IR-99-001"]
    assert advisory.collected_by == f"import:{admin.pk}"
    with platform_scope():
        (entry,) = AuditEntry.objects.filter(action="feed.imported")
    assert entry.details["kind"] == "csaf" and entry.details["counts"]["new"] == 1
    assert entry.actor_id == admin.pk


def test_a_zip_of_csaf_files(users):
    data = zipped(
        {
            "fortinet/FG-IR-99-001.json": h.advisory("fortinet", "FG-IR-99-001.json"),
            "paloalto/PAN-SA-2099-0002.json": h.advisory("paloalto", "PAN-SA-2099-0002.json"),
            "broken.json": h.advisory("fortinet", "not-json.json"),
            "readme.txt": b"ignored",
        }
    )
    outcome = import_file("bundle.zip", data, user=users["platform_admin"])
    assert outcome.kind == "zip"
    assert outcome.counts["files"] == 3 and outcome.counts["new"] == 2
    assert outcome.counts["rejected"] == 1
    assert set(stored()) == {"FG-IR-99-001", "PAN-SA-2099-0002"}


def test_kev_and_nvd_files(users):
    admin = users["platform_admin"]
    import_file("a.json", h.advisory("fortinet", "FG-IR-99-001.json"), user=admin)
    assert import_file("kev.json", h.feed("kev.json"), user=admin).kind == "kev"
    assert import_file("nvd.json", h.feed("nvd-cve.json"), user=admin).kind == "nvd"
    with platform_scope():
        cve = Cve.objects.get(cve_id="CVE-2099-0001")
    assert cve.kev and cve.nvd_score == 9.8


def test_the_console_imports_without_a_person():
    outcome = import_file("a.json", h.advisory("fortinet", "FG-IR-99-001.json"), actor=CONSOLE)
    assert outcome.counts["new"] == 1
    assert stored()["FG-IR-99-001"].collected_by == "import:console"


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (b"hello", "neither JSON"),
        (b'{"something": 1}', "not a CSAF"),
        (zipped({f"f{i}.json": b"{}" for i in range(importing.MAX_FILES + 1)}), "more than"),
        (zipped({"../outside.json": b"{}"}), "outside the archive"),
        (zipped({"/etc/outside.json": b"{}"}), "outside the archive"),
    ],
)
def test_refused_files(users, data, message):
    with pytest.raises(ImportRefused, match=message):
        import_file("x", data, user=users["platform_admin"])
    assert stored() == {}


def test_a_zip_larger_than_the_limit_unpacked_is_refused(users, monkeypatch):
    monkeypatch.setattr(importing, "MAX_UNPACKED", 1000)
    data = zipped({"big.json": b" " * 2000})
    with pytest.raises(ImportRefused, match="200 MB"):
        import_file("x.zip", data, user=users["platform_admin"])


@pytest.mark.parametrize("role", ["client_admin", "engineer", "viewer", "unassigned"])
def test_only_a_platform_administrator_may_import(users, role):
    with pytest.raises(Refused):
        import_file("a.json", h.advisory("fortinet", "FG-IR-99-001.json"), user=users[role])
    assert stored() == {}


def test_reimporting_the_same_file_changes_nothing(users):
    admin = users["platform_admin"]
    data = json.dumps(json.loads(h.advisory("fortinet", "FG-IR-99-001.json"))).encode()
    import_file("a.json", data, user=admin)
    again = import_file("a.json", data, user=admin)
    assert again.counts["unchanged"] == 1
