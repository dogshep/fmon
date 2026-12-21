"""Device lists from a spreadsheet: preview, confirm, cancel, limits (T060, research 13)."""

from datetime import timedelta
from pathlib import Path

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.utils import timezone

from fmon.devices import importing
from fmon.devices.models import ImportBatch
from fmon.matching.models import DEVICE, RecalcRequest
from fmon.scope import platform_scope
from tests.devices.helpers import audit, browser_for, devices, one

pytestmark = pytest.mark.django_db

FILES = Path(__file__).resolve().parent.parent / "fixtures" / "devices"


@pytest.fixture
def engineer(users):
    return browser_for(users["engineer"])


def upload(browser, client, name, data=None):
    data = (FILES / name).read_bytes() if data is None else data
    return browser.post(
        f"/clients/{client.pk}/devices/import", {"file": SimpleUploadedFile(name, data)}
    )


def batch_of(response):
    batch_id = response["Location"].rstrip("/").rsplit("/", 1)[1]
    with platform_scope():
        return ImportBatch.objects.get(pk=batch_id)


def outcomes(batch):
    return [(row["values"].get("name"), row["outcome"]) for row in batch.rows]


def test_preview_saves_nothing_then_confirm_applies(users, clients, engineer):
    response = upload(engineer, clients[0], "commas.csv")
    assert response.status_code == 302
    batch = batch_of(response)
    assert outcomes(batch) == [
        ("alder-fw-01", "new"),
        ("alder-fw-02", "new"),
        ("alder-pa-01", "new"),
        ("alder-fmg-01", "new"),
    ]
    assert devices() == []
    (previewed,) = audit("device.import_previewed")
    assert previewed.details["new"] == 4
    page = engineer.get(response["Location"]).content.decode()
    assert "4 new" in page and "Nothing has changed yet" in page

    done = engineer.post(response["Location"], {"action": "confirm"})
    assert done.status_code == 200
    assert [d.name for d in devices()] == [
        "alder-fmg-01",
        "alder-fw-01",
        "alder-fw-02",
        "alder-pa-01",
    ]
    device = one("alder-fw-02")
    assert device.model == "100F" and device.model_listed
    assert device.sources["version"]["kind"] == "import"
    assert device.sources["version"]["by"] == str(users["engineer"].pk)
    (imported,) = audit("device.imported")
    assert imported.details["created"] == 4
    with platform_scope():
        assert RecalcRequest.objects.filter(kind=DEVICE).count() == 4
    assert "imported by Engineer" in engineer.get(f"/devices/{device.pk}").content.decode()


def test_semicolons_and_xlsx(clients, engineer):
    engineer.post(upload(engineer, clients[0], "semicolons.csv")["Location"], {"action": "confirm"})
    engineer.post(upload(engineer, clients[0], "devices.xlsx")["Location"], {"action": "confirm"})
    names = [d.name for d in devices()]
    assert names == ["birch-fw-01", "birch-fw-02", "hazel-fw-01", "hazel-pa-01"]
    assert one("hazel-pa-01").serial == "41000000042"
    assert one("birch-fw-01").model == "FortiWiFi-60F"


def test_an_existing_serial_is_an_update_with_differences(clients, engineer):
    engineer.post(upload(engineer, clients[0], "commas.csv")["Location"], {"action": "confirm"})
    changed = (FILES / "commas.csv").read_text().replace("7.4.5,alder-fw-01", "7.4.6,alder-fw-01")
    response = upload(engineer, clients[0], "again.csv", changed.encode())
    batch = batch_of(response)
    first = batch.rows[0]
    assert first["outcome"] == "update"
    assert first["differences"] == {"version": ["7.4.5", "7.4.6"]}
    assert batch.rows[1]["differences"] == {}
    engineer.post(response["Location"], {"action": "confirm"})
    assert one("alder-fw-01").version == "7.4.6"
    assert audit("device.imported")[-1].details["updated"] == 1


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        (
            "unknown-product.csv",
            [
                ("cedar-x-01", "Unknown product"),
                ("cedar-fw-01", None),
                ("cedar-t-01", "Unknown vendor"),
            ],
        ),
        (
            "bad-version.csv",
            [("dogwood-fw-01", "Version could not be read"), ("dogwood-fw-02", None)],
        ),
        (
            "repeated-serial.csv",
            [("elm-fw-01", None), ("elm-fw-02", "serial number appears earlier")],
        ),
    ],
)
def test_unreadable_rows_have_reasons(clients, engineer, name, expected):
    batch = batch_of(upload(engineer, clients[0], name))
    for row, (device, reason) in zip(batch.rows, expected, strict=True):
        assert row["values"]["name"] == device
        if reason is None:
            assert row["outcome"] == "new"
        else:
            assert row["outcome"] == "rejected" and reason in row["reason"]


@pytest.mark.parametrize(
    ("name", "data", "message"),
    [
        ("too-many-rows.csv", None, "more than 5,000 rows"),
        ("too-large.csv", b"vendor,product,name\n" + b"x" * (5 * 1024 * 1024), "larger than 5 MB"),
        ("entity-expansion.xlsx", None, "cannot be read"),
        ("words.csv", b"just,some,words\n1,2,3\n", "Missing: vendor, product, name"),
    ],
)
def test_refused_files(clients, engineer, name, data, message):
    response = upload(engineer, clients[0], name, data)
    assert response.status_code == 400
    assert message in response.content.decode()
    with platform_scope():
        assert not ImportBatch.objects.exists()


def test_cancel(clients, engineer):
    response = upload(engineer, clients[0], "commas.csv")
    engineer.post(response["Location"], {"action": "cancel"})
    assert devices() == []
    assert len(audit("device.import_cancelled")) == 1
    again = engineer.post(response["Location"], {"action": "confirm"})
    assert again.status_code == 400 and devices() == []


def test_a_batch_expires_after_a_day(clients, engineer):
    response = upload(engineer, clients[0], "commas.csv")
    with platform_scope():
        ImportBatch.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
    assert "expired" in engineer.get(response["Location"]).content.decode()
    assert engineer.post(response["Location"], {"action": "confirm"}).status_code == 400
    assert devices() == []


def test_only_the_creator_or_an_administrator_confirms(users, clients, engineer):
    from fmon.clients.models import RoleAssignment
    from tests.conftest import make_user

    response = upload(engineer, clients[0], "commas.csv")
    with platform_scope():
        colleague = make_user("second.engineer@example.com")
        RoleAssignment.objects.create(user=colleague, client=clients[0], role="engineer")
    other = browser_for(colleague)
    assert other.get(response["Location"]).status_code == 200
    assert other.post(response["Location"], {"action": "confirm"}).status_code == 403
    admin = browser_for(users["client_admin"])
    assert admin.post(response["Location"], {"action": "confirm"}).status_code == 200
    assert len(devices()) == 4


def test_another_clients_user_gets_not_found(users, clients, engineer):
    response = upload(engineer, clients[0], "commas.csv")
    batch = batch_of(response)
    outsider = browser_for(users["unassigned"])
    assert outsider.get(response["Location"]).status_code == 404
    # Under another client's address, the batch does not exist either.
    admin = browser_for(users["platform_admin"])
    assert admin.get(f"/clients/{clients[1].pk}/devices/import/{batch.pk}").status_code == 404


def test_the_file_is_not_stored(clients, engineer):
    batch = batch_of(upload(engineer, clients[0], "commas.csv"))
    field_names = {f.name for f in ImportBatch._meta.get_fields()}
    assert not field_names & {"file", "data", "content"}
    assert batch.filename == "commas.csv"


def test_template_lists_columns_and_values(users):
    browser = browser_for(users["viewer"])
    response = browser.get("/devices/template.csv")
    text = response.content.decode()
    assert text.splitlines()[0] == ",".join(importing.COLUMNS)
    assert "fortinet" in text and "PAN-OS" in text
    rows = importing.read(response.content)
    assert rows == []


def test_excel_template_reads_back_empty_and_explains_columns(users):
    import io

    from openpyxl import load_workbook

    browser = browser_for(users["viewer"])
    response = browser.get("/devices/template.xlsx")
    assert response.status_code == 200
    assert importing.read(response.content) == []
    book = load_workbook(io.BytesIO(response.content), read_only=True)
    notes = [row[0] for row in book["How to fill in"].iter_rows(values_only=True) if row]
    assert set(importing.COLUMNS) <= set(notes)


def test_import_page_explains_each_column(clients, engineer):
    page = engineer.get(f"/clients/{clients[0].pk}/devices/import").content.decode()
    for column in importing.COLUMNS:
        assert f"<code>{column}</code>" in page
    assert "/devices/template.xlsx" in page and "/devices/template.csv" in page


def test_an_excel_file_that_unpacks_too_large_is_refused_before_reading():
    """A small .xlsx can unpack to gigabytes of shared strings (T079)."""
    import io
    import zipfile

    from fmon.devices.importing import MAX_UNPACKED, ImportRefused, read

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("xl/sharedStrings.xml", b"\0" * (MAX_UNPACKED + 1))
    data = buffer.getvalue()
    assert len(data) < importing.MAX_BYTES
    with pytest.raises(ImportRefused, match="unpacked"):
        read(data)
