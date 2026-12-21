"""Device lists from a spreadsheet (research section 13): preview first, change on confirm.

CSV (UTF-8, comma or semicolon) or XLSX (first sheet), with the columns
``vendor, product, model, serial, version, name``. The file is read in the request and not
kept; its rows are kept in an import batch for 24 hours until confirmed or cancelled.
"""

import csv
import io
import uuid
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from fmon import vendors
from fmon.audit.record import record
from fmon.clients import permissions
from fmon.clients.permissions import DEVICE_MANAGE, ROLES_MANAGE
from fmon.vendors.base import Unparsed

from . import services
from .models import (
    CANCELLED,
    CONFIRMED,
    EXPIRED,
    IMPORT,
    PREVIEW,
    TRACKED,
    Device,
    ImportBatch,
)
from .services import DeviceError

COLUMNS = ("vendor", "product", "model", "serial", "version", "name")
REQUIRED = ("vendor", "product", "name")
MAX_ROWS = 5000
MAX_BYTES = 5 * 1024 * 1024
# A 5,000-row workbook unpacks to a few MB; a small file that unpacks far larger is a bomb.
MAX_UNPACKED = 50 * 1024 * 1024
KEEP = timedelta(hours=24)
NEW, UPDATE, REJECTED = "new", "update", "rejected"


class ImportRefused(Exception):
    """The whole file cannot be used. Shown to the user."""


def _text(value):
    if value is None:
        return ""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    return " ".join(str(value).split())


def _table_from_csv(data):
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ImportRefused("The file is not UTF-8 text or an Excel (.xlsx) file.") from None
    first = text.split("\n", 1)[0]
    delimiter = ";" if first.count(";") > first.count(",") else ","
    return list(csv.reader(io.StringIO(text), delimiter=delimiter))


def _table_from_xlsx(data):
    import zipfile

    from openpyxl import load_workbook

    # zipfile stops reading a member at its stated size, so the stated sizes are a limit.
    try:
        unpacked = sum(entry.file_size for entry in zipfile.ZipFile(io.BytesIO(data)).infolist())
    except zipfile.BadZipFile:
        raise ImportRefused("The Excel file cannot be read.") from None
    if unpacked > MAX_UNPACKED:
        raise ImportRefused("The Excel file is larger than 50 MB unpacked.")
    try:
        book = load_workbook(io.BytesIO(data), read_only=True, data_only=True)
    except Exception:  # openpyxl raises many kinds for a damaged or hostile file
        raise ImportRefused("The Excel file cannot be read.") from None
    try:
        sheet = book.worksheets[0]
        table = []
        for row in sheet.iter_rows(values_only=True):
            table.append(list(row))
            if len(table) > MAX_ROWS + 1:
                break
        return table
    finally:
        book.close()


def read(data):
    """The rows of a file as dicts of the known columns, with their line numbers."""
    if len(data) > MAX_BYTES:
        raise ImportRefused("The file is larger than 5 MB.")
    table = _table_from_xlsx(data) if data[:4] == b"PK\x03\x04" else _table_from_csv(data)
    # Blank rows, and rows starting with "#" (the template's notes), are skipped.
    table = [
        row
        for row in table
        if any(_text(cell) for cell in row) and not _text(row[0]).startswith("#")
    ]
    if not table:
        raise ImportRefused("The file is empty.")
    header = [_text(cell).casefold() for cell in table[0]]
    missing = [name for name in REQUIRED if name not in header]
    if missing:
        raise ImportRefused(
            "The first row must name the columns: "
            + ", ".join(COLUMNS)
            + f". Missing: {', '.join(missing)}."
        )
    if len(table) - 1 > MAX_ROWS:
        raise ImportRefused(f"The file has more than {MAX_ROWS:,} rows.")
    positions = {name: header.index(name) for name in COLUMNS if name in header}
    rows = []
    for number, row in enumerate(table[1:], start=2):
        values = {
            name: _text(row[index]) if index < len(row) else "" for name, index in positions.items()
        }
        rows.append((number, {name: values.get(name, "") for name in COLUMNS}))
    return rows


def _vendor_key(text):
    wanted = text.casefold()
    for vendor in vendors.all():
        if wanted in (vendor.key.casefold(), vendor.label.casefold()):
            return vendor.key
    raise DeviceError(f"Unknown vendor: {text or '(empty)'}")


def _product(vendor, text):
    for product in vendor.products:
        if product.casefold() == text.casefold():
            return product
    raise DeviceError(f"Unknown product for {vendor.label}: {text or '(empty)'}")


def _check(values):
    """Values as they will be saved, or DeviceError with the reason."""
    values = dict(values)
    values["vendor"] = _vendor_key(values["vendor"])
    vendor = vendors.get(values["vendor"])
    values["product"] = _product(vendor, values["product"])
    cleaned = services.clean(values)
    if cleaned["version"]:
        parsed = vendor.parse_version(cleaned["product"], cleaned["version"])
        if isinstance(parsed, Unparsed):
            raise DeviceError(f"Version could not be read: {parsed.reason}")
    return cleaned


def _existing(client):
    devices = list(Device.objects.filter(client=client))
    by_serial = {d.serial.casefold(): d for d in devices if d.serial}
    by_name = {d.name.casefold(): d for d in devices}
    return by_serial, by_name


def _plan(client, rows):
    by_serial, by_name = _existing(client)
    seen_serials, seen_names = set(), set()
    planned = []
    for number, values in rows:
        entry = {"line": number, "values": values}
        try:
            cleaned = _check(values)
            serial, name = cleaned["serial"].casefold(), cleaned["name"].casefold()
            if serial and serial in seen_serials:
                raise DeviceError("The serial number appears earlier in the file.")
            if name in seen_names:
                raise DeviceError("The name appears earlier in the file.")
            device = by_serial.get(serial) if serial else by_name.get(name)
            other = by_name.get(name)
            if other is not None and device is not None and other.pk != device.pk:
                raise DeviceError("Another device of this client already has this name.")
            if device is None and other is not None:
                raise DeviceError("A device with this name already exists with another serial.")
            seen_serials.add(serial)
            seen_names.add(name)
        except DeviceError as error:
            entry.update(outcome=REJECTED, reason=str(error))
            planned.append(entry)
            continue
        entry["values"] = cleaned
        if device is None:
            entry["outcome"] = NEW
        else:
            entry.update(
                outcome=UPDATE,
                device=str(device.pk),
                device_name=device.name,
                differences={
                    key: [getattr(device, key), cleaned[key]]
                    for key in TRACKED
                    if getattr(device, key) != cleaned[key]
                },
            )
        planned.append(entry)
    return planned


def counts(batch):
    found = {NEW: 0, UPDATE: 0, REJECTED: 0}
    for row in batch.rows:
        found[row["outcome"]] += 1
    return found


@transaction.atomic
def preview(user, client, filename, data):
    """Read the file and keep its rows as a batch. Changes no device."""
    permissions.check(user, DEVICE_MANAGE, client)
    rows = _plan(client, read(data))
    batch = ImportBatch.objects.create(
        client=client,
        created_by=user,
        expires_at=timezone.now() + KEEP,
        filename=(filename or "devices")[:255],
        rows=rows,
    )
    record(
        "device.import_previewed",
        "success",
        actor=user,
        client=client,
        target=("import", batch.pk, batch.filename),
        details={"file": batch.filename, **counts(batch)},
    )
    return batch


def get_batch(user, client, batch_id):
    permissions.check(user, DEVICE_MANAGE, client)
    try:
        batch_id = uuid.UUID(str(batch_id))
    except ValueError:
        permissions.not_found()
    batch = ImportBatch.objects.filter(client=client, pk=batch_id).first()
    if batch is None:
        permissions.not_found()
    if batch.state == PREVIEW and batch.expires_at <= timezone.now():
        batch.state = EXPIRED
        batch.save(update_fields=["state"])
    return batch


def _may_decide(user, batch):
    return batch.created_by_id == user.pk or permissions.allows(user, ROLES_MANAGE, batch.client)


def _open(user, batch):
    if batch.state != PREVIEW:
        raise DeviceError(f"This import is {batch.state} and can no longer be changed.")
    if not _may_decide(user, batch):
        permissions.refuse(batch.client)


@transaction.atomic
def confirm(user, batch):
    """Apply the readable rows. Each is checked again: the list may have changed since."""
    permissions.check(user, DEVICE_MANAGE, batch.client)
    batch = ImportBatch.objects.select_for_update().get(pk=batch.pk)
    _open(user, batch)
    done = {"created": 0, "updated": 0, "unchanged": 0, "failed": 0, "rejected": 0}
    for row in batch.rows:
        if row["outcome"] == REJECTED:
            done["rejected"] += 1
            continue
        try:
            with transaction.atomic():
                if row["outcome"] == NEW:
                    services.create(batch.client, row["values"], kind=IMPORT, by=user, actor=user)
                    done["created"] += 1
                else:
                    device = Device.objects.get(client=batch.client, pk=row["device"])
                    changed = services.update(
                        device, row["values"], kind=IMPORT, by=user, actor=user
                    )
                    done["updated" if changed else "unchanged"] += 1
        except (DeviceError, Device.DoesNotExist):
            done["failed"] += 1
    batch.state = CONFIRMED
    batch.save(update_fields=["state"])
    record(
        "device.imported",
        "success",
        actor=user,
        client=batch.client,
        target=("import", batch.pk, batch.filename),
        details={"file": batch.filename, **done},
    )
    return done


@transaction.atomic
def cancel(user, batch):
    permissions.check(user, DEVICE_MANAGE, batch.client)
    batch = ImportBatch.objects.select_for_update().get(pk=batch.pk)
    _open(user, batch)
    batch.state = CANCELLED
    batch.save(update_fields=["state"])
    record(
        "device.import_cancelled",
        "success",
        actor=user,
        client=batch.client,
        target=("import", batch.pk, batch.filename),
    )


def column_help():
    """Each column with whether it is needed, what it accepts and an example. Shown on the
    import page and in both templates."""
    known = list(vendors.all())
    products = "; ".join(f"{vendor.key}: {', '.join(vendor.products)}" for vendor in known)
    first = known[0]
    model = first.models[0].name if first.models else ""
    return [
        (
            "vendor",
            "Required",
            " or ".join(v.key for v in known) + " (the full name also works)",
            first.key,
        ),
        ("product", "Required", products, next(iter(first.products))),
        (
            "model",
            "Optional",
            "a model from the list, by full or short name; any other model is saved and "
            'labelled "model not in list"',
            model,
        ),
        (
            "serial",
            "Optional",
            "unique within the client; an existing serial updates that device",
            "SN0000000001",
        ),
        (
            "version",
            "Optional",
            "as the device shows it; a row whose version cannot be read is left out",
            "7.4.5",
        ),
        (
            "name",
            "Required",
            "unique within the client; without a serial, an existing name updates that device",
            "branch-office-fw-01",
        ),
    ]


def template():
    """The empty CSV template, with notes in "#" rows that the import skips."""
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(COLUMNS)
    for column, needed, accepted, example in column_help():
        writer.writerow([f"# {column} ({needed.lower()}): {accepted}. Example: {example}"])
    writer.writerow(["# Delete these # rows or leave them: the import skips them."])
    return out.getvalue()


def template_xlsx():
    """The Excel template: the columns on the first sheet, notes on a second sheet."""
    from openpyxl import Workbook
    from openpyxl.styles import Font

    book = Workbook()
    sheet = book.active
    sheet.title = "Devices"
    sheet.append(list(COLUMNS))
    for cell in sheet[1]:
        cell.font = Font(bold=True)
    for index, width in enumerate((12, 14, 20, 20, 12, 24), start=1):
        sheet.column_dimensions[chr(64 + index)].width = width
    notes = book.create_sheet("How to fill in")
    notes.append(["Column", "Needed", "Accepted values", "Example"])
    for cell in notes[1]:
        cell.font = Font(bold=True)
    for row in column_help():
        notes.append(list(row))
    notes.append([])
    notes.append(["Only the first sheet is read. At most 5,000 rows and 5 MB."])
    notes.column_dimensions["C"].width = 80
    out = io.BytesIO()
    book.save(out)
    return out.getvalue()
