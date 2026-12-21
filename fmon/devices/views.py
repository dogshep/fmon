"""Device pages: a client's list, one device with the source of each value, and the
spreadsheet import with its preview."""

from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from fmon import vendors
from fmon.access import SIGNED_IN, access
from fmon.accounts.models import User
from fmon.clients import permissions as p
from fmon.clients import services as client_services
from fmon.matching import export, marks, results
from fmon.matching.fixall import fix_all
from fmon.matching.models import AFFECTED, CONDITIONAL, OLDER_BRANCH, UNKNOWN, Match
from fmon.vendors.base import find_model, from_json

from . import importing, services
from .importing import ImportRefused
from .models import IMPORT, PARSED, PERSON, TRACKED
from .services import DeviceError

LABELS = {
    "vendor": "Vendor",
    "product": "Product",
    "model": "Model",
    "serial": "Serial number",
    "name": "Name",
    "version": "Version",
}
NOT_LISTED = "__typed__"
# Results the fix-all version must clear (unknown ones are not known to affect the device).
FIX_ALL_RESULTS = (AFFECTED, CONDITIONAL, OLDER_BRANCH)


def _choices():
    """Products and listed models per vendor, for the form."""
    return [
        {
            "key": vendor.key,
            "label": vendor.label,
            "products": list(vendor.products),
            "models": sorted(vendor.models, key=lambda m: (m.product, m.name)),
        }
        for vendor in vendors.all()
    ]


def _values(request, device=None):
    """The form's values; a model picked from the list wins over a typed one."""
    values = {key: request.POST.get(key, "") for key in ("name", "serial", "version")}
    product = request.POST.get("product", "")
    vendor_key, _, product = product.partition(":")
    values["vendor"], values["product"] = vendor_key, product
    picked = request.POST.get("model_choice", "")
    values["model"] = request.POST.get("model", "") if picked in ("", NOT_LISTED) else picked
    return values


def _form(request, template, context, values, error=None):
    listed = None
    if values.get("model") and values.get("vendor") in {v.key for v in vendors.all()}:
        listed = find_model(vendors.get(values["vendor"]), values["model"])
    context = {
        "listed_model": listed.name if listed else "",
        "typed_model": "" if listed else values.get("model", ""),
        **context,
        "vendors": _choices(),
        "values": values,
        "selected_product": f"{values.get('vendor', '')}:{values.get('product', '')}",
        "not_listed": NOT_LISTED,
        "error": error,
    }
    return render(request, template, context, status=400 if error else 200)


def _counts(devices):
    found = {}
    for device_id, result in Match.objects.filter(device__in=devices).values_list(
        "device_id", "result"
    ):
        found.setdefault(device_id, {}).setdefault(result, 0)
        found[device_id][result] += 1
    return found


@access(p.DEVICE_VIEW)
@require_http_methods(["GET"])
def device_list(request, client_id):
    client = client_services.get(request.user, client_id, p.DEVICE_VIEW)
    archived = request.GET.get("archived") == "1"
    devices = services.listing(request.user, client, archived=archived)
    counts = _counts(devices)
    rows = [
        {
            "device": device,
            "counts": [
                (label, counts.get(device.pk, {}).get(key, 0))
                for key, label in (
                    (AFFECTED, "affected"),
                    (CONDITIONAL, "if a feature is in use"),
                    (OLDER_BRANCH, "older branch"),
                    (UNKNOWN, "unknown"),
                )
            ],
        }
        for device in devices
    ]
    context = {
        "client": client,
        "rows": rows,
        "archived": archived,
        "can_manage": p.allows(request.user, p.DEVICE_MANAGE, client),
    }
    return render(request, "devices/list.html", context)


@access(p.DEVICE_MANAGE)
@require_http_methods(["GET", "POST"])
def device_new(request, client_id):
    client = client_services.get(request.user, client_id, p.DEVICE_MANAGE)
    if request.method == "GET":
        return _form(request, "devices/form.html", {"client": client}, {})
    values = _values(request)
    try:
        device = services.add(request.user, client, values)
    except DeviceError as error:
        return _form(request, "devices/form.html", {"client": client}, values, str(error))
    return redirect("device", device.pk)


def _people(ids):
    wanted = [i for i in ids if i]
    found = {}
    for user in User.objects.filter(pk__in=wanted):
        found[str(user.pk)] = user.display_name
    return found


def _source_text(source, people):
    if not source:
        return ""
    who = people.get(source.get("by"), "a person no longer listed")
    kind = source.get("kind")
    if kind == PERSON:
        return f"entered by {who}"
    if kind == IMPORT:
        return f"imported by {who}"
    return f"collected by {source.get('by') or 'a connector'}"


@access(p.DEVICE_VIEW)
@require_http_methods(["GET"])
def device_detail(request, device_id):
    device = services.get(request.user, device_id)
    changes = [
        {
            "at": change.changed_at,
            "how": "imported" if change.kind == IMPORT else "entered",
            "by": change.changed_by.display_name if change.changed_by else "the system",
            "edit": bool(change.before),
            "items": [
                (LABELS.get(key, key), change.before.get(key, ""), value)
                for key, value in change.after.items()
            ],
        }
        for change in device.changes.select_related("changed_by").order_by("-changed_at")
    ]
    people = _people([s.get("by") for s in device.sources.values()])
    values = [
        {
            "label": LABELS[key],
            "value": getattr(device, key),
            "source": _source_text(device.sources.get(key), people),
            "at": device.sources.get(key, {}).get("at", ""),
        }
        for key in TRACKED
    ]
    matches = _matches(device)
    context = {
        "device": device,
        "client": device.client,
        "values": values,
        "vendor_label": vendors.get(device.vendor).label,
        "matches": matches,
        "fix": _fix_all(device, matches),
        "changes": changes,
        "can_manage": p.allows(request.user, p.DEVICE_MANAGE, device.client),
        "can_mark": p.allows(request.user, p.MATCH_MARK, device.client),
    }
    return render(request, "devices/detail.html", context)


def _matches(device):
    """Every stored match of the device with what it shows and its newest mark, worst first."""
    latest = marks.latest(device)
    found = []
    for row in Match.objects.filter(device=device).select_related(
        "advisory", "advisory__current_revision"
    ):
        mark = latest.get(row.advisory_id)
        found.append(
            {
                "advisory": row.advisory,
                "shown": results.shown(device, row.advisory),
                "match": row,
                "markable": row.result in marks.MARKABLE,
                "mark": mark,
                "mark_state": marks.state(mark) if mark else None,
            }
        )
    found.sort(key=lambda m: (results.ORDER.index(m["shown"].result), m["advisory"].source_id))
    return found


def _fix_all(device, matches):
    """The lowest version on the device's branch that fixes every advisory affecting it.

    None when nothing affects it; ``version`` empty when no single version does.
    """
    affecting = [m for m in matches if m["shown"].result in FIX_ALL_RESULTS]
    if not affecting or device.version_state != PARSED:
        return None
    vendor = vendors.get(device.vendor)
    standards = [from_json(m["advisory"].current_revision.normalized) for m in affecting]
    version = fix_all(device, standards, vendor)
    branch = vendor.branch(vendor.parse_version(device.product, device.version))
    return {"version": version or "", "branch": branch, "count": len(affecting)}


@access(p.DEVICE_VIEW)
@require_http_methods(["GET"])
def device_export(request, device_id):
    device = services.get(request.user, device_id)
    return export.respond(
        request.user,
        "device",
        {"device": str(device.pk)},
        export.DEVICE_COLUMNS,
        export.device_rows(device, _matches(device)),
        [device.client],
        "device",
    )


@access(p.DEVICE_MANAGE)
@require_http_methods(["GET", "POST"])
def device_edit(request, device_id):
    device = services.get(request.user, device_id, p.DEVICE_MANAGE)
    context = {"client": device.client, "device": device}
    if request.method == "GET":
        values = {key: getattr(device, key) for key in TRACKED}
        return _form(request, "devices/form.html", context, values)
    values = _values(request, device)
    try:
        services.edit(request.user, device, values)
    except DeviceError as error:
        return _form(request, "devices/form.html", context, values, str(error))
    return redirect("device", device.pk)


@access(p.DEVICE_MANAGE)
@require_http_methods(["GET", "POST"])
def device_archive(request, device_id):
    device = services.get(request.user, device_id, p.DEVICE_MANAGE)
    if request.method == "POST":
        services.archive(request.user, device)
        return redirect("devices", device.client_id)
    return render(request, "devices/archive.html", {"device": device, "client": device.client})


@access(p.DEVICE_MANAGE)
@require_http_methods(["POST"])
def device_restore(request, device_id):
    device = services.get(request.user, device_id, p.DEVICE_MANAGE)
    services.restore(request.user, device)
    return redirect("device", device.pk)


@access(p.DEVICE_MANAGE)
@require_http_methods(["GET", "POST"])
def device_import(request, client_id):
    client = client_services.get(request.user, client_id, p.DEVICE_MANAGE)
    error = None
    if request.method == "POST":
        upload = request.FILES.get("file")
        if upload is None:
            error = "Choose a file."
        else:
            data = upload.read(importing.MAX_BYTES + 1)
            try:
                batch = importing.preview(request.user, client, upload.name, data)
            except (ImportRefused, DeviceError) as problem:
                error = str(problem)
            else:
                return redirect("device_import_batch", client.pk, batch.pk)
    context = {"client": client, "error": error, "help": importing.column_help()}
    return render(request, "devices/import.html", context, status=400 if error else 200)


@access(p.DEVICE_MANAGE)
@require_http_methods(["GET", "POST"])
def device_import_batch(request, client_id, batch_id):
    client = client_services.get(request.user, client_id, p.DEVICE_MANAGE)
    batch = importing.get_batch(request.user, client, batch_id)
    error, done = None, None
    if request.method == "POST":
        action = request.POST.get("action")
        try:
            if action == "confirm":
                done = importing.confirm(request.user, batch)
            elif action == "cancel":
                importing.cancel(request.user, batch)
            else:
                error = "Choose confirm or cancel."
        except DeviceError as problem:
            error = str(problem)
        batch.refresh_from_db()
    context = {
        "client": client,
        "batch": batch,
        "rows": batch.rows,
        "counts": importing.counts(batch),
        "done": done,
        "error": error,
        "labels": LABELS,
    }
    return render(request, "devices/batch.html", context, status=400 if error else 200)


@access(SIGNED_IN)
@require_http_methods(["GET"])
def device_template(request):
    response = HttpResponse(importing.template(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = 'attachment; filename="fmon-devices.csv"'
    return response


@access(SIGNED_IN)
@require_http_methods(["GET"])
def device_template_xlsx(request):
    response = HttpResponse(
        importing.template_xlsx(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    response["Content-Disposition"] = 'attachment; filename="fmon-devices.xlsx"'
    return response
