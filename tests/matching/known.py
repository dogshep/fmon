"""Loads the known-answer set: invented advisories and devices (SC-002)."""

import csv
import json
from pathlib import Path

from fmon import vendors
from fmon.advisories import services as advisories
from fmon.audit.record import CONSOLE
from fmon.clients.models import Client
from fmon.devices import services as devices
from fmon.vendors.base import StandardAdvisory

FIXTURES = Path(__file__).parent.parent / "fixtures"
ADVISORIES = FIXTURES / "advisories" / "known-answers"
DEVICES = FIXTURES / "devices" / "known-answers.csv"
EXPECTED = json.loads((FIXTURES / "known-answers.json").read_text())


def advisory_files():
    return sorted(p for p in ADVISORIES.glob("*.json") if not p.name.endswith(".cve.json"))


def load_advisories():
    stored = {}
    for path in advisory_files():
        source_id = path.stem
        vendor = EXPECTED["vendors"][source_id]
        document = json.loads(path.read_text())
        record = path.with_name(f"{source_id}.cve.json")
        if record.exists():
            document = {"csaf": document, "cve": json.loads(record.read_text())}
        standard = vendors.get(vendor).parse_advisory(document)
        assert isinstance(standard, StandardAdvisory), (path.name, standard)
        stored[source_id] = advisories.store(vendor, standard, document, "import:tests")
    return stored


def load_devices(clients=None):
    """Devices of the CSV under clients made by name; returns {name: Device}."""
    clients = dict(clients or {})
    made = {}
    with DEVICES.open(newline="") as handle:
        for row in csv.DictReader(handle):
            name = row.pop("client")
            if name not in clients:
                clients[name] = Client.objects.create(name=name)
            made[row["name"]] = devices.create(
                clients[name], row, kind="import", by=None, actor=CONSOLE
            )
    return made
