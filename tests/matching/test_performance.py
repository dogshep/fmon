"""The fleet view and an advisory page stay quick at the target size (SC-004, T070).

100 invented clients, 5,000 devices, 3,000 advisories and 50,000 stored matches, inserted in
bulk. Each page is then asked for by a Platform Administrator, who sees every client, and by a
user of one client, through row-level security.
"""

import time
from datetime import UTC, datetime

import pytest
from django.test import Client as Browser

from fmon.advisories.models import Advisory, AdvisoryCve, AdvisoryRevision, Cve
from fmon.clients.models import Client, RoleAssignment
from fmon.devices.models import PARSED, Device
from fmon.matching import models as m
from fmon.scope import platform_scope
from fmon.vendors.base import Interval, ProductStatus, StandardAdvisory, to_json
from tests.accounts.helpers import enrol
from tests.conftest import make_user

pytestmark = pytest.mark.slow

CLIENTS = 100
DEVICES = 5_000
ADVISORIES = 3_000
MATCHES_PER_DEVICE = 10
LIMIT_SECONDS = 3
NOW = datetime(2099, 1, 1, tzinfo=UTC)
RESULTS = [m.AFFECTED, m.CONDITIONAL, m.OLDER_BRANCH, m.UNKNOWN]


def standard(number):
    return StandardAdvisory(
        source_id=f"FG-IR-98-{number:04}",
        products=(
            ProductStatus(
                "FortiOS",
                intervals=(Interval(start="7.4.0", end=f"7.4.{number % 10}"),),
                fixed=(f"7.4.{number % 10 + 1}",),
            ),
        ),
    )


def fill():
    clients = Client.objects.bulk_create(Client(name=f"Invented {n:03}") for n in range(CLIENTS))
    devices = Device.objects.bulk_create(
        Device(
            client=clients[n % CLIENTS],
            vendor="fortinet",
            product="FortiOS",
            model="FortiGate-60F",
            model_listed=True,
            serial=f"PRF{n:09}",
            name=f"perf-{n:05}",
            version=f"7.4.{n % 10}",
            version_state=PARSED,
        )
        for n in range(DEVICES)
    )
    advisories = Advisory.objects.bulk_create(
        Advisory(
            vendor="fortinet",
            source_id=f"FG-IR-98-{n:04}",
            title=f"Invented {n}",
            collected_at=NOW,
            collected_by="import:tests",
        )
        for n in range(ADVISORIES)
    )
    revisions = AdvisoryRevision.objects.bulk_create(
        AdvisoryRevision(
            advisory=advisory,
            number=1,
            content_hash=f"{n:064}",
            raw={},
            normalized=to_json(standard(n)),
            vendor_score=(n % 100) / 10 if n % 3 else None,
            vendor_severity="HIGH" if n % 3 else "",
        )
        for n, advisory in enumerate(advisories)
    )
    for advisory, revision in zip(advisories, revisions, strict=True):
        advisory.current_revision = revision
    Advisory.objects.bulk_update(advisories, ["current_revision"])
    cves = Cve.objects.bulk_create(
        Cve(cve_id=f"CVE-2098-{n:05}", nvd_score=5.0, nvd_severity="MEDIUM", kev=n % 50 == 0)
        for n in range(ADVISORIES)
    )
    AdvisoryCve.objects.bulk_create(
        AdvisoryCve(advisory=a, cve=c) for a, c in zip(advisories, cves, strict=True)
    )
    m.Match.objects.bulk_create(
        (
            m.Match(
                client=device.client,
                device=device,
                advisory=advisories[(n * 7 + k * 301) % ADVISORIES],
                advisory_revision=revisions[(n * 7 + k * 301) % ADVISORIES],
                result=RESULTS[(n + k) % 4],
                device_version=device.version,
                computed_at=NOW,
            )
            for n, device in enumerate(devices)
            for k in range(MATCHES_PER_DEVICE)
        ),
        batch_size=5_000,
    )
    return clients, advisories


def test_fleet_and_advisory_page_take_under_3_seconds(db, django_db_blocker):
    root = make_user("root@example.com", platform_admin=True)
    engineer = make_user("engineer@example.com")
    with platform_scope():
        clients, advisories = fill()
        RoleAssignment.objects.create(user=engineer, client=clients[7], role="engineer")
    pages = [
        ("/fleet", {}),
        ("/fleet", {"kev": "1"}),
        ("/fleet", {"result": "older_branch", "severity": "HIGH"}),
        ("/fleet", {"page": "40"}),
        (f"/advisories/{advisories[17].pk}", {}),
    ]
    slow = []
    for person in (root, engineer):
        enrol(person)
        browser = Browser()
        browser.force_login(person)
        for path, params in pages:
            start = time.perf_counter()
            response = browser.get(path, params)
            seconds = time.perf_counter() - start
            assert response.status_code == 200
            print(f"{seconds:6.3f}s {person.email} {path} {params}")
            if seconds >= LIMIT_SECONDS:
                slow.append((person.email, path, params, round(seconds, 2)))
    assert slow == []
