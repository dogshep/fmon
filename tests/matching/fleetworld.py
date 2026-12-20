"""An invented fleet for the fleet, device-page and export tests (user story 3)."""

from django.test import Client as Browser

from fmon.advisories import services as advisories
from fmon.advisories.models import Advisory, Cve
from fmon.audit.record import CONSOLE
from fmon.clients.models import Client, RoleAssignment
from fmon.devices import services as devices
from fmon.matching import recalc
from fmon.scope import platform_scope
from fmon.vendors.base import Interval, Problem, ProductStatus, StandardAdvisory
from tests.accounts.helpers import enrol
from tests.conftest import make_user


def fortios(source_id, cve, start, end, fix, *, score=None, severity="", condition=""):
    return StandardAdvisory(
        source_id=source_id,
        title=f"Invented {source_id}",
        cves=(cve,),
        vendor_score=score,
        vendor_severity=severity,
        products=(
            ProductStatus(
                "FortiOS",
                intervals=(Interval(start=start, end=end),),
                fixed=(fix,),
                condition=condition,
            ),
        ),
    )


ADVISORIES = [
    # Known exploited, critical: 7.4.0 to 7.4.2.
    fortios(
        "FG-IR-99-501", "CVE-2099-5001", "7.4.0", "7.4.2", "7.4.3", score=9.8, severity="CRITICAL"
    ),
    fortios(
        "FG-IR-99-502", "CVE-2099-5002", "7.2.0", "7.2.6", "7.2.7", score=5.0, severity="MEDIUM"
    ),
    # No vendor score: NVD's 7.5 HIGH is used. Only when a feature is in use.
    fortios(
        "FG-IR-99-503", "CVE-2099-5003", "7.4.0", "7.4.4", "7.4.5", condition="SSL VPN is enabled"
    ),
    StandardAdvisory(
        source_id="FG-IR-99-504",
        cves=("CVE-2099-5004",),
        problems=(Problem("FortiOS", "no ranges"),),
    ),
]
DEVICES = {
    "Contoso": [
        ("cts-742", "7.4.2"),
        ("cts-726", "7.2.6"),
        ("cts-705", "7.0.5"),
        ("cts-760", "7.6.0"),
    ],
    "Fabrikam": [("fab-742", "7.4.2")],
}


def browser_for(user):
    enrol(user)
    browser = Browser()
    browser.force_login(user)
    return browser


def build():
    """(clients by name, devices by name, advisories by ID, engineer of Contoso)."""
    with platform_scope():
        stored = {
            a.source_id: advisories.store("fortinet", a, {}, "import:tests") for a in ADVISORIES
        }
        Cve.objects.filter(cve_id="CVE-2099-5001").update(kev=True)
        Cve.objects.filter(cve_id="CVE-2099-5003").update(nvd_score=7.5, nvd_severity="HIGH")
        clients, made = {}, {}
        for name, rows in DEVICES.items():
            clients[name] = Client.objects.create(name=name)
            for number, (device, version) in enumerate(rows):
                made[device] = devices.create(
                    clients[name],
                    {
                        "vendor": "fortinet",
                        "product": "FortiOS",
                        "model": "FortiGate-60F",
                        "serial": f"{name[:3].upper()}{number:08d}",
                        "name": device,
                        "version": version,
                    },
                    kind="import",
                    by=None,
                    actor=CONSOLE,
                )
    recalc.process_queue(limit=None)
    engineer = make_user("engineer@example.com")
    with platform_scope():
        RoleAssignment.objects.create(user=engineer, client=clients["Contoso"], role="engineer")
        stored = {a.source_id: a for a in Advisory.objects.select_related("current_revision")}
    return clients, made, stored, engineer
