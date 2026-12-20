"""Signed-in browsers and audit lookups for the device tests."""

from django.test import Client as Browser

from fmon.audit.models import AuditEntry
from fmon.devices.models import Device
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol

VALUES = {
    "name": "alder-fw-01",
    "product": "fortinet:FortiOS",
    "model_choice": "FortiGate-60F",
    "model": "",
    "serial": "FGT60FTK00000001",
    "version": "7.4.5",
}


def browser_for(user):
    enrol(user)
    browser = Browser(raise_request_exception=False)
    browser.force_login(user)
    return browser


def audit(action):
    with platform_scope():
        return list(AuditEntry.objects.filter(action=action).order_by("occurred_at"))


def devices(**filters):
    with platform_scope():
        return list(Device.objects.filter(**filters).order_by("name"))


def one(name):
    with platform_scope():
        return Device.objects.select_related("client").get(name=name)
