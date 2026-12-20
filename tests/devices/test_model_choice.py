"""Choosing or typing a model (T057, FR-022)."""

import pytest

from fmon import vendors
from fmon.matching import recalc
from tests.devices.helpers import VALUES, browser_for, one

pytestmark = pytest.mark.django_db


@pytest.fixture
def engineer(users):
    return browser_for(users["engineer"])


def test_every_listed_model_is_offered_by_short_name(clients, engineer):
    page = engineer.get(f"/clients/{clients[0].pk}/devices/new").content.decode()
    for model in vendors.get("fortinet").models:
        assert f'<option value="{model.name}">{model.short_name} ({model.name})</option>' in page


def test_a_typed_model_not_in_the_list(clients, engineer):
    engineer.post(
        f"/clients/{clients[0].pk}/devices/new",
        {**VALUES, "model_choice": "__typed__", "model": "FortiGate-9999Z"},
    )
    device = one("alder-fw-01")
    assert device.model == "FortiGate-9999Z" and not device.model_listed
    page = engineer.get(f"/devices/{device.pk}").content.decode()
    assert "model not in list" in page


@pytest.mark.parametrize(
    ("product", "model"),
    [("paloalto:PAN-OS", "PA-440"), ("fortinet:FortiManager", "FMG-VM64")],
)
def test_other_products_take_a_typed_model(clients, engineer, product, model):
    response = engineer.post(
        f"/clients/{clients[0].pk}/devices/new",
        {**VALUES, "product": product, "model_choice": "", "model": model, "version": ""},
    )
    assert response.status_code == 302
    device = one("alder-fw-01")
    assert device.model == model and device.product == product.split(":")[1]


def test_no_model_or_serial_is_still_matched_by_product_and_version(clients, engineer):
    from fmon.matching.models import Match
    from fmon.scope import platform_scope
    from tests.matching import helpers as matching

    with platform_scope():
        matching.stored_advisory()
    engineer.post(
        f"/clients/{clients[0].pk}/devices/new",
        {**VALUES, "model_choice": "", "model": "", "serial": "", "version": "7.4.1"},
    )
    device = one("alder-fw-01")
    assert device.model == "" and device.serial == ""
    recalc.process_queue(limit=None)
    with platform_scope():
        assert Match.objects.filter(device=device).exists()
