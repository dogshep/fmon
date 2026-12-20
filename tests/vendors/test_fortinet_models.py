from collections import Counter

from fmon.vendors import get
from fmon.vendors.base import find_model

fortinet = get("fortinet")
SHORT = {m.short_name: m for m in fortinet.models}


def test_common_models_are_listed():
    for short in ("40F", "60F", "100F", "200G"):
        assert short in SHORT
    assert any(m.family == "wireless" and m.name.startswith("FortiWiFi-") for m in fortinet.models)
    assert any(
        m.family == "rugged" and m.name.startswith("FortiGateRugged-") for m in fortinet.models
    )


def test_no_duplicate_short_names():
    assert [s for s, n in Counter(m.short_name for m in fortinet.models).items() if n > 1] == []


def number(model):
    return int("".join(c for c in model.short_name if c.isdigit()))


def test_chassis_run_their_own_build():
    chassis = [m for m in fortinet.models if m.short_name[0].isdigit() and number(m) >= 6000]
    assert {m.short_name for m in chassis} >= {"6001F", "6501F", "7081F", "7121F"}
    assert all(m.platform == "FortiOS-6K7K" for m in chassis)
    assert all(m.platform == "FortiOS" for m in fortinet.models if m not in chassis)


def test_every_entry_has_a_family():
    families = {"desktop", "mid-range", "high-end", "rugged", "wireless"}
    assert all(m.family in families for m in fortinet.models)
    assert all(m.product == "FortiOS" for m in fortinet.models)


def test_typed_names_find_the_entry():
    assert find_model(fortinet, "FortiGate-60F").short_name == "60F"
    assert find_model(fortinet, "fg-60f").short_name == "60F"
    assert find_model(fortinet, "60f").short_name == "60F"
    assert find_model(fortinet, "FortiWiFi-81F-2R-POE").short_name == "FWF-81F-2R-POE"
    assert find_model(fortinet, "FortiGate-60E") is None
