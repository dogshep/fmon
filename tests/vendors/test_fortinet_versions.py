import pytest

from fmon.vendors import get
from fmon.vendors.base import Unparsed

fortinet = get("fortinet")


@pytest.mark.parametrize("text", ["7.4.5", "v7.4.5", "7.4.5 build2702", "v7.4.5,build2702"])
def test_accepted_forms_are_equal(text):
    assert fortinet.parse_version("FortiOS", text) == fortinet.parse_version("FortiOS", "7.4.5")


def test_order():
    texts = ["7.2.13", "7.4.0", "7.4.5", "7.4.12", "7.6.0"]
    versions = [fortinet.parse_version("FortiOS", t) for t in texts]
    assert versions == sorted(versions)
    assert len(set(versions)) == len(versions)


def test_branch_and_fix_line():
    version = fortinet.parse_version("FortiOS", "7.4.5")
    assert fortinet.branch(version) == "7.4"
    assert fortinet.fix_line(version) == "7.4"
    assert fortinet.branch_order("7.2", "7.4") < 0
    assert fortinet.branch_order("7.10", "7.4") > 0
    assert fortinet.branch_order("7.4", "7.4") == 0


def test_manager_uses_the_same_rules():
    assert fortinet.parse_version("FortiManager", "7.6.1") > fortinet.parse_version(
        "FortiManager", "7.4.12"
    )


@pytest.mark.parametrize("text", ["", "7.4", "7.4.5 special", "7.4.5b", "seven", None])
def test_rejected_with_reason(text):
    result = fortinet.parse_version("FortiOS", text)
    assert isinstance(result, Unparsed)
    assert result.reason


def test_platform_of_chassis_models():
    assert fortinet.platform("FortiOS", "FortiGate-60F") == "FortiOS"
    assert fortinet.platform("FortiOS", "6001F") == "FortiOS-6K7K"
    assert fortinet.platform("FortiOS", "") == "FortiOS"
    assert fortinet.unlisted_newer == "not_affected"
