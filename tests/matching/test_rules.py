"""One case per result rule in data-model.md, with an invented vendor (principle VII)."""

import pytest

from fmon.matching import rules
from fmon.vendors.base import Problem
from tests.matching.fakevendor import (
    FakeVendor,
    advisory,
    affected,
    device,
    not_affected,
    status,
    usual,
)

vendor = FakeVendor()


def decide(dev, adv, *, ranges_available=True, using=vendor):
    return rules.decide(dev, adv, using, ranges_available=ranges_available)


def result(dev, adv, **extra):
    found = decide(dev, adv, **extra)
    return None if found is None else (found.result, found.reason)


# Rule 1
def test_withdrawn_gives_nothing():
    assert (
        decide(device(), advisory(status(intervals=[affected("2.4.0", "2.4.5")]), withdrawn=True))
        is None
    )


def test_another_product_gives_nothing():
    assert decide(device(product="Gadget"), usual()) is None


# Rule 2
@pytest.mark.parametrize("version,reason", [("", "version_missing"), ("2.4", "version_unparsed")])
def test_missing_or_unreadable_version_is_a_device_level_unknown(version, reason):
    found = decide(device(version), usual())
    assert (found.result, found.reason, found.device_level) == ("unknown", reason, True)


def test_device_level_unknown_only_for_the_devices_product():
    assert decide(device("", product="Gadget"), usual()) is None


# Rule 3
def test_a_problem_gives_unknown():
    adv = advisory(problems=[Problem("Widget", "unreadable version range: x")])
    assert result(device(), adv) == ("unknown", "product_unreadable")


def test_ranges_not_available_gives_unknown():
    adv = advisory(problems=[Problem("Widget", "ranges not available")])
    assert result(device(), adv, ranges_available=False) == ("unknown", "ranges_unavailable")


# Rule 4
def test_model_limit_with_missing_model_is_unknown():
    adv = advisory(status(intervals=[affected("2.4.0", "2.4.5")], models=("10",)))
    assert result(device(model=""), adv) == ("unknown", "model_unknown")
    assert result(device(model="Widget-99"), adv) == ("unknown", "model_unknown")


def test_model_limit_listed_but_not_named_gives_nothing():
    adv = advisory(status(intervals=[affected("2.4.0", "2.4.5")], models=("10",)))
    assert decide(device(model="Widget-20"), adv) is None
    assert result(device(model="Widget-10"), adv) == ("affected", "")


# Rule 5
def test_inside_an_affected_interval():
    found = decide(device("2.4.1"), usual())
    assert (found.result, found.fixed_version, found.fixed_other_branch) == (
        "affected",
        "2.4.6",
        False,
    )


def test_inside_with_a_condition_is_conditional():
    found = decide(device("2.4.1"), usual(condition="Only with the example portal on."))
    assert (found.result, found.reason) == ("conditional", "Only with the example portal on.")


def test_open_ends_and_exclusive_ends():
    adv = advisory(
        status(intervals=[affected("2.4.0", "2.4.6", end_inclusive=False)], fixed=["2.4.6"])
    )
    assert result(device("2.4.5"), adv) == ("affected", "")
    assert decide(device("2.4.6"), adv) is None


# Rule 6
def test_inside_a_not_affected_interval_gives_nothing():
    adv = advisory(status(intervals=[affected("2.4.0", "2.4.5"), not_affected("2.4.3", "2.4.3")]))
    assert decide(device("2.4.3"), adv) is None


def test_past_the_affected_interval_with_a_fix_gives_nothing():
    assert decide(device("2.4.6"), usual()) is None
    assert decide(device("2.4.9"), usual()) is None


def test_a_gap_between_affected_intervals_with_its_fix_gives_nothing():
    adv = advisory(
        status(
            intervals=[affected("2.4.0", "2.4.2", end_inclusive=False), affected("2.4.4", "2.4.7")],
            fixed=["2.4.2", "2.4.8"],
        )
    )
    assert decide(device("2.4.3"), adv) is None
    assert result(device("2.4.5"), adv) == ("affected", "")
    assert decide(device("2.4.5"), adv).fixed_version == "2.4.8"


# Rule 7
def test_older_unlisted_branch():
    found = decide(device("2.0.3"), usual())
    assert found.result == "older_branch"
    assert (found.fixed_version, found.fixed_other_branch) == ("2.2.9", True)


def test_a_gap_branch_is_older_branch():
    assert result(device("2.3.1"), usual()) == ("older_branch", "")


def test_end_of_life_presumed_gives_older_branch():
    adv = advisory(status(intervals=[not_affected("2.4.0", "2.4.9")], eol_presumed=True))
    assert result(device("2.2.1"), adv) == ("older_branch", "")


def test_newer_unlisted_branch_follows_the_vendor():
    assert decide(device("2.6.0"), usual()) is None
    unknown_vendor = FakeVendor(unlisted_newer="unknown")
    assert result(device("2.6.0"), usual(), using=unknown_vendor) == (
        "unknown",
        "branch_not_listed",
    )


# Rule 8
def test_below_the_affected_interval_on_a_listed_branch_is_unknown():
    adv = advisory(status(intervals=[affected("2.4.3", "2.4.5")], fixed=["2.4.6"]))
    assert result(device("2.4.1"), adv) == ("unknown", "not_settled")


def test_past_the_interval_without_a_fix_is_unknown():
    adv = advisory(status(intervals=[affected("2.4.0", "2.4.5")]))
    assert result(device("2.4.7"), adv) == ("unknown", "not_settled")


# Platforms
def test_a_platform_the_advisory_does_not_name_is_unknown():
    assert result(device("2.4.1", model="BIG-1"), usual()) == ("unknown", "platform_not_named")


def test_a_platform_the_advisory_names_is_matched_on_its_own_ranges():
    adv = advisory(
        status(intervals=[affected("2.4.0", "2.4.5")], fixed=["2.4.6"]),
        status("Widget-Big", intervals=[affected("2.4.0", "2.4.2")], fixed=["2.4.3"]),
    )
    assert decide(device("2.4.4", model="BIG-1"), adv) is None
    assert decide(device("2.4.1", model="BIG-1"), adv).fixed_version == "2.4.3"


def test_an_advisory_only_for_the_platform_does_not_touch_other_models():
    adv = advisory(status("Widget-Big", intervals=[affected("2.4.0", "2.4.2")], fixed=["2.4.3"]))
    assert decide(device("2.4.1", model="Widget-10"), adv) is None
