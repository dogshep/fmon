"""The lowest version on a device's branch that fixes every advisory (research section 10)."""

from fmon.matching.fixall import fix_all
from tests.matching.fakevendor import FakeVendor, advisory, affected, device, status

vendor = FakeVendor()


def one(start, end, fix, source_id):
    return advisory(status(intervals=[affected(start, end)], fixed=[fix]), source_id=source_id)


def test_the_lowest_version_that_fixes_everything():
    advisories = [
        one("2.4.0", "2.4.5", "2.4.6", "A"),
        one("2.4.0", "2.4.7", "2.4.8", "B"),
        one("2.2.0", "2.2.3", "2.2.4", "C"),
    ]
    assert fix_all(device("2.4.1"), advisories, vendor) == "2.4.8"


def test_a_candidate_that_a_later_advisory_affects_is_skipped():
    advisories = [
        one("2.4.0", "2.4.5", "2.4.6", "A"),
        # 2.4.6 brought a new flaw, fixed in 2.4.9.
        one("2.4.6", "2.4.8", "2.4.9", "B"),
    ]
    assert fix_all(device("2.4.1"), advisories, vendor) == "2.4.9"


def test_no_single_version():
    advisories = [
        one("2.4.0", "2.4.5", "2.4.6", "A"),
        # Affected from 2.4.6 onwards with no fix on this branch.
        advisory(status(intervals=[affected("2.4.6", "2.4.99")]), source_id="B"),
    ]
    assert fix_all(device("2.4.1"), advisories, vendor) is None


def test_nothing_to_fix_is_the_current_version():
    assert fix_all(device("2.4.9"), [one("2.4.0", "2.4.5", "2.4.6", "A")], vendor) == "2.4.9"


def test_an_unreadable_version_has_no_answer():
    assert fix_all(device("x"), [one("2.4.0", "2.4.5", "2.4.6", "A")], vendor) is None


def test_an_older_unlisted_branch_has_no_single_version_on_its_branch():
    assert fix_all(device("2.0.1"), [one("2.4.0", "2.4.5", "2.4.6", "A")], vendor) is None
