"""The device page: each advisory's fixed version and the fix-all version (T065)."""

import pytest

from tests.matching.fleetworld import browser_for, build

pytestmark = pytest.mark.django_db


@pytest.fixture
def world(db):
    return build()


def page(world, name):
    _, devices, _, engineer = world
    response = browser_for(engineer).get(f"/devices/{devices[name].pk}")
    assert response.status_code == 200
    return response


def test_every_advisory_with_its_fixed_version(world):
    response = page(world, "cts-742")
    shown = {m["advisory"].source_id: m["shown"] for m in response.context["matches"]}
    assert shown["FG-IR-99-501"].result == "affected"
    assert shown["FG-IR-99-501"].fixed_version == "7.4.3"
    assert shown["FG-IR-99-503"].result == "conditional"
    assert shown["FG-IR-99-503"].fixed_version == "7.4.5"
    assert shown["FG-IR-99-504"].result == "unknown"
    assert "7.4.3" in response.content.decode()


def test_the_lowest_version_that_fixes_all_on_the_branch(world):
    response = page(world, "cts-742")
    # 7.4.3 still leaves FG-IR-99-503 open; 7.4.5 fixes both. The unknown one is not counted.
    assert response.context["fix"] == {"version": "7.4.5", "branch": "7.4", "count": 2}
    assert "Upgrade to 7.4.5" in response.content.decode()


def test_no_single_version_when_older_branch_matches(world):
    response = page(world, "cts-705")
    assert response.context["fix"]["version"] == ""
    assert "No single version on the 7.0 branch" in response.content.decode()


def test_nothing_to_fix_when_only_unknown(world):
    response = page(world, "cts-760")
    assert response.context["fix"] is None
    assert "Upgrade to" not in response.content.decode()
