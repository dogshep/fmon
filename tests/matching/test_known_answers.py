"""SC-002: every invented device against every invented advisory gives the known answer,
and none is wrongly "not affected"."""

import pytest

from fmon.matching import recalc, results
from fmon.scope import platform_scope
from tests.matching import known

pytestmark = pytest.mark.django_db


@pytest.fixture
def loaded(db):
    with platform_scope():
        stored = known.load_advisories()
        made = known.load_devices()
        recalc.process_queue(limit=None)
        for device in made.values():
            device.refresh_from_db()
        yield stored, made


def test_the_set_is_big_enough():
    assert len(known.advisory_files()) >= 30
    assert len(known.EXPECTED["vendors"]) == len(known.advisory_files())
    assert {"paloalto", "fortinet"} == set(known.EXPECTED["vendors"].values())
    assert all(len(row) >= 50 for row in known.EXPECTED["expected"].values())


def test_every_pair_gives_the_known_answer(loaded):
    stored, made = loaded
    wrong, wrongly_clear = [], []
    for source_id, expected in known.EXPECTED["expected"].items():
        advisory = stored[source_id]
        for name, want in expected.items():
            got = results.result_of(made[name], advisory)
            if got != want:
                wrong.append(f"{source_id} {name}: expected {want}, got {got}")
                if got == "not_affected":
                    wrongly_clear.append(wrong[-1])
    assert wrongly_clear == []
    assert wrong == []
