from io import StringIO

import pytest
from django.core.management import CommandError, call_command

from fmon.audit.models import AuditEntry
from fmon.crypto.keys import generate_key_line
from fmon.crypto.models import KeyCheck
from fmon.scope import platform_scope


def run(command):
    out = StringIO()
    call_command(command, stdout=out, stderr=StringIO())
    return out.getvalue()


def test_generate_key_prints_a_usable_key_and_stores_nothing(key_file, settings):
    # No database fixture: any query would fail the test.
    settings.FMON_KEY_FILE = ""
    line = run("generate_key").strip()
    key_file.write_text(line + "\n", encoding="ascii")
    settings.FMON_KEY_FILE = str(key_file)
    from fmon.crypto.keys import load_keyring

    assert load_keyring().primary_id == line.split(":")[0]


@pytest.mark.django_db
def test_check_key_records_the_check_value_then_succeeds():
    run("check_key")
    assert KeyCheck.objects.count() == 1
    run("check_key")
    assert KeyCheck.objects.count() == 1


def failed_entries():
    with platform_scope():
        return list(AuditEntry.objects.filter(action="key.check_failed"))


@pytest.mark.django_db
@pytest.mark.parametrize("damage", ["missing", "other key", "same id, other bytes"])
def test_check_key_fails_with_a_reason_and_records_it(key_file, damage):
    run("check_key")
    original_id = key_file.read_text().split(":")[0]
    if damage == "missing":
        key_file.unlink()
    elif damage == "other key":
        key_file.write_text(generate_key_line(), encoding="ascii")
    else:
        other = generate_key_line().split(":", 1)[1]
        key_file.write_text(f"{original_id}:{other}", encoding="ascii")
    with pytest.raises(CommandError) as error:
        run("check_key")
    assert str(error.value)
    if damage != "missing":
        assert "Put back the saved key file" in str(error.value)
    [entry] = failed_entries()
    assert (entry.actor_type, entry.outcome) == ("console", "failed")
