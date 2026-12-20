"""`rotate-key` moves every stored value to the first key in the file, or changes nothing."""

from io import StringIO

import pytest
from django.core.management import CommandError, call_command

from fmon.accounts import mfa
from fmon.accounts.models import SecondFactor
from fmon.credentials import services
from fmon.credentials.models import API_TOKEN, Credential
from fmon.crypto.cipher import Encrypted, decrypt
from fmon.crypto.keys import generate_key_line
from fmon.crypto.models import KeyCheck
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol, entries

pytestmark = pytest.mark.django_db

SECRET = "invented-token-for-rotation"


def run(command):
    out = StringIO()
    call_command(command, stdout=out, stderr=StringIO())
    return out.getvalue()


@pytest.fixture
def data(users, clients):
    run("check_key")
    seed = enrol(users["engineer"])
    with platform_scope():
        credential = services.add(
            users["platform_admin"], clients[0], name="Token", type=API_TOKEN, secret=SECRET
        )
    return users["engineer"], seed, credential


def add_new_first_key(key_file):
    old = key_file.read_text(encoding="ascii")
    new = generate_key_line()
    key_file.write_text(f"{new}\n{old}", encoding="ascii")
    return new, old


def key_ids():
    with platform_scope():
        return {
            row.key_id
            for model in (Credential, SecondFactor, KeyCheck)
            for row in model.objects.all()
        }


def read(user, credential):
    with platform_scope():
        row = Credential.objects.get(pk=credential.pk)
        value = Encrypted(bytes(row.ciphertext), bytes(row.nonce), row.key_id)
        secret = decrypt(value, client_id=row.client_id, record_id=services.record_id(row))
    return mfa.factor_secret(mfa.factor_of(user)), secret.decode()


def test_rotate_then_the_old_key_can_go(data, key_file):
    user, seed, credential = data
    new, _ = add_new_first_key(key_file)
    run("rotate_key")
    assert key_ids() == {new.split(":")[0]}
    key_file.write_text(new + "\n", encoding="ascii")
    run("check_key")
    assert read(user, credential) == (seed, SECRET)
    [entry] = entries("key.rotated")
    assert (entry.actor_type, entry.outcome) == ("console", "success")
    assert entry.details == {
        "to": new.split(":")[0],
        "credentials": 1,
        "second_factors": 1,
        "feed_settings": 0,
    }


def test_rotate_moves_the_nvd_key(data, key_file, users):
    from fmon.advisories.models import FeedSettings
    from fmon.feeds import settings as feed_settings

    with platform_scope():
        feed_settings.change(users["platform_admin"], nvd_key="invented-nvd-key-for-rotation")
    new, _ = add_new_first_key(key_file)
    run("rotate_key")
    key_file.write_text(new + "\n", encoding="ascii")
    with platform_scope():
        assert FeedSettings.objects.get(id=1).key_id == new.split(":")[0]
        assert feed_settings.nvd_key() == "invented-nvd-key-for-rotation"
    [entry] = entries("key.rotated")
    assert entry.details["feed_settings"] == 1


def test_a_failure_part_way_leaves_all_data_readable(data, key_file):
    user, seed, credential = data
    before = key_ids()
    with platform_scope():
        # A damaged seed: credentials are done first, then this fails.
        SecondFactor.objects.filter(user=user).update(nonce=b"0" * 12)
    add_new_first_key(key_file)
    with pytest.raises(CommandError):
        run("rotate_key")
    assert key_ids() == before
    [entry] = entries("key.rotated")
    assert entry.outcome == "failed"


def test_a_key_file_without_the_old_key_changes_nothing(data, key_file):
    before = key_ids()
    key_file.write_text(generate_key_line() + "\n", encoding="ascii")
    with pytest.raises(CommandError):
        run("rotate_key")
    assert key_ids() == before
