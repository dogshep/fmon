import uuid

import pytest

from fmon.crypto.cipher import DecryptError, Encrypted, decrypt, encrypt
from fmon.crypto.keys import KeyFileError, generate_key_line, load_keyring

SECRET = b"invented-device-secret"
CLIENT, RECORD = uuid.uuid4(), uuid.uuid4()


def seal(client_id=CLIENT, record_id=RECORD):
    return encrypt(SECRET, client_id=client_id, record_id=record_id)


def open_(value, client_id=CLIENT, record_id=RECORD):
    return decrypt(value, client_id=client_id, record_id=record_id)


def test_round_trip():
    assert open_(seal()) == SECRET
    assert open_(seal(client_id=None), client_id=None) == SECRET


def test_ciphertext_hides_plaintext_and_differs_each_time():
    first, second = seal(), seal()
    assert SECRET not in first.ciphertext
    assert first.ciphertext != second.ciphertext
    assert first.nonce != second.nonce


@pytest.mark.parametrize(
    "kwargs",
    [{"client_id": uuid.uuid4()}, {"client_id": None}, {"record_id": uuid.uuid4()}],
)
def test_bound_to_client_and_record(kwargs):
    with pytest.raises(DecryptError):
        open_(seal(), **kwargs)


def test_tampering_and_unknown_key_are_refused():
    value = seal()
    flipped = bytes([value.ciphertext[0] ^ 1]) + value.ciphertext[1:]
    with pytest.raises(DecryptError):
        open_(Encrypted(flipped, value.nonce, value.key_id))
    with pytest.raises(DecryptError):
        open_(Encrypted(value.ciphertext, value.nonce, "nosuchkey"))


def test_first_key_encrypts_and_all_decrypt(key_file):
    old = seal()
    new_line = generate_key_line()
    key_file.write_text(new_line + "\n" + key_file.read_text(), encoding="ascii")
    assert seal().key_id == new_line.split(":")[0] != old.key_id
    assert open_(old) == SECRET


@pytest.mark.parametrize(
    "content",
    ["", "\n# only a comment\n", "no-separator", "id:not-base64!!", "id:c2hvcnQ=", ":abc"],
)
def test_bad_key_files_raise_without_key_material(key_file, content):
    key_file.write_text(content, encoding="ascii")
    with pytest.raises(KeyFileError) as error:
        load_keyring()
    for part in ("not-base64!!", "c2hvcnQ=", "no-separator", "abc"):
        assert part not in str(error.value)


def test_duplicate_key_ids_are_refused(key_file):
    key_file.write_text(key_file.read_text() * 2, encoding="ascii")
    with pytest.raises(KeyFileError):
        load_keyring()


def test_missing_or_unset_key_file(key_file, settings):
    key_file.unlink()
    with pytest.raises(KeyFileError):
        load_keyring()
    settings.FMON_KEY_FILE = ""
    with pytest.raises(KeyFileError):
        load_keyring()
