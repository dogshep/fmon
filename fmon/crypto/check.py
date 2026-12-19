from .cipher import DecryptError, Encrypted, decrypt, encrypt
from .keys import load_keyring
from .models import KeyCheck

CHECK_VALUE = b"fmon key check"


def verify_key(*, create=False):
    """Raise unless the key file opens every stored check value.

    With `create`, store one for the current key if it has none yet.
    """
    ring = load_keyring()
    rows = list(KeyCheck.objects.all())
    for row in rows:
        stored = Encrypted(bytes(row.ciphertext), bytes(row.nonce), row.key_id)
        if decrypt(stored, client_id=None, record_id=f"keycheck:{row.key_id}") != CHECK_VALUE:
            raise DecryptError("the key does not match the stored data")
    if create and ring.primary_id not in {row.key_id for row in rows}:
        value = encrypt(CHECK_VALUE, client_id=None, record_id=f"keycheck:{ring.primary_id}")
        KeyCheck.objects.create(key_id=value.key_id, ciphertext=value.ciphertext, nonce=value.nonce)
