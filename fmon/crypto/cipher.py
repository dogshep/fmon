"""AES-256-GCM, with the client and record IDs authenticated alongside each value."""

import os
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .keys import load_keyring

PLATFORM = "platform"


class DecryptError(Exception):
    pass


@dataclass(frozen=True)
class Encrypted:
    ciphertext: bytes
    nonce: bytes
    key_id: str


def _bound_to(client_id, record_id):
    return f"fmon1|{client_id or PLATFORM}|{record_id}".encode()


def encrypt(plaintext, *, client_id, record_id):
    ring = load_keyring()
    nonce = os.urandom(12)
    ciphertext = AESGCM(ring.keys[ring.primary_id]).encrypt(
        nonce, plaintext, _bound_to(client_id, record_id)
    )
    return Encrypted(ciphertext, nonce, ring.primary_id)


def decrypt(value, *, client_id, record_id):
    ring = load_keyring()
    key = ring.keys.get(value.key_id)
    if key is None:
        raise DecryptError(f"the key file does not contain key {value.key_id}")
    try:
        return AESGCM(key).decrypt(value.nonce, value.ciphertext, _bound_to(client_id, record_id))
    except InvalidTag:
        raise DecryptError("the key does not match the stored data") from None
