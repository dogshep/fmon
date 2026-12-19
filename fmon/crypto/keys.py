"""The encryption key file: one `key_id:base64(32 bytes)` per line.

The first key encrypts, all of them decrypt. Errors never include file content.
"""

import base64
import binascii
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from django.conf import settings

KEY_BYTES = 32


class KeyFileError(Exception):
    pass


@dataclass(frozen=True)
class Keyring:
    primary_id: str
    keys: dict = field(repr=False)


def generate_key_line():
    key = base64.b64encode(secrets.token_bytes(KEY_BYTES)).decode("ascii")
    return f"{secrets.token_hex(4)}:{key}"


def load_keyring(path=None):
    path = path or settings.FMON_KEY_FILE
    if not path:
        raise KeyFileError("FMON_KEY_FILE is not set")
    try:
        text = Path(path).read_text(encoding="ascii")
    except FileNotFoundError:
        raise KeyFileError(f"key file not found: {path}") from None
    except (OSError, UnicodeDecodeError):
        raise KeyFileError(f"key file cannot be read: {path}") from None

    keys = {}
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key_id, separator, encoded = line.partition(":")
        try:
            key = base64.b64decode(encoded, validate=True)
        except binascii.Error:
            key = b""
        if not separator or not key_id or len(key_id) > 32 or len(key) != KEY_BYTES:
            raise KeyFileError(f"key file line {number} is not a valid key")
        if key_id in keys:
            raise KeyFileError(f"key file line {number} repeats a key ID")
        keys[key_id] = key
    if not keys:
        raise KeyFileError(f"key file has no keys: {path}")
    return Keyring(primary_id=next(iter(keys)), keys=keys)
