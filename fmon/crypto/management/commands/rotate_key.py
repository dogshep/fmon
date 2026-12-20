"""Re-encrypt every stored value with the first key in the key file, all or nothing."""

from django.core.management import BaseCommand, CommandError
from django.db import transaction

from fmon.accounts.models import SecondFactor
from fmon.advisories.models import FeedSettings
from fmon.audit.record import CONSOLE, record
from fmon.credentials.models import Credential
from fmon.credentials.services import record_id
from fmon.crypto.check import verify_key
from fmon.crypto.cipher import DecryptError, Encrypted, decrypt, encrypt
from fmon.crypto.keys import KeyFileError, load_keyring
from fmon.crypto.models import KeyCheck
from fmon.feeds.settings import NVD_KEY_RECORD
from fmon.scope import platform_scope


def _move(rows, primary, bound_to):
    """Re-encrypt the rows of one table that use another key."""
    count = 0
    for row in rows.exclude(key_id=primary).select_for_update():
        binding = bound_to(row)
        old = Encrypted(bytes(row.ciphertext), bytes(row.nonce), row.key_id)
        new = encrypt(decrypt(old, **binding), **binding)
        row.ciphertext, row.nonce, row.key_id = new.ciphertext, new.nonce, new.key_id
        row.save(update_fields=["ciphertext", "nonce", "key_id"])
        count += 1
    return count


def rotate():
    with platform_scope():
        verify_key()
        primary = load_keyring().primary_id
        details = {
            "to": primary,
            "credentials": _move(
                Credential.objects.all(),
                primary,
                lambda row: {"client_id": row.client_id, "record_id": record_id(row)},
            ),
            "second_factors": _move(
                SecondFactor.objects.all(),
                primary,
                lambda row: {"client_id": None, "record_id": row.id},
            ),
            "feed_settings": _move(
                FeedSettings.objects.exclude(ciphertext=None),
                primary,
                lambda row: {"client_id": None, "record_id": NVD_KEY_RECORD},
            ),
        }
        KeyCheck.objects.exclude(key_id=primary).delete()
        verify_key(create=True)
        record("key.rotated", "success", actor=CONSOLE, details=details)
    return details


class Command(BaseCommand):
    help = "Re-encrypt everything with the first key in the key file."

    def handle(self, *args, **options):
        try:
            details = rotate()
        except (KeyFileError, DecryptError) as error:
            with transaction.atomic():
                record("key.rotated", "failed", actor=CONSOLE, details={"reason": str(error)})
            raise CommandError(f"{error}; nothing was changed") from None
        self.stdout.write(
            f"Now using key {details['to']}: {details['credentials']} credentials and "
            f"{details['second_factors']} second factors re-encrypted. "
            "Restart FMON, then remove the old keys from the key file."
        )
