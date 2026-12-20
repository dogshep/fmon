from django.core.management import BaseCommand, CommandError
from django.db import transaction

from fmon.audit.record import CONSOLE, record
from fmon.crypto.check import verify_key
from fmon.crypto.cipher import DecryptError
from fmon.crypto.keys import KeyFileError

WRONG_KEY_HINT = (
    "This is not the key this database was set up with, so FMON will not start."
    " Put back the saved key file (see Back up in docs/install.md)."
)


class Command(BaseCommand):
    help = "Verify the encryption key against the stored data."

    def handle(self, *args, **options):
        try:
            with transaction.atomic():
                verify_key(create=True)
        except (KeyFileError, DecryptError) as error:
            record("key.check_failed", "failed", actor=CONSOLE, details={"reason": str(error)})
            message = str(error)
            if isinstance(error, DecryptError):
                message = f"{message}. {WRONG_KEY_HINT}"
            raise CommandError(message) from None
        self.stdout.write("Encryption key OK.")
