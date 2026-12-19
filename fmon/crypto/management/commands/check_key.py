from django.core.management import BaseCommand, CommandError
from django.db import transaction

from fmon.audit.record import CONSOLE, record
from fmon.crypto.check import verify_key
from fmon.crypto.cipher import DecryptError
from fmon.crypto.keys import KeyFileError


class Command(BaseCommand):
    help = "Verify the encryption key against the stored data."

    def handle(self, *args, **options):
        try:
            with transaction.atomic():
                verify_key(create=True)
        except (KeyFileError, DecryptError) as error:
            record("key.check_failed", "failed", actor=CONSOLE, details={"reason": str(error)})
            raise CommandError(str(error)) from None
        self.stdout.write("Encryption key OK.")
