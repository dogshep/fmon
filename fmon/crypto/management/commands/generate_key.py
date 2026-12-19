from django.core.management import BaseCommand

from fmon.crypto.keys import generate_key_line


class Command(BaseCommand):
    help = "Print a new encryption key. Stores nothing."
    requires_system_checks = []

    def handle(self, *args, **options):
        self.stdout.write(generate_key_line())
