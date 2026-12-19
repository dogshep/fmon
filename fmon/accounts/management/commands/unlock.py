from django.core.management import BaseCommand

from fmon.accounts.console import recorded
from fmon.accounts.services import find_user, unlock
from fmon.audit.record import CONSOLE


class Command(BaseCommand):
    help = "Clear a sign-in block."

    def add_arguments(self, parser):
        parser.add_argument("email")

    def handle(self, *args, **options):
        with recorded("user.unlocked", options["email"]):
            user = find_user(options["email"])
            unlock(user, actor=CONSOLE)
        self.stdout.write(f"Sign-in unblocked for {user.email}.")
