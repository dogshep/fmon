from django.core.management import BaseCommand

from fmon.accounts.console import recorded
from fmon.accounts.services import find_user, reset_mfa
from fmon.audit.record import CONSOLE


class Command(BaseCommand):
    help = "Remove a second factor and end sessions."

    def add_arguments(self, parser):
        parser.add_argument("email")

    def handle(self, *args, **options):
        with recorded("user.reset", options["email"]):
            user = find_user(options["email"])
            reset_mfa(user, actor=CONSOLE)
        self.stdout.write(f"Second factor removed for {user.email}.")
