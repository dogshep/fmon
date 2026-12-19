from django.core.management import BaseCommand, CommandError

from fmon.accounts.services import AccountError, find_user, reset_mfa
from fmon.audit.record import CONSOLE


class Command(BaseCommand):
    help = "Remove a second factor and end sessions."

    def add_arguments(self, parser):
        parser.add_argument("email")

    def handle(self, *args, **options):
        try:
            user = find_user(options["email"])
        except AccountError as error:
            raise CommandError(str(error)) from None
        reset_mfa(user, actor=CONSOLE)
        self.stdout.write(f"Second factor removed for {user.email}.")
