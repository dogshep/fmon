from django.core.management import BaseCommand, CommandError

from fmon.accounts.services import AccountError, find_user, unlock
from fmon.audit.record import CONSOLE


class Command(BaseCommand):
    help = "Clear a sign-in block."

    def add_arguments(self, parser):
        parser.add_argument("email")

    def handle(self, *args, **options):
        try:
            user = find_user(options["email"])
        except AccountError as error:
            raise CommandError(str(error)) from None
        unlock(user, actor=CONSOLE)
        self.stdout.write(f"Sign-in unblocked for {user.email}.")
