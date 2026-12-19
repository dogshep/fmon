from django.core.management import BaseCommand, CommandError

from fmon.accounts.console import read_password
from fmon.accounts.services import AccountError, find_user, reset_password
from fmon.audit.record import CONSOLE


class Command(BaseCommand):
    help = "Set a temporary password, end sessions and clear a sign-in block."
    stealth_options = ("stdin",)

    def add_arguments(self, parser):
        parser.add_argument("email")

    def handle(self, *args, **options):
        try:
            user = find_user(options["email"])
            password = read_password(options.get("stdin"))
            if password is None:
                raise CommandError("the passwords differ")
            reset_password(user, password, actor=CONSOLE)
        except AccountError as error:
            raise CommandError(str(error)) from None
        self.stdout.write(f"Temporary password set for {user.email}.")
