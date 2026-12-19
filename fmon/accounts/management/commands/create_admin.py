import sys

from django.core.management import BaseCommand, CommandError

from fmon.accounts.console import read_password
from fmon.accounts.services import AccountError, create_admin


class Command(BaseCommand):
    help = "Create the first platform administrator and first client."
    stealth_options = ("stdin",)

    def add_arguments(self, parser):
        parser.add_argument("--email")
        parser.add_argument("--name", help="your name, as shown in FMON")
        parser.add_argument("--client", help="name of the first client")

    def handle(self, *args, **options):
        stdin = options.get("stdin") or sys.stdin
        # Prompted for when not given. A piped run must give all three as options.
        for key, prompt in (("email", "Email"), ("name", "Your name"), ("client", "First client")):
            if not options[key]:
                if not stdin.isatty():
                    raise CommandError(f"--{key} is required")
                options[key] = input(f"{prompt}: ")
        password = read_password(stdin)
        if password is None:
            raise CommandError("the passwords differ")
        try:
            user = create_admin(options["email"], options["name"], options["client"], password)
        except AccountError as error:
            raise CommandError(str(error)) from None
        self.stdout.write(f"Created {user.email}. Sign in to set up a second factor.")
