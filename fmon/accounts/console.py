"""Shared by the console commands. Secrets are prompted for or piped, never arguments."""

import getpass
import sys
from contextlib import contextmanager

from django.core.management import CommandError

from fmon.accounts.models import User
from fmon.accounts.services import AccountError
from fmon.audit.record import CONSOLE, record


@contextmanager
def recorded(action, email):
    """Run a console command on an account; if it fails, record that it was tried."""
    try:
        yield
    except (AccountError, CommandError) as error:
        target = ("user", "", User.clean_email(email)[:254])
        details = {"reason": str(error)}
        record(action, "failed", actor=CONSOLE, target=target, details=details)
        raise CommandError(str(error)) from None


def read_password(stdin):
    """None if the two typed values differ. A pipe supplies one line."""
    stdin = stdin or sys.stdin
    if not stdin.isatty():
        return stdin.readline().rstrip("\r\n")
    password = getpass.getpass("Password: ")
    if getpass.getpass("Password again: ") != password:
        return None
    return password
