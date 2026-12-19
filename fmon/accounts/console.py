"""Shared by the console commands. Secrets are prompted for or piped, never arguments."""

import getpass
import sys


def read_password(stdin):
    """None if the two typed values differ. A pipe supplies one line."""
    stdin = stdin or sys.stdin
    if not stdin.isatty():
        return stdin.readline().rstrip("\r\n")
    password = getpass.getpass("Password: ")
    if getpass.getpass("Password again: ") != password:
        return None
    return password
