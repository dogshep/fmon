"""`fmon <command-with-hyphens>` runs the management command with underscores."""

import os
import sys

# These change the schema, so they connect as the role that owns it.
OWNER_COMMANDS = {"migrate"}


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if args and not args[0].startswith("-"):
        args[0] = args[0].replace("-", "_")
        if args[0] in OWNER_COMMANDS:
            os.environ["FMON_DB_OWNER"] = "1"
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "fmon.settings")

    from django.core.management import execute_from_command_line

    execute_from_command_line(["fmon", *args])
