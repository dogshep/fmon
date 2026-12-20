"""``fmon worker``: the long-running worker service (contracts/cli.md)."""

import logging

from django.core.management import BaseCommand

from fmon.feeds.worker import Worker


class Command(BaseCommand):
    help = "Run the worker: refresh schedule, backfill, weekly sweep, recalculation queue."

    def handle(self, *args, **options):
        # The root logger is set to WARNING in settings, so basicConfig would do nothing here.
        logging.getLogger("fmon.worker").setLevel(logging.INFO)
        Worker().run()
