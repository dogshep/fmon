"""``fmon worker``: the long-running worker service (contracts/cli.md)."""

import logging

from django.core.management import BaseCommand

from fmon.feeds.worker import Worker


class Command(BaseCommand):
    help = "Run the worker: refresh schedule, backfill, weekly sweep, recalculation queue."

    def handle(self, *args, **options):
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
        Worker().run()
