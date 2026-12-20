"""``fmon match recalc [--all]``: work through the recalculation queue now; ``--all`` first
queues every device against every advisory (after an upgrade that changes a parser or the
model list)."""

from django.core.management import BaseCommand

from fmon.audit.record import CONSOLE, record
from fmon.matching import recalc
from fmon.matching.models import ALL
from fmon.scope import platform_scope


class Command(BaseCommand):
    help = "Recalculate matches now; --all recalculates every device."

    def add_arguments(self, parser):
        actions = parser.add_subparsers(dest="action", required=True)
        again = actions.add_parser("recalc", help="process the recalculation queue")
        again.add_argument("--all", action="store_true", dest="everything")

    def handle(self, *args, action, everything=False, **options):
        if everything:
            with platform_scope():
                recalc.request(ALL)
                record("match.recalc_requested", "success", actor=CONSOLE, details={"all": True})
        handled = recalc.process_queue(limit=None)
        self.stdout.write(f"Recalculation requests handled: {handled}")
