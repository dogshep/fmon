"""``fmon feeds refresh|import|reparse|status`` (contracts/cli.md), actor ``console``."""

from pathlib import Path

from django.core.management import BaseCommand, CommandError

from fmon.advisories.models import AdvisorySource, FeedSettings
from fmon.audit.record import CONSOLE
from fmon.feeds import refresh, reparse
from fmon.feeds.importing import MAX_UPLOAD, ImportRefused, import_file
from fmon.matching.models import RecalcRequest
from fmon.scope import platform_scope

SOURCES = ("fortinet", "paloalto", "nvd", "kev")
VENDORS = ("fortinet", "paloalto")


class Command(BaseCommand):
    help = (
        "Refresh advisories now, import an advisory file, read the stored files again, "
        "or show the feeds' status."
    )

    def add_arguments(self, parser):
        actions = parser.add_subparsers(dest="action", required=True)
        run = actions.add_parser("refresh", help="one refresh now (needs the network)")
        run.add_argument("--source", choices=SOURCES, action="append")
        load = actions.add_parser("import", help="import a CSAF, ZIP, KEV or NVD file")
        load.add_argument("file")
        again = actions.add_parser(
            "reparse", help="read the stored advisory files again with the current parsers"
        )
        again.add_argument("--vendor", choices=VENDORS, action="append")
        actions.add_parser("status", help="sources, backfill and queue")

    def handle(self, *args, action, **options):
        getattr(self, f"_{action}")(**options)

    def _refresh(self, source=None, **_):
        result = refresh.run("manual", source, actor=CONSOLE)
        for name, counts in result.counts.items():
            self.stdout.write(f"{name}: {counts}")
        if result.outcome == "failed":
            raise CommandError("The refresh failed; see the reasons above.")
        self.stdout.write(f"Refresh finished: {result.outcome}.")

    def _import(self, file, **_):
        path = Path(file)
        if not path.is_file():
            raise CommandError(f"No such file: {file}")
        with path.open("rb") as handle:
            data = handle.read(MAX_UPLOAD + 1)
        try:
            outcome = import_file(path.name, data, actor=CONSOLE)
        except ImportRefused as error:
            raise CommandError(str(error)) from None
        self.stdout.write(f"Imported {path.name} ({outcome.kind}): {outcome.counts}")
        for line in outcome.rejected:
            self.stdout.write(f"Rejected {line}")

    def _reparse(self, vendor=None, **_):
        outcome = reparse.run(vendor, actor=CONSOLE)
        for name in outcome.changed:
            self.stdout.write(f"Changed {name}")
        self.stdout.write(f"Reparse finished: {outcome.counts}")
        if outcome.changed:
            self.stdout.write(
                "The changed advisories are queued for recalculation: the worker does it, "
                "or run `fmon match recalc`."
            )

    def _status(self, **_):
        with platform_scope():
            settings = FeedSettings.objects.get(id=1)
            for source in AdvisorySource.objects.order_by("key"):
                success = source.last_success_at or "never"
                line = f"{source.key}: last success {success}"
                if source.last_failure_at:
                    line += f"; last failure {source.last_failure_at}: {source.last_failure_reason}"
                if source.key in ("fortinet", "paloalto"):
                    line += f"; backfill {source.backfill_state}"
                self.stdout.write(line)
            waiting = RecalcRequest.objects.filter(taken_at=None).count()
        self.stdout.write(
            f"Refresh every {settings.refresh_hours} h; next {settings.next_refresh_at}"
        )
        self.stdout.write(f"NVD API key: {'set' if settings.nvd_key_set else 'not set'}")
        self.stdout.write(f"Recalculations waiting: {waiting}")
