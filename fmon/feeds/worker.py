"""The worker loop (research section 7): the only process that reaches the internet.

Every 30 seconds it works through the recalculation queue. It runs a refresh when one is due
(on the schedule, or asked for on /feeds/refresh), the weekly sweep when that is due, and in
the time between it moves the backfill on in small steps. SIGTERM lets the current call
finish; a refresh cut short is recorded as partial and changes nothing.
"""

import logging
import signal
import time
import traceback

from fmon import vendors
from fmon.advisories.models import DONE, AdvisorySource
from fmon.matching import recalc
from fmon.scope import platform_scope

from . import refresh

QUEUE_EVERY = 30
log = logging.getLogger("fmon.worker")


class Worker:
    def __init__(self, *, transport=None, sleep=time.sleep, clock=time.monotonic, nvd_sleep=None):
        self.transport = transport
        self.sleep = sleep
        self.clock = clock
        self.nvd_sleep = nvd_sleep
        self.stopping = False

    def stop(self, *_):
        self.stopping = True

    def should_stop(self):
        return self.stopping

    def _options(self):
        return {"transport": self.transport, "stop": self.should_stop}

    def tick(self):
        """One pass: the queue, then a due refresh or sweep, then backfill until the next pass."""
        started = self.clock()
        recalc.process_queue(limit=None)
        if self.stopping:
            return
        if refresh.due():
            log.info("refresh started")
            result = refresh.run("schedule", sleep=self.nvd_sleep, **self._options())
            log.info("refresh finished: %s", result.outcome)
            if not result.counts.get("stopped"):
                refresh.schedule_next()
            recalc.process_queue(limit=None)
            return
        if refresh.sweep_due():
            log.info("weekly sweep started")
            result = refresh.sweep(**self._options())
            log.info("weekly sweep finished: %s", result.outcome)
            recalc.process_queue(limit=None)
            return
        while not self.stopping and self.clock() - started < QUEUE_EVERY:
            if not self.backfill_step():
                break

    def backfill_step(self):
        """One step for the first vendor whose backfill is not done; False when none is left."""
        with platform_scope():
            waiting = set(
                AdvisorySource.objects.exclude(backfill_state=DONE).values_list("key", flat=True)
            )
        for vendor in vendors.all():
            if vendor.key in waiting:
                refresh.backfill_step(vendor.key, sleep=self.nvd_sleep, **self._options())
                return True
        return False

    def run(self):
        signal.signal(signal.SIGTERM, self.stop)
        signal.signal(signal.SIGINT, self.stop)
        log.info("worker started")
        while not self.stopping:
            started = self.clock()
            try:
                self.tick()
            except Exception as error:  # keep the worker alive; the place is in the log
                # The type and the frames only: exception text can carry data.
                frames = "".join(traceback.format_tb(error.__traceback__))
                log.error("worker pass failed: %s\n%s", type(error).__name__, frames)
            while not self.stopping and self.clock() - started < QUEUE_EVERY:
                self.sleep(1)
        log.info("worker stopped")
