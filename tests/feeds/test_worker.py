"""The worker loop: schedule, queue, backfill steps, clean stop on SIGTERM (T044)."""

import os
import signal
from datetime import timedelta

import pytest
from django.utils import timezone

from fmon.advisories.models import DONE, Advisory, AdvisorySource, FeedSettings, RefreshRun
from fmon.feeds import worker as worker_module
from fmon.feeds.worker import Worker
from fmon.matching.models import RecalcRequest
from fmon.scope import platform_scope
from tests.feeds.fake import Fake
from tests.feeds.test_refresh import backfill_sources, sources

pytestmark = pytest.mark.django_db


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


def make(fake, clock=None):
    clock = clock or Clock()
    return Worker(transport=fake, sleep=clock.sleep, clock=clock, nvd_sleep=lambda s: None)


def settings():
    with platform_scope():
        return FeedSettings.objects.get(id=1)


def runs(trigger=None):
    with platform_scope():
        rows = RefreshRun.objects.all()
        return list(rows.filter(trigger=trigger) if trigger else rows)


def finish_backfill():
    with platform_scope():
        AdvisorySource.objects.update(backfill_state=DONE)


def test_a_due_refresh_runs_and_the_next_is_scheduled():
    finish_backfill()
    make(sources()).tick()
    (run,) = runs("schedule")
    assert run.outcome == "success"
    following = settings().next_refresh_at
    expected = timezone.now() + timedelta(hours=6)
    assert abs((following - expected).total_seconds()) < 60
    with platform_scope():
        assert Advisory.objects.exists()
        # the stored advisories' recalculation requests were handled in the same pass
        assert not RecalcRequest.objects.filter(taken_at=None).exists()


def test_no_refresh_before_it_is_due():
    finish_backfill()
    with platform_scope():
        FeedSettings.objects.filter(id=1).update(
            next_refresh_at=timezone.now() + timedelta(hours=1),
            next_sweep_at=timezone.now() + timedelta(days=1),
        )
    fake = Fake()
    make(fake).tick()
    assert runs() == []
    assert fake.requests == []


def test_the_queue_is_processed_every_pass():
    finish_backfill()
    with platform_scope():
        FeedSettings.objects.filter(id=1).update(
            next_refresh_at=timezone.now() + timedelta(hours=1)
        )
        RecalcRequest.objects.create(kind="all")
    make(Fake()).tick()
    with platform_scope():
        assert not RecalcRequest.objects.filter(taken_at=None).exists()


def test_backfill_steps_between_passes():
    with platform_scope():
        FeedSettings.objects.filter(id=1).update(
            next_refresh_at=timezone.now() + timedelta(hours=1)
        )
        AdvisorySource.objects.filter(key="paloalto").update(backfill_state=DONE)
    clock = Clock()
    fake = backfill_sources()
    original = fake.__call__

    def slow(request, timeout):  # each outside call takes 2 seconds
        clock.now += 2
        return original(request, timeout)

    work = Worker(transport=fake, sleep=clock.sleep, clock=clock, nvd_sleep=lambda s: None)
    work.transport = slow
    work.tick()
    with platform_scope():
        source = AdvisorySource.objects.get(key="fortinet")
    assert source.backfill_state in ("running", DONE)
    assert clock.now <= worker_module.QUEUE_EVERY + 20


def test_sigterm_during_a_refresh_changes_nothing():
    finish_backfill()
    fake = sources()
    work = make(fake)
    original = fake.__call__

    def stop_midway(request, timeout):
        if len(fake.requests) == 2:
            os.kill(os.getpid(), signal.SIGTERM)
        return original(request, timeout)

    work.transport = stop_midway
    previous = signal.getsignal(signal.SIGTERM)
    signal.signal(signal.SIGTERM, work.stop)
    try:
        work.tick()
    finally:
        signal.signal(signal.SIGTERM, previous)
    (run,) = runs("schedule")
    assert run.outcome == "partial"
    with platform_scope():
        assert not Advisory.objects.exists()
    assert settings().next_refresh_at is None  # tried again on the next start


def test_run_loop_stops_cleanly_on_sigterm():
    finish_backfill()
    with platform_scope():
        FeedSettings.objects.filter(id=1).update(
            next_refresh_at=timezone.now() + timedelta(hours=1),
            next_sweep_at=timezone.now() + timedelta(days=1),
        )
    clock = Clock()

    def sleep(seconds):
        clock.sleep(seconds)
        if clock.now >= 45:
            os.kill(os.getpid(), signal.SIGTERM)

    previous = signal.getsignal(signal.SIGTERM), signal.getsignal(signal.SIGINT)
    try:
        Worker(transport=Fake(), sleep=sleep, clock=clock).run()
    finally:
        signal.signal(signal.SIGTERM, previous[0])
        signal.signal(signal.SIGINT, previous[1])
    assert 45 <= clock.now < 47


def test_worker_command_shows_progress_lines(monkeypatch):
    """The settings keep the root logger at WARNING; the worker's own lines must still show."""
    import logging

    from django.core.management import call_command

    from fmon.feeds.management.commands import worker as command

    monkeypatch.setattr(command, "Worker", lambda: type("Idle", (), {"run": lambda self: None})())
    logger = logging.getLogger("fmon.worker")
    monkeypatch.setattr(logger, "level", logger.level)
    call_command("worker")
    assert logger.isEnabledFor(logging.INFO)


def test_a_failed_pass_logs_the_type_and_place_but_not_the_text(monkeypatch, caplog):
    """Exception text can carry data, such as a key or a row; the log gets neither (T079)."""
    import logging

    worker = make(Fake())
    secret = "-".join(("invented", "secret", "in", "the", "message"))

    def fail():
        worker.stopping = True
        raise ValueError(secret)

    monkeypatch.setattr(worker, "tick", fail)
    monkeypatch.setattr(signal, "signal", lambda *args: None)
    with caplog.at_level(logging.ERROR, logger="fmon.worker"):
        worker.run()
    logged = "\n".join(record.getMessage() for record in caplog.records)
    logged += "".join(str(record.exc_info) for record in caplog.records if record.exc_info)
    assert "ValueError" in logged
    assert "test_worker.py" in logged
    assert secret not in logged
