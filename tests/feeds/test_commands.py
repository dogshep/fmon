"""Console commands: feeds refresh|import|status and match recalc (T051)."""

import io

import pytest
from django.core.management import CommandError, call_command

from fmon.advisories.models import Advisory
from fmon.audit.models import AuditEntry
from fmon.feeds import refresh
from fmon.matching.models import RecalcRequest
from fmon.scope import platform_scope
from tests.feeds import helpers as h
from tests.feeds.test_refresh import sources

pytestmark = pytest.mark.django_db


def run(*args):
    out = io.StringIO()
    call_command(*args, stdout=out)
    return out.getvalue()


def entries(action):
    with platform_scope():
        return list(AuditEntry.objects.filter(action=action))


def test_import_a_file(tmp_path):
    path = tmp_path / "FG-IR-99-001.json"
    path.write_bytes(h.advisory("fortinet", "FG-IR-99-001.json"))
    out = run("feeds", "import", str(path))
    assert "Imported FG-IR-99-001.json (csaf)" in out
    (entry,) = entries("feed.imported")
    assert entry.actor_type == "console"
    with platform_scope():
        assert Advisory.objects.get(source_id="FG-IR-99-001").collected_by == "import:console"


def test_import_refused(tmp_path):
    path = tmp_path / "x.json"
    path.write_bytes(b"[]")
    with pytest.raises(CommandError, match="not a CSAF"):
        run("feeds", "import", str(path))
    with pytest.raises(CommandError, match="No such file"):
        run("feeds", "import", str(tmp_path / "missing.json"))


def test_refresh_one_source(monkeypatch):
    fake = sources()
    real = refresh.run
    monkeypatch.setattr(
        refresh, "run", lambda *a, **k: real(*a, transport=fake, sleep=lambda s: None, **k)
    )
    out = run("feeds", "refresh", "--source", "paloalto")
    assert "Refresh finished: success" in out
    (entry,) = entries("feed.refreshed")
    assert entry.actor_type == "console"
    assert {r.full_url for r in fake.requests} >= {h.PALOALTO_RSS}
    assert h.FORTINET_RSS not in {r.full_url for r in fake.requests}


def test_refresh_failure_is_an_error(monkeypatch):
    from tests.feeds.fake import Fake

    real = refresh.run
    monkeypatch.setattr(refresh, "run", lambda *a, **k: real(*a, transport=Fake(), **k))
    with pytest.raises(CommandError):
        run("feeds", "refresh", "--source", "fortinet")


def test_status():
    out = run("feeds", "status")
    assert "fortinet: last success never" in out and "backfill pending" in out
    assert "NVD API key: not set" in out
    assert "Recalculations waiting: 0" in out


def test_match_recalc_all():
    out = run("match", "recalc", "--all")
    assert "handled: 1" in out
    (entry,) = entries("match.recalc_requested")
    assert entry.actor_type == "console"
    with platform_scope():
        assert not RecalcRequest.objects.filter(taken_at=None).exists()
