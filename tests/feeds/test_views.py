"""The feeds pages (T048): status, settings, refresh now, import. Platform Admin only."""

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client as Browser
from django.utils import timezone

from fmon.advisories.models import Advisory, AdvisorySource, FeedSettings
from fmon.audit.models import AuditEntry
from fmon.feeds import settings as feed_settings
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol
from tests.feeds import helpers as h

pytestmark = pytest.mark.django_db

KEY = "invented-nvd-key-0123456789"


def browser_for(user):
    enrol(user)
    browser = Browser()
    browser.force_login(user)
    return browser


@pytest.fixture
def admin(users):
    return browser_for(users["platform_admin"])


def audit(action):
    with platform_scope():
        return list(AuditEntry.objects.filter(action=action))


def stored_settings():
    with platform_scope():
        return FeedSettings.objects.get(id=1)


def test_status_shows_sources_failures_and_backfill(admin):
    with platform_scope():
        AdvisorySource.objects.filter(key="fortinet").update(
            last_success_at=timezone.now(),
            last_failure_at=timezone.now(),
            last_failure_reason="refused: example.invalid is not a source host",
            backfill_state="running",
        )
    body = admin.get("/feeds").content.decode()
    assert "Fortinet advisories" in body and "CISA known exploited catalogue" in body
    assert "refused: example.invalid is not a source host" in body
    assert "Running" in body
    assert "Refresh now" in body


def test_settings_change_interval_and_key_never_shown(admin):
    response = admin.post("/feeds/settings", {"refresh_hours": "12", "nvd_key": KEY})
    assert response.status_code == 200
    assert KEY not in response.content.decode()
    row = stored_settings()
    assert row.refresh_hours == 12 and row.nvd_key_set
    assert KEY.encode() not in bytes(row.ciphertext)
    with platform_scope():
        assert feed_settings.nvd_key() == KEY
    (entry,) = audit("feed.settings_changed")
    assert entry.details["nvd_api"] == "set"
    assert KEY not in str(entry.details)
    assert KEY not in admin.get("/feeds").content.decode()


def test_key_removed(admin):
    admin.post("/feeds/settings", {"refresh_hours": "6", "nvd_key": KEY})
    admin.post("/feeds/settings", {"refresh_hours": "6", "remove_key": "1"})
    assert not stored_settings().nvd_key_set
    assert sorted(e.details.get("nvd_api") for e in audit("feed.settings_changed")) == [
        "removed",
        "set",
    ]


@pytest.mark.parametrize("hours", ["0", "169", "six"])
def test_interval_out_of_range(admin, hours):
    response = admin.post("/feeds/settings", {"refresh_hours": hours})
    assert response.status_code == 400
    assert stored_settings().refresh_hours == 6


def test_refresh_now_is_queued_for_the_worker(admin):
    response = admin.post("/feeds/refresh")
    assert response.status_code == 200
    assert stored_settings().next_refresh_at <= timezone.now()
    assert len(audit("feed.refresh_requested")) == 1


def test_import_stores_a_file(admin):
    upload = SimpleUploadedFile("FG-IR-99-001.json", h.advisory("fortinet", "FG-IR-99-001.json"))
    response = admin.post("/feeds/import", {"file": upload})
    assert response.status_code == 200
    assert "Imported FG-IR-99-001.json" in response.content.decode()
    with platform_scope():
        assert Advisory.objects.filter(source_id="FG-IR-99-001").exists()


def test_import_refuses_a_wrong_file(admin):
    upload = SimpleUploadedFile("x.json", b'{"nothing": 1}')
    response = admin.post("/feeds/import", {"file": upload})
    assert response.status_code == 400
    assert "not a CSAF advisory" in response.content.decode()


@pytest.mark.parametrize("role", ["client_admin", "engineer", "viewer", "unassigned"])
def test_refused_for_everyone_else(users, role):
    browser = browser_for(users[role])
    assert browser.get("/feeds").status_code == 403
    assert browser.post("/feeds/settings", {"refresh_hours": "1"}).status_code == 403
    assert browser.post("/feeds/refresh").status_code == 403
    upload = SimpleUploadedFile("a.json", h.advisory("fortinet", "FG-IR-99-001.json"))
    assert browser.post("/feeds/import", {"file": upload}).status_code == 403
    assert stored_settings().refresh_hours == 6
    with platform_scope():
        assert not Advisory.objects.exists()


def test_menu_link_only_for_platform_admins(users, admin):
    assert 'href="/feeds"' in admin.get("/advisories").content.decode()
    other = browser_for(users["engineer"])
    assert 'href="/feeds"' not in other.get("/advisories").content.decode()


@pytest.mark.parametrize(
    "key", ["invented\nkey", "invented key", "invented\rkey", "ключ-invented", "x" * 101]
)
def test_a_key_that_cannot_travel_in_a_header_is_refused(admin, key):
    """A line break would make the HTTP library refuse it, quoting the key (T079)."""
    response = admin.post("/feeds/settings", {"refresh_hours": "6", "nvd_key": key})
    assert response.status_code == 400
    assert not stored_settings().nvd_key_set
    assert key not in response.content.decode()
