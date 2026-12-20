import pytest
from django.db import DatabaseError
from django.test import Client as Browser

import fmon.middleware
from fmon.audit.models import AuditEntry
from fmon.clients.models import Client
from fmon.scope import platform_scope

pytestmark = [pytest.mark.django_db, pytest.mark.urls("tests.audit.urls")]


def entries(action="request"):
    with platform_scope():
        return list(AuditEntry.objects.filter(action=action).order_by("occurred_at"))


def created():
    with platform_scope():
        return Client.objects.filter(name="Cedar Bakery").exists()


def browser(**kwargs):
    kwargs.setdefault("raise_request_exception", False)
    return Browser(**kwargs)


def test_request_is_recorded_without_query_values():
    response = browser().get("/t/read/5?password=invented", HTTP_X_FORWARDED_FOR="192.0.2.7")
    assert response.status_code == 200
    [entry] = entries()
    assert entry.details == {"method": "GET", "status": 200}
    assert entry.target_label == "t/read/<int:number>"
    assert (entry.outcome, entry.source_ip, entry.actor_type) == (
        "success",
        "192.0.2.7",
        "anonymous",
    )
    assert entry.request_id
    assert "invented" not in repr(entry.__dict__)


def test_request_body_is_not_recorded():
    browser().post("/t/change", {"secret": "invented-body-value"})
    [entry] = entries()
    assert "invented-body-value" not in repr(entry.__dict__)
    assert created()


def test_static_files_that_load_are_not_recorded_but_misses_and_unknown_routes_are():
    assert browser().get("/static/fmon.css").status_code == 200
    assert entries() == []
    assert browser().get("/static/invented-missing.css").status_code == 404
    assert browser().get("/nothing/invented-secret").status_code == 404
    static, unknown = entries()
    assert (static.target_label, static.outcome) == ("static", "failed")
    assert (unknown.target_label, unknown.outcome) == ("unmatched", "failed")
    assert entries("access.denied") == []


@pytest.mark.parametrize(
    "url,status,outcome,denied",
    [
        ("/t/refused", 403, "refused", 1),
        ("/t/missing", 404, "failed", 0),
        ("/t/boom", 500, "failed", 0),
    ],
)
def test_failed_requests_roll_back_but_keep_their_entry(url, status, outcome, denied):
    assert browser().post(url).status_code == status
    assert not created()
    [entry] = entries()
    assert (entry.outcome, entry.details["status"]) == (outcome, status)
    assert len(entries("access.denied")) == denied


def test_csrf_failure_is_recorded():
    assert browser(enforce_csrf_checks=True).post("/t/change").status_code == 403
    assert len(entries()) == len(entries("access.denied")) == 1
    assert not created()


@pytest.fixture
def broken_audit(monkeypatch):
    def fail(*args, **kwargs):
        raise DatabaseError("invented audit failure")

    monkeypatch.setattr(fmon.middleware, "record", fail)


@pytest.mark.parametrize("method,url", [("get", "/t/read/1"), ("post", "/t/change")])
def test_no_entry_means_no_action(broken_audit, method, url):
    response = getattr(browser(), method)(url)
    assert response.status_code == 503
    assert b"invented data" not in response.content
    assert not created()


def test_healthz_from_the_server_itself_is_not_recorded():
    assert browser().get("/healthz").status_code == 200
    assert entries() == []


def test_healthz_failures_and_proxied_checks_are_recorded():
    browser().get("/healthz?fail=1")
    browser().get("/healthz", HTTP_X_FORWARDED_FOR="192.0.2.7")
    assert len(entries()) == 2
