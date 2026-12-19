"""Every route must say who may use it; one that does not is refused."""

import pytest
from django.urls import URLResolver, get_resolver

from fmon.access import RULES


def views(patterns):
    for pattern in patterns:
        if isinstance(pattern, URLResolver):
            yield from views(pattern.url_patterns)
        else:
            yield str(pattern.pattern), pattern.callback


def test_every_route_declares_who_may_use_it():
    routes = dict(views(get_resolver().url_patterns))
    assert routes
    missing = [r for r, view in routes.items() if getattr(view, "fmon_access", None) not in RULES]
    assert missing == []


@pytest.mark.django_db
@pytest.mark.urls("tests.security.urls_undeclared")
def test_undeclared_route_is_refused(client):
    assert client.get("/undeclared").status_code == 403


@pytest.mark.django_db
def test_health_check(client, key_file):
    assert client.get("/healthz").content == b"ok"
    key_file.unlink()
    response = client.get("/healthz")
    assert (response.status_code, response.content) == (503, b"unavailable")
