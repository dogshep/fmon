"""Security headers on every response, and templates that keep to the policy."""

import re
from pathlib import Path

import pytest

TEMPLATES = Path(__file__).resolve().parents[2] / "fmon" / "templates"

PATHS = ["/login", "/static/fmon.css", "/static/vendor/htmx.min.js", "/no-such-page", "/account"]


def policy(response):
    parts = (part.split() for part in response["Content-Security-Policy"].split(";"))
    return {part[0]: part[1:] for part in parts if part}


@pytest.mark.django_db
@pytest.mark.parametrize("path", PATHS)
def test_headers(client, settings, path):
    settings.WHITENOISE_USE_FINDERS = True
    response = client.get(path, secure=True)
    rules = policy(response)
    assert rules["default-src"] == ["'none'"]
    assert rules["frame-ancestors"] == ["'none'"]
    assert rules["base-uri"] == ["'none'"]
    assert rules["form-action"] == ["'self'"]
    for name in ("script-src", "style-src", "connect-src", "img-src"):
        assert rules[name] == ["'self'"], name
    assert response["X-Frame-Options"] == "DENY"
    assert response["X-Content-Type-Options"] == "nosniff"
    assert response["Referrer-Policy"] == "same-origin"
    assert response["Strict-Transport-Security"] == "max-age=31536000"


@pytest.mark.django_db
def test_headers_when_the_request_cannot_be_recorded(client, monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError

    monkeypatch.setattr("fmon.middleware.record", fail)
    response = client.get("/login", secure=True)
    assert response.status_code == 503
    assert policy(response)["default-src"] == ["'none'"]


def test_templates_keep_to_the_policy():
    """Inline scripts, styles and event handlers would be blocked without a sound."""
    inline = re.compile(r"<style|\sstyle=|<script(?![^>]*\ssrc=)|\son[a-z]+=|javascript:", re.I)
    found = [
        str(path.relative_to(TEMPLATES))
        for path in TEMPLATES.rglob("*.html")
        if inline.search(path.read_text(encoding="utf-8"))
    ]
    assert found == []
