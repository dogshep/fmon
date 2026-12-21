"""The audited HTTP client (principles I, IV, V; research section 8)."""

import io
import logging

import pytest

from fmon.audit.models import AuditEntry
from fmon.feeds.http import BIG_LIMIT, Client, FetchError, Raw, UrllibTransport
from fmon.scope import platform_scope
from tests.feeds.fake import Fake

pytestmark = pytest.mark.django_db

URL = "https://feeds.example.invalid/data.json"
KEY = "invented-nvd-key-0123456789"


def fetched():
    with platform_scope():
        return list(AuditEntry.objects.filter(action="feed.fetched").order_by("occurred_at"))


def client(fake, **extra):
    return Client("nvd", {"feeds.example.invalid"}, transport=fake, **extra)


def test_every_call_is_one_audit_entry():
    fake = Fake({URL + "?cveId=CVE-2099-0001": b'{"ok": true}'})
    response = client(fake).get(URL + "?cveId=CVE-2099-0001")
    assert response.body == b'{"ok": true}'
    (entry,) = fetched()
    assert entry.outcome == "success"
    assert entry.details["source"] == "nvd"
    assert entry.details["url"] == URL + "?cveId=CVE-2099-0001"
    assert entry.details["status"] == 200
    assert entry.details["bytes"] == 12
    assert entry.details["not_modified"] is False
    assert "duration_ms" in entry.details
    assert entry.actor_type == "system"


def test_query_secrets_are_not_recorded():
    fake = Fake({URL + "?apiKey=abc&page=2": b"{}"})
    client(fake).get(URL + "?apiKey=abc&page=2")
    assert "abc" not in fetched()[0].details["url"]


def test_the_api_key_travels_only_in_a_header(caplog):
    caplog.set_level(logging.DEBUG)
    fake = Fake({URL: b"{}"})
    client(fake, api_key=KEY).get(URL)
    assert fake.requests[0].get_header("Apikey") == KEY
    assert KEY not in fake.requests[0].full_url
    assert all(KEY not in str(e.details) for e in fetched())
    assert KEY not in caplog.text


def test_a_host_outside_the_list_is_refused_before_connecting():
    fake = Fake()
    with pytest.raises(FetchError, match="refused"):
        client(fake).get("https://elsewhere.example.invalid/x")
    assert fake.requests == []
    assert fetched()[0].outcome == "refused"


def test_plain_http_is_refused():
    with pytest.raises(FetchError):
        client(Fake()).get("http://feeds.example.invalid/x")


def test_a_redirect_to_another_host_is_refused():
    fake = Fake({URL: (302, {"Location": "https://evil.example.invalid/x"}, b"")})
    with pytest.raises(FetchError, match="redirect"):
        client(fake).get(URL)
    assert len(fake.requests) == 1
    assert fetched()[0].outcome == "refused"


def test_a_redirect_on_the_same_host_is_followed():
    other = "https://feeds.example.invalid/moved.json"
    fake = Fake({URL: (301, {"Location": "/moved.json"}, b""), other: b"{}"})
    assert client(fake).get(URL).url == other


def test_responses_over_the_limit_fail():
    fake = Fake({URL: b"x" * 101})
    with pytest.raises(FetchError, match="larger"):
        client(fake).get(URL, limit=100)
    assert fetched()[0].outcome == "failed"
    assert BIG_LIMIT == 50 * 1024 * 1024


@pytest.mark.parametrize("error", [TimeoutError("timed out"), TimeoutError()])
def test_timeouts_fail_cleanly(error):
    with pytest.raises(FetchError, match="timed out"):
        client(Fake({URL: error})).get(URL)
    assert fetched()[0].details["error"] == "timed out"


def test_errors_fail_cleanly():
    with pytest.raises(FetchError, match="HTTP 500"):
        client(Fake({URL: (500, {}, b"oops")})).get(URL)
    with pytest.raises(FetchError, match="connect"):
        client(Fake({URL: OSError("connection refused")})).get(URL)


def test_conditional_requests():
    fake = Fake({URL: (304, {}, b"")})
    response = client(fake).get(URL, etag='"e1"', modified="Sat, 19 Dec 2099 00:00:00 GMT")
    assert response.not_modified
    assert fake.requests[0].get_header("If-none-match") == '"e1"'
    assert fake.requests[0].get_header("If-modified-since") == "Sat, 19 Dec 2099 00:00:00 GMT"
    assert fetched()[0].details["not_modified"] is True


def test_the_proxy_from_the_environment_is_used(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.invalid:3128")
    monkeypatch.delenv("https_proxy", raising=False)
    assert UrllibTransport().proxies()["https"] == "http://proxy.example.invalid:3128"


def test_the_real_transport_checks_certificates():
    import ssl

    transport = UrllibTransport()
    handlers = [h for h in transport.opener.handlers if hasattr(h, "_context")]
    assert handlers and all(h._context.verify_mode == ssl.CERT_REQUIRED for h in handlers)


def test_raw_is_what_transports_answer():
    assert Raw(200, {}, io.BytesIO(b"")).status == 200


def test_a_header_the_library_refuses_does_not_quote_the_key(caplog):
    """http.client refuses a header value with a line break, quoting it (T079)."""
    from fmon.feeds.http import UrllibTransport

    key = "invented\nkey-0123"
    with pytest.raises(FetchError) as raised:
        client(UrllibTransport(), api_key=key).get(URL)
    assert "invented" not in str(raised.value)
    assert all("invented" not in str(e.details) for e in fetched())
