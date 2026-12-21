"""The only way FMON reaches the internet: HTTPS to a source's own hosts, each call audited.

Principles I, IV and V: certificates are checked, only the hosts a source lists can be
reached (a redirect elsewhere is refused), responses have a size limit, an API key travels only
in a header and never into the audit log, and every call is one ``feed.fetched`` entry.
``HTTPS_PROXY`` is honoured. Tests pass a fake transport; nothing in the tests reaches the
internet.
"""

import re
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

from django.db import transaction

from fmon.audit.record import SYSTEM, record

TIMEOUT = 30
LIMIT = 20 * 1024 * 1024
BIG_LIMIT = 50 * 1024 * 1024
MAX_REDIRECTS = 5
USER_AGENT = "FMON (https://github.com/dogshep/fmon)"
_SECRET_PARAM = re.compile(r"key|token|secret|password|signature", re.I)


class FetchError(Exception):
    """A call that did not give a usable answer. The message is safe to show and store."""


@dataclass
class Response:
    url: str
    status: int
    body: bytes = b""
    headers: dict = field(default_factory=dict)

    @property
    def not_modified(self):
        return self.status == 304

    @property
    def etag(self):
        return self.headers.get("etag", "")

    @property
    def last_modified(self):
        return self.headers.get("last-modified", "")


@dataclass
class Raw:
    """What a transport answers: status, lower-case headers and a readable body."""

    status: int
    headers: dict
    body: object  # has read(n)


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class UrllibTransport:
    """The standard library, certificate checks on, proxies from the environment."""

    def __init__(self):
        context = ssl.create_default_context()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler(),  # reads HTTPS_PROXY and NO_PROXY
            urllib.request.HTTPSHandler(context=context),
            _NoRedirects(),
        )

    def proxies(self):
        for handler in self.opener.handlers:
            if isinstance(handler, urllib.request.ProxyHandler):
                return dict(handler.proxies)
        return {}

    def __call__(self, request, timeout):
        try:
            answer = self.opener.open(request, timeout=timeout)
        except urllib.error.HTTPError as error:
            answer = error
        headers = {k.lower(): v for k, v in answer.headers.items()}
        return Raw(answer.status if hasattr(answer, "status") else answer.code, headers, answer)


def safe_url(url):
    """The URL with secret-looking query values removed, for the audit log."""
    parts = urlsplit(url)
    query = [(k, "***" if _SECRET_PARAM.search(k) else v) for k, v in parse_qsl(parts.query)]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))


class Client:
    """Calls for one source. ``hosts`` is the only places it may reach."""

    def __init__(self, source, hosts, *, transport=None, actor=SYSTEM, api_key=None):
        self.source = source
        self.hosts = frozenset(h.lower() for h in hosts)
        self.transport = transport or UrllibTransport()
        self.actor = actor
        self._api_key = api_key

    def _record(self, url, outcome, started, **details):
        details = {
            "source": self.source,
            "url": safe_url(url),
            "duration_ms": int((time.monotonic() - started) * 1000),
            **details,
        }
        with transaction.atomic():
            record(
                "feed.fetched",
                outcome,
                actor=self.actor,
                target=("source", self.source, self.source),
                details=details,
            )

    def _allowed(self, url):
        parts = urlsplit(url)
        return parts.scheme == "https" and (parts.hostname or "").lower() in self.hosts

    def get(self, url, *, etag="", modified="", limit=LIMIT, accept="application/json"):
        started = time.monotonic()
        if not self._allowed(url):
            self._record(url, "refused", started, error="host not allowed for this source")
            raise FetchError(f"refused: {urlsplit(url).hostname or url} is not a source host")
        current = url
        for _ in range(MAX_REDIRECTS + 1):
            headers = {"User-Agent": USER_AGENT, "Accept": accept}
            if etag:
                headers["If-None-Match"] = etag
            if modified:
                headers["If-Modified-Since"] = modified
            if self._api_key:
                headers["apiKey"] = self._api_key
            request = urllib.request.Request(current, headers=headers, method="GET")
            try:
                raw = self.transport(request, TIMEOUT)
            except TimeoutError:
                self._record(current, "failed", started, error="timed out")
                raise FetchError("timed out") from None
            except ValueError:
                # A header or address the library refuses; its message quotes the value.
                self._record(current, "failed", started, error="request refused by the library")
                raise FetchError("could not send the request") from None
            except (urllib.error.URLError, OSError) as error:
                reason = getattr(error, "reason", error)
                self._record(current, "failed", started, error=str(reason)[:200])
                raise FetchError(f"could not connect: {str(reason)[:200]}") from None
            if raw.status in (301, 302, 303, 307, 308):
                target = urljoin(current, raw.headers.get("location", ""))
                if not self._allowed(target):
                    self._record(
                        current,
                        "refused",
                        started,
                        status=raw.status,
                        error=f"redirect to {urlsplit(target).hostname} refused",
                    )
                    raise FetchError(f"refused a redirect to {urlsplit(target).hostname}")
                current = target
                continue
            return self._finish(current, raw, started, limit)
        self._record(current, "failed", started, error="too many redirects")
        raise FetchError("too many redirects")

    def _finish(self, url, raw, started, limit):
        if raw.status == 304:
            self._record(url, "success", started, status=304, bytes=0, not_modified=True)
            return Response(url, 304, b"", raw.headers)
        try:
            body = raw.body.read(limit + 1)
        except TimeoutError:
            self._record(url, "failed", started, status=raw.status, error="timed out")
            raise FetchError("timed out") from None
        except OSError as error:
            self._record(url, "failed", started, status=raw.status, error=str(error)[:200])
            raise FetchError(f"read failed: {str(error)[:200]}") from None
        if len(body) > limit:
            self._record(url, "failed", started, status=raw.status, error="over the size limit")
            raise FetchError(f"larger than {limit // (1024 * 1024)} MB")
        if raw.status != 200:
            self._record(url, "failed", started, status=raw.status, bytes=len(body))
            raise FetchError(f"HTTP {raw.status}")
        self._record(url, "success", started, status=200, bytes=len(body), not_modified=False)
        return Response(url, 200, body, raw.headers)
