"""What is known about the request being handled, for the audit log."""

import ipaddress
import uuid
from contextvars import ContextVar
from dataclasses import dataclass


@dataclass
class RequestContext:
    request_id: str = ""
    source_ip: str | None = None
    refused: bool = False
    client: object = None


_current = ContextVar("fmon_request", default=None)


def current():
    return _current.get() or RequestContext()


def begin(request):
    return _current.set(RequestContext(request_id=str(uuid.uuid4()), source_ip=client_ip(request)))


def end(token):
    _current.reset(token)


def client_ip(request):
    """The address Caddy puts in X-Forwarded-For; only Caddy can reach the app."""
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR", "")
    address = forwarded.split(",")[-1].strip() or request.META.get("REMOTE_ADDR", "")
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return None
