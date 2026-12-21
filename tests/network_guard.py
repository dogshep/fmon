"""What the whole test run asked the network for (FR-025).

Installed by ``tests/conftest.py`` for the whole run. Every request a feed client hands
to its transport is noted, and a socket connection to anything but this machine fails
the test that made it. At the end of the run every noted host must be a source host.
"""

import ipaddress
import socket
from urllib.parse import urlsplit

from fmon import vendors
from fmon.feeds import kev, nvd
from fmon.feeds.http import Client

# The HTTP client's own tests use invented hosts under .invalid, a name that can
# never resolve (RFC 2606), so they cannot reach anything either.
INVENTED = ".invalid"

asked = []  # (source, host, url)
_vendor_hosts = set()


def source_hosts():
    """The real sources' hosts: NVD, KEV and the vendors shipped with FMON."""
    if not _vendor_hosts:
        for vendor in vendors.all():
            _vendor_hosts.update(vendor.hosts)
    return set(kev.HOSTS) | set(nvd.HOSTS) | _vendor_hosts


def wrong(found=None):
    """Requests that went to a host no source lists."""
    allowed = source_hosts()
    return [
        (source, host, url)
        for source, host, url in (asked if found is None else found)
        if host not in allowed and not host.endswith(INVENTED)
    ]


class DeviceContact(AssertionError):
    """A test tried to open a network connection away from this machine."""


def _local(address):
    if not isinstance(address, tuple):  # AF_UNIX path
        return True
    try:
        return ipaddress.ip_address(address[0].split("%")[0]).is_loopback
    except ValueError:
        return address[0] == "localhost"


def install(monkeypatch):
    source_hosts()  # before any test registers an invented vendor
    original_init = Client.__init__
    original_connect = socket.socket.connect
    original_connect_ex = socket.socket.connect_ex

    def init(self, source, hosts, *, transport=None, **extra):
        original_init(self, source, hosts, transport=transport, **extra)
        inner = self.transport

        def noted(request, timeout):
            host = (urlsplit(request.full_url).hostname or "").lower()
            asked.append((source, host, request.full_url))
            return inner(request, timeout)

        self.transport = noted

    def connect(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _local(address):
            raise DeviceContact(f"connection to {address!r} refused in tests")
        return original_connect(self, address)

    def connect_ex(self, address):
        if self.family in (socket.AF_INET, socket.AF_INET6) and not _local(address):
            raise DeviceContact(f"connection to {address!r} refused in tests")
        return original_connect_ex(self, address)

    monkeypatch.setattr(Client, "__init__", init)
    monkeypatch.setattr(socket.socket, "connect", connect)
    monkeypatch.setattr(socket.socket, "connect_ex", connect_ex)
