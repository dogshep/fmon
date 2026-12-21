"""FMON never reaches a device: only the advisory sources' own hosts (FR-025, T076).

``tests/network_guard.py`` watches the whole test run: a request to a host no source
lists fails the run at the end, and a socket connection away from this machine fails
the test that opens it. The tests here check the guard itself, run a full refresh with
devices on file, and check that no module but the feed client can open a connection.
"""

import ast
import socket
from pathlib import Path

import pytest

from fmon.feeds import refresh
from fmon.feeds.http import Client
from fmon.scope import platform_scope
from tests import network_guard
from tests.feeds import helpers as h
from tests.feeds.fake import Fake
from tests.matching import helpers as matching_helpers

FMON = Path(__file__).resolve().parents[2] / "fmon"
NETWORK_MODULES = {
    "socket",
    "ssl",
    "http.client",
    "urllib.request",
    "urllib3",
    "requests",
    "httpx",
    "aiohttp",
    "ftplib",
    "smtplib",
    "telnetlib",
    "paramiko",
    "asyncssh",
    "netmiko",
    "pysnmp",
}
# The one place that may: HTTPS to a source's own hosts.
FEED_CLIENT = "feeds/http.py"


def imported(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            yield node.module


def test_only_the_feed_client_imports_network_modules():
    found = sorted(
        (str(path.relative_to(FMON)), name)
        for path in FMON.rglob("*.py")
        for name in imported(path)
        if name in NETWORK_MODULES or name.split(".")[0] in NETWORK_MODULES - {"http"}
    )
    assert {where for where, _ in found} <= {FEED_CLIENT}, found


@pytest.mark.parametrize(
    "address",
    [("192.0.2.10", 443), ("198.51.100.7", 22), ("2001:db8::1", 443, 0, 0)],
)
def test_the_guard_refuses_a_connection_away_from_this_machine(address):
    family = socket.AF_INET6 if ":" in address[0] else socket.AF_INET
    try:
        sock = socket.socket(family, socket.SOCK_STREAM)
    except OSError:
        pytest.skip("this machine has no IPv6")
    with sock:
        with pytest.raises(network_guard.DeviceContact):
            sock.connect(address)
        with pytest.raises(network_guard.DeviceContact):
            sock.connect_ex(address)


@pytest.mark.django_db
def test_the_guard_notes_every_request_a_client_makes():
    fake = Fake({"https://www.cisa.gov/x": b"{}"})
    before = len(network_guard.asked)
    Client("kev", {"www.cisa.gov"}, transport=fake).get("https://www.cisa.gov/x")
    assert network_guard.asked[before:] == [("kev", "www.cisa.gov", "https://www.cisa.gov/x")]


def test_a_request_to_another_host_counts_as_wrong():
    found = [
        ("fortinet", "filestore.fortinet.com", "https://filestore.fortinet.com/a"),
        ("nvd", "feeds.example.invalid", "https://feeds.example.invalid/b"),
        ("fortinet", "10.20.30.40", "https://10.20.30.40/api"),
    ]
    assert network_guard.wrong(found) == [found[2]]


@pytest.mark.django_db
def test_a_full_refresh_with_devices_on_file_asks_only_source_hosts(clients):
    a, b = clients
    names = ("10.20.30.40", "fw1.alder.example", "fgt-branch.local")
    with platform_scope():
        made = [matching_helpers.created_device(a, name) for name in names]
        made.append(matching_helpers.created_device(b, "birch-fw-01"))
    fake = Fake({**h.fortinet_rss_answers(), **h.paloalto_rss_answers(), h.KEV: h.feed("kev.json")})
    fake.when(lambda url: url.startswith("https://services.nvd.nist.gov/"), b"{}")

    refresh.run("manual", transport=fake, sleep=lambda s: None)

    urls = [request.full_url for request in fake.requests]
    assert urls
    hosts = {network_guard.urlsplit(url).hostname for url in urls}
    assert hosts <= network_guard.source_hosts()
    device_text = [d.name for d in made] + [d.serial for d in made]
    assert [url for url in urls if any(text.lower() in url.lower() for text in device_text)] == []


def test_every_request_so_far_went_to_a_source_host():
    """The same check the end of the run makes, for the tests that ran before this one."""
    assert network_guard.wrong() == []
