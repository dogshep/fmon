"""Every route, every method, every role, and a user of another client (SC-003).

Built from the URL map: a route missing from ROUTES fails the coverage test. For a
target the user cannot see, the answer must be identical to a target that does not
exist, and no answer may contain anything of a client the user cannot see.
"""

import re
import uuid

import pytest
from django.test import Client as Browser
from django.urls import URLResolver, get_resolver

from fmon.clients.models import RoleAssignment
from fmon.credentials import services as credentials
from fmon.devices import importing as device_import
from fmon.matching import recalc
from fmon.matching.models import Match
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol
from tests.conftest import make_user
from tests.matching import helpers as matching_helpers

pytestmark = pytest.mark.django_db

ON_A = {"platform_admin", "client_admin", "engineer", "viewer"}
ADMINS = {"platform_admin", "client_admin"}
PLATFORM = {"platform_admin"}
WRITERS = {"platform_admin", "client_admin", "engineer"}
SIGNED_IN = ON_A | {"unassigned", "other"}
METHODS = ("GET", "POST")
ROLES = ("platform_admin", "client_admin", "engineer", "viewer", "unassigned", "other")

# url name: (what it takes, {method: roles allowed on the target's client})
ROUTES = {
    "home": (None, {"GET": SIGNED_IN}),
    "healthz": (None, {"GET": SIGNED_IN}),
    "login": (None, {"GET": SIGNED_IN, "POST": SIGNED_IN}),
    "logout": (None, {"POST": SIGNED_IN}),
    "mfa_setup": (None, {"GET": SIGNED_IN, "POST": SIGNED_IN}),
    "mfa_verify": (None, {"GET": SIGNED_IN, "POST": SIGNED_IN}),
    "account": (None, {"GET": SIGNED_IN, "POST": SIGNED_IN}),
    "clients": (None, {"GET": SIGNED_IN}),
    "client_new": (None, {"GET": PLATFORM, "POST": PLATFORM}),
    "users": (None, {"GET": ADMINS | {"other"}}),
    "user_new": (None, {"GET": ADMINS | {"other"}, "POST": ADMINS | {"other"}}),
    "client": ("client", {"GET": ON_A}),
    "client_rename": ("client", {"GET": ADMINS, "POST": ADMINS}),
    "client_archive": ("client", {"GET": PLATFORM, "POST": PLATFORM}),
    "client_restore": ("client", {"POST": PLATFORM}),
    "client_remove": ("client", {"GET": PLATFORM, "POST": PLATFORM}),
    "user": ("user", {"GET": ADMINS, "POST": ADMINS}),
    "credentials": ("client", {"GET": ON_A}),
    "credential_new": ("client", {"GET": WRITERS, "POST": WRITERS}),
    "credential_replace": ("credential", {"GET": WRITERS, "POST": WRITERS}),
    "credential_delete": ("credential", {"GET": WRITERS, "POST": WRITERS}),
    "audit": (None, {"GET": ADMINS | {"other"}}),
    "audit_export": (None, {"GET": ADMINS | {"other"}}),
    "advisories": (None, {"GET": SIGNED_IN}),
    # Every signed-in user sees the advisory; only its device section is scoped.
    "advisory": ("advisory", {"GET": SIGNED_IN}),
    "advisory_export": ("advisory", {"GET": SIGNED_IN}),
    "fleet": (None, {"GET": SIGNED_IN}),
    "fleet_export": (None, {"GET": SIGNED_IN}),
    "devices": ("client", {"GET": ON_A}),
    "device_new": ("client", {"GET": WRITERS, "POST": WRITERS}),
    "device_import": ("client", {"GET": WRITERS, "POST": WRITERS}),
    "device_import_batch": ("batch", {"GET": WRITERS, "POST": WRITERS}),
    "device_template": (None, {"GET": SIGNED_IN}),
    "device_template_xlsx": (None, {"GET": SIGNED_IN}),
    "device": ("device", {"GET": ON_A}),
    "device_export": ("device", {"GET": ON_A}),
    "device_edit": ("device", {"GET": WRITERS, "POST": WRITERS}),
    "device_archive": ("device", {"GET": WRITERS, "POST": WRITERS}),
    "device_restore": ("device", {"POST": WRITERS}),
    "match_mark": ("match", {"GET": WRITERS, "POST": WRITERS}),
    "feeds": (None, {"GET": PLATFORM}),
    "feeds_settings": (None, {"POST": PLATFORM}),
    "feeds_refresh": (None, {"POST": PLATFORM}),
    "feeds_import": (None, {"GET": PLATFORM, "POST": PLATFORM}),
}
# The templates Feature 2 added, for the checks that must cover them.
TEMPLATES_OF_FEATURE_2 = (
    "advisories/detail.html",
    "advisories/list.html",
    "devices/archive.html",
    "devices/batch.html",
    "devices/detail.html",
    "devices/form.html",
    "devices/import.html",
    "devices/list.html",
    "feeds/_freshness.html",
    "feeds/import.html",
    "feeds/status.html",
    "fleet/summary.html",
    "matches/mark.html",
    "matches/mark_text.html",
)
# Targets addressed by their client and their own ID.
PAIRS = {"credential", "batch"}
# Targets that exist for every signed-in user.
SHARED = {"advisory"}
# Who may open account pages at all. Everyone else is refused before any lookup.
USER_ADMINS = {"platform_admin", "client_admin", "other"}


def url_names(patterns):
    for pattern in patterns:
        if isinstance(pattern, URLResolver):
            yield from url_names(pattern.url_patterns)
        else:
            yield pattern.name


def test_every_route_is_covered():
    assert sorted(url_names(get_resolver().url_patterns)) == sorted(ROUTES)


class World:
    def __init__(self, users, clients):
        self.a, self.b = clients
        self.users = dict(users)
        other = make_user("other.admin@example.com")
        self.a_member = users["viewer"]
        self.b_member = make_user("birch.member@example.com")
        with platform_scope():
            RoleAssignment.objects.create(user=other, client=self.b, role="client_admin")
            RoleAssignment.objects.create(user=self.b_member, client=self.b, role="viewer")
        self.users["other"] = other
        with platform_scope():
            self.a_credential, self.b_credential = (
                credentials.add(
                    users["platform_admin"],
                    client,
                    name=f"Token of {client.name}",
                    type="api_token",
                    secret="invented-matrix-token",
                )
                for client in clients
            )
            self.advisory = matching_helpers.stored_advisory()
            self.a_device, self.b_device = (
                matching_helpers.created_device(client, f"{client.name.split()[0].lower()}-fw-01")
                for client in clients
            )
            self.a_batch, self.b_batch = (
                device_import.preview(
                    users["platform_admin"],
                    client,
                    "list.csv",
                    f"vendor,product,name\nfortinet,FortiOS,{client.name.split()[0]}-new\n".encode(),
                )
                for client in clients
            )
        recalc.process_queue(limit=None)
        with platform_scope():
            self.a_match, self.b_match = (
                Match.objects.get(device=device, advisory=self.advisory)
                for device in (self.a_device, self.b_device)
            )

    def browser(self, role):
        user = self.users[role]
        enrol(user)
        browser = Browser(raise_request_exception=False)
        browser.force_login(user)
        return browser

    def target(self, kind, which):
        if kind == "advisory" and which != "missing":
            return self.advisory.pk
        if which == "missing":
            return (uuid.uuid4(), uuid.uuid4()) if kind in PAIRS else uuid.uuid4()
        if kind == "client":
            return (self.a if which == "a" else self.b).pk
        if kind == "credential":
            found = self.a_credential if which == "a" else self.b_credential
            return found.client_id, found.pk
        if kind == "batch":
            found = self.a_batch if which == "a" else self.b_batch
            return found.client_id, found.pk
        if kind == "device":
            return (self.a_device if which == "a" else self.b_device).pk
        if kind == "match":
            return (self.a_match if which == "a" else self.b_match).pk
        return (self.a_member if which == "a" else self.b_member).pk

    def path(self, name, kind, target):
        from django.urls import reverse

        if kind is None:
            return reverse(name)
        return reverse(name, args=target if kind in PAIRS else [target])

    def hidden(self, role):
        """What this role must never see, as text."""
        if role == "platform_admin":
            return []
        a_side = [self.a.name, str(self.a.pk), str(self.a_credential.pk), self.a_member.email]
        a_side += [self.a_device.name, self.a_device.serial]
        b_side = [self.b.name, str(self.b.pk), str(self.b_credential.pk)]
        b_side += [self.b_device.name, self.b_device.serial]
        b_side += [self.b_member.email, self.users["other"].email]
        if role == "other":
            return a_side
        if role == "unassigned":
            return a_side + b_side
        return b_side


def sees(role, which):
    if role == "platform_admin":
        return True
    return (which == "a" and role in ON_A) or (which == "b" and role == "other")


def role_on(role, which):
    if role == "platform_admin":
        return role
    if which == "b" and role == "other":
        return "client_admin"
    return role if which == "a" and role in ON_A else None


def text_of(response):
    """The body, including a streamed one such as the CSV export."""
    if response.streaming:
        return b"".join(response.streaming_content).decode(errors="replace")
    return response.content.decode(errors="replace")


def normalised(response):
    body = response.content.decode(errors="replace")
    return response.status_code, re.sub(r'value="[A-Za-z0-9]{64}"', "", body)


def call(browser, method, path):
    return browser.get(path) if method == "GET" else browser.post(path, {})


def expected_status(kind, allowed, role, which, method):
    if method not in allowed:
        return 405
    if kind == "user" and role not in USER_ADMINS:
        return 403
    if kind in SHARED:
        return "ok" if role in allowed[method] else 403
    if not sees(role, which):
        return 404
    return "ok" if role_on(role, which) in allowed[method] else 403


@pytest.fixture
def world(users, clients):
    return World(users, clients)


@pytest.mark.parametrize("role", ROLES)
@pytest.mark.parametrize("name", sorted(ROUTES))
def test_route(world, name, role):
    browser = world.browser(role)
    for method in METHODS:
        check(world, browser, name, method, role)


def check(world, browser, name, method, role):
    kind, allowed = ROUTES[name]
    hidden = world.hidden(role)

    if kind is None:
        response = call(browser, method, world.path(name, None, None))
        if method not in allowed:
            assert response.status_code == 405, method
        elif role in allowed[method]:
            assert response.status_code not in (403, 404, 405), method
            assert response.status_code < 500
        else:
            assert response.status_code == 403, method
        body = text_of(response)
        assert [text for text in hidden if text in body] == []
        return

    missing = call(browser, method, world.path(name, kind, world.target(kind, "missing")))
    for which in ("a", "b"):
        if role == "platform_admin" and which == "b":
            continue
        response = call(browser, method, world.path(name, kind, world.target(kind, which)))
        want = expected_status(kind, allowed, role, which, method)
        if want == "ok":
            assert response.status_code not in (403, 404, 405), (
                method,
                which,
                response.status_code,
            )
            assert response.status_code < 500
        else:
            assert response.status_code == want, (method, which, response.status_code)
        if want in (404, 405) or (want == 403 and kind == "user" and role not in USER_ADMINS):
            # Identical to something that does not exist.
            assert normalised(response) == normalised(missing)
        body = text_of(response)
        assert [text for text in hidden if text in body] == []
    assert [text for text in hidden if text in missing.content.decode(errors="replace")] == []


# Pages a user can open that summarise devices: a count there could tell them how
# many devices another client has. Each is opened before and after the hidden
# client gains devices that the same advisory affects; the answer must not move.
COUNT_ROLES = ("client_admin", "engineer", "viewer", "unassigned", "other")
# The audit log grows with the user's own requests, and the workbook carries the
# time it was built, so these change between the two visits by design.
CHANGING = {"audit", "audit_export", "device_template_xlsx"}


def readable(name, role):
    kind, allowed = ROUTES[name]
    if "GET" not in allowed or name in CHANGING:
        return False
    if kind in (None, "advisory"):
        return role in allowed["GET"]
    if role == "unassigned":
        return False
    return role_on(role, "b" if role == "other" else "a") in allowed["GET"]


def answers(world, browser, role):
    own = "b" if role == "other" else "a"
    found = {}
    for name in sorted(ROUTES):
        if not readable(name, role):
            continue
        kind, _ = ROUTES[name]
        target = None if kind is None else world.target(kind, own)
        response = browser.get(world.path(name, kind, target))
        body = re.sub(r'value="[A-Za-z0-9]{64}"', "", text_of(response))
        found[name] = (response.status_code, body)
    return found


@pytest.mark.parametrize("role", COUNT_ROLES)
def test_no_count_of_another_client(world, role):
    browser = world.browser(role)
    before = answers(world, browser, role)
    hidden = world.a if role == "other" else world.b
    with platform_scope():
        for number in range(5):
            matching_helpers.created_device(hidden, f"hidden-extra-{number}")
    recalc.process_queue(limit=None)
    after = answers(world, browser, role)
    assert {"advisory", "advisory_export", "fleet", "fleet_export"} <= set(before)
    changed = [name for name in before if before[name] != after[name]]
    assert changed == [], [(n, diff(before[n][1], after[n][1])) for n in changed]


def diff(one, two):
    import difflib

    return list(difflib.unified_diff(one.splitlines(), two.splitlines(), n=0))[:12]
