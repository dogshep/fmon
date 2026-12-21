"""Every action in the acceptance scenarios of spec.md is found by search (SC-005).

Each story is acted out through the pages and console commands, then looked up by
user, client, action and time. Nothing on any route can alter what was recorded
(story 4, scenario 3). All data is invented.
"""

import uuid
from datetime import UTC, datetime, timedelta
from io import StringIO

import pytest
from django.core.management import call_command
from django.db import connection
from django.test import Client as Browser
from django.urls import URLPattern, get_resolver

from fmon.accounts import mfa
from fmon.accounts.models import User
from fmon.clients.models import Client
from fmon.credentials.models import Credential
from fmon.scope import platform_scope
from tests.accounts.helpers import code, enrol, password_step
from tests.conftest import PASSWORD, make_user

pytestmark = pytest.mark.django_db


def new_browser(user):
    enrol(user)
    browser = Browser()
    browser.force_login(user)
    return browser


def post(browser, path, data=None, status=302):
    response = browser.post(path, data or {})
    assert response.status_code == status, (path, response.status_code)
    return response


def found(searcher, **filters):
    """(action, outcome) of the entries the audit page lists for these filters."""
    filters.setdefault("since", (datetime.now(UTC) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M"))
    pairs, before = set(), ""
    while True:
        response = searcher.get("/audit", {**filters, **({"before": before} if before else {})})
        assert response.status_code == 200 and response.context["error"] is None
        page = response.context["page"]
        pairs |= {(entry.action, entry.outcome) for entry in page.entries}
        before = page.older
        if not before:
            return pairs


def test_every_acceptance_scenario_can_be_found():
    # Story 1, scenario 1: the installer creates the first administrator, once only.
    def create_admin():
        call_command(
            "create_admin",
            email="root@example.com",
            name="Invented Admin",
            client="Alder Dental",
            stdin=StringIO(PASSWORD + "\n"),
            stdout=StringIO(),
        )

    create_admin()
    with pytest.raises(Exception, match="already set up"):
        create_admin()

    # Story 1, scenario 2: the first sign-in enrols a second factor.
    root = User.objects.get(email="root@example.com")
    admin = Browser()
    assert password_step(admin, root).url == "/mfa/setup"
    admin.get("/mfa/setup")
    post(admin, "/mfa/setup", {"code": code(mfa.factor_secret(mfa.factor_of(root)))}, status=200)

    # Story 1, scenario 3: repeated failures are blocked.
    attacker = Browser()
    for _ in range(6):
        attacker.post("/login", {"email": "guessed@example.com", "password": "invented-wrong"})

    # Story 2, scenario 3: one organisation works with the client made at setup.
    with platform_scope():
        alder = Client.objects.get(name="Alder Dental")
    post(admin, "/clients/new", {"name": "Birch Logistics"})
    with platform_scope():
        birch = Client.objects.get(name="Birch Logistics")
    for email, client, role in (
        ("viewer@example.com", alder, "viewer"),
        ("engineer@example.com", alder, "engineer"),
    ):
        fields = {"email": email, "display_name": email, "password": PASSWORD}
        post(admin, "/users/new", {**fields, "client": str(client.pk), "role": role}, status=200)
    viewer_user = User.objects.get(email="viewer@example.com")
    engineer_user = User.objects.get(email="engineer@example.com")
    User.objects.update(must_change_password=False)
    viewer, engineer = new_browser(viewer_user), new_browser(engineer_user)

    # Story 2, scenario 1: nothing of another client is returned.
    assert "Birch Logistics" not in viewer.get("/clients?q=Birch").content.decode().replace(
        'value="Birch"', ""
    )
    assert viewer.get(f"/clients/{birch.pk}").status_code == 404

    # Story 2, scenario 2: a Viewer's change is refused.
    post(viewer, f"/clients/{alder.pk}/credentials/new", {"name": "x"}, status=403)

    # Story 3: save, view, replace and delete a credential.
    base = f"/clients/{alder.pk}/credentials"
    secret = {"secret": "invented-coverage-token"}
    post(engineer, f"{base}/new", {"name": "Edge firewall", "type": "api_token", **secret})
    assert "Edge firewall" in viewer.get(base).content.decode()
    with platform_scope():
        credential = Credential.objects.get()
    post(engineer, f"{base}/{credential.pk}/replace", secret)
    post(engineer, f"{base}/{credential.pk}/delete")

    # Story 4, scenarios 1 and 2: filter and export, within the client access.
    post(
        admin,
        "/users/new",
        {
            "email": "alder.admin@example.com",
            "display_name": "Alder Admin",
            "password": PASSWORD,
            "client": str(alder.pk),
            "role": "client_admin",
        },
        status=200,
    )
    User.objects.update(must_change_password=False)
    limited = new_browser(User.objects.get(email="alder.admin@example.com"))
    for browser in (admin, limited):
        assert b"".join(browser.get("/audit/export.csv").streaming_content)

    by_action = {
        "user.created": "success",
        "client.created": "success",
        "auth.mfa_enrolled": "success",
        "auth.login": "success",
        "auth.login_failed": "failed",
        "auth.locked": "refused",
        "role.granted": "success",
        "access.denied": "refused",
        "credential.created": "success",
        "credential.replaced": "success",
        "credential.deleted": "success",
        "audit.exported": "success",
        "request": "success",
    }
    for action, outcome in by_action.items():
        pairs = found(admin, action=action)
        assert (action, outcome) in pairs and {a for a, _ in pairs} == {action}, action
    assert ("user.created", "refused") in found(admin, action="user.created")

    # By user.
    assert {
        ("user.created", "success"),
        ("client.created", "success"),
        ("user.created", "refused"),
    } <= found(admin, user="console")
    assert {("auth.mfa_enrolled", "success"), ("client.created", "success")} <= found(
        admin, user=root.email
    )
    assert ("access.denied", "refused") in found(admin, user=viewer_user.email)
    assert ("request", "refused") in found(admin, user=viewer_user.email)
    assert {
        ("credential.created", "success"),
        ("credential.replaced", "success"),
        ("credential.deleted", "success"),
    } <= found(admin, user=engineer_user.email)
    assert {("auth.login_failed", "failed"), ("auth.locked", "refused")} <= found(
        admin, user="anonymous"
    )

    # By client, and combined with user and action.
    on_alder = found(admin, client=str(alder.pk))
    assert {("credential.created", "success"), ("access.denied", "refused")} <= on_alder
    assert ("credential.created", "success") not in found(admin, client=str(birch.pk))
    assert found(
        admin, client=str(alder.pk), user=engineer_user.email, action="credential.deleted"
    ) == {("credential.deleted", "success")}

    # An administrator of one client finds that client's entries and no others.
    assert ("credential.created", "success") in found(limited)
    assert ("auth.login", "success") not in found(limited)
    page = limited.get("/audit").context["page"]
    assert {entry.client_id for entry in page.entries} == {alder.pk}

    # By time.
    assert found(admin, since="2000-01-01", until="2000-01-02") == set()


def entry_rows():
    with platform_scope(), connection.cursor() as cursor:
        cursor.execute("SELECT id, e::text FROM audit_entry e")
        return dict(cursor.fetchall())


def routes(patterns, prefix=""):
    for pattern in patterns:
        if isinstance(pattern, URLPattern):
            yield prefix + str(pattern.pattern)
        else:
            yield from routes(pattern.url_patterns, prefix + str(pattern.pattern))


def test_no_route_changes_or_deletes_an_entry(users, clients):
    a, _ = clients
    admin = users["platform_admin"]
    first = new_browser(admin)
    post(
        first,
        f"/clients/{a.pk}/credentials/new",
        {"name": "Edge firewall", "type": "api_token", "secret": "invented-token"},
    )
    with platform_scope():
        credential = Credential.objects.get()
    other = make_user("other.person@example.com")
    before = entry_rows()
    assert before

    values = {
        "<uuid:client_id>": a.pk,
        "<uuid:credential_id>": credential.pk,
        "<uuid:user_id>": other.pk,
        # Any value: these pages answer 404 for one that does not exist.
        "<uuid:advisory_id>": uuid.uuid4(),
        "<uuid:batch_id>": uuid.uuid4(),
        "<uuid:device_id>": uuid.uuid4(),
        "<uuid:match_id>": uuid.uuid4(),
    }
    paths = []
    for route in routes(get_resolver().url_patterns):
        for part, value in values.items():
            route = route.replace(part, str(value))
        assert "<" not in route, route
        paths.append("/" + route)
    assert "/audit" in paths
    # Also the ways one might guess at reaching a single entry.
    entry_id = next(iter(before))
    paths += [f"/audit/{entry_id}", f"/audit/{entry_id}/delete"]

    for path in paths:
        for method in ("get", "post", "put", "patch", "delete"):
            browser = Browser(raise_request_exception=False)
            browser.force_login(admin)
            response = getattr(browser, method)(path)
            assert response.status_code < 500, (method, path)
            if response.streaming:
                b"".join(response.streaming_content)
            if path.startswith("/audit") and method != "get":
                assert response.status_code in (404, 405), (method, path)

    after = entry_rows()
    assert {key: after.get(key) for key in before} == before
    assert len(after) > len(before)


def _contract_actions(path):
    import re
    from pathlib import Path

    text = (Path(__file__).parents[2] / path).read_text("utf-8")
    actions = set()
    for line in text.splitlines():
        if line.startswith("| ") and not line.startswith("| Group") and "`" in line:
            cells = line.split("|")
            actions |= set(re.findall(r"`([a-z_]+\.[a-z_]+)`", cells[2]))
    return actions


@pytest.mark.parametrize(
    "contract",
    [
        "specs/001-foundation/contracts/audit-events.md",
        "specs/002-cve-matching/contracts/audit-events.md",
    ],
)
def test_every_contract_action_is_known(contract):
    from fmon.audit.record import ACTIONS

    found = _contract_actions(contract)
    assert found
    assert found <= ACTIONS
