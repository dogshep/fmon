"""Searching and exporting the audit log (story 4, FR-015). All data is invented."""

import csv
import io
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from django.test import Client as Browser

from fmon.audit.models import AuditEntry
from fmon.clients.models import RoleAssignment
from fmon.credentials import services as credentials
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol, entries

pytestmark = pytest.mark.django_db

COLUMNS = [
    "occurred_at (UTC)",
    "actor",
    "client",
    "action",
    "target",
    "outcome",
    "source_ip",
    "request_id",
    "details",
]
# Older than anything the tests themselves cause to be recorded.
MAY = datetime(2020, 5, 1, 12, 0, tzinfo=UTC)
SECRET = "invented-Rt6%export-secret-Curlew"


def add(*, actor, client=None, action, minutes=0, label="", **fields):
    entry = AuditEntry(
        occurred_at=MAY + timedelta(minutes=minutes),
        actor_type="user" if actor else "console",
        actor_id=actor.pk if actor else None,
        actor_label=actor.email if actor else "console",
        client_id=client.pk if client else None,
        client_label=client.name if client else "",
        action=action,
        target_label=label,
        outcome="success",
        **fields,
    )
    entry.save(force_insert=True)
    return entry


@pytest.fixture
def world(users, clients):
    a, b = clients
    admin, engineer = users["client_admin"], users["engineer"]
    with platform_scope():
        add(actor=engineer, client=a, action="credential.created", label="a-first")
        add(actor=admin, client=a, action="client.renamed", minutes=1, label="a-rename")
        add(
            actor=users["platform_admin"],
            client=b,
            action="credential.created",
            minutes=2,
            label="b-first",
        )
        add(actor=None, action="user.unlocked", minutes=3, label="platform-wide")
        add(actor=engineer, client=a, action="credential.deleted", minutes=60, label="a-later")
    return users, a, b


OLD = {"a-first", "a-rename", "b-first", "platform-wide", "a-later"}


@pytest.fixture
def browser_for():
    def sign_in(user):
        enrol(user)
        browser = Browser()
        browser.force_login(user)
        return browser

    return sign_in


def export(browser, **filters):
    response = browser.get("/audit/export.csv", filters)
    assert response.status_code == 200
    assert response["Content-Type"].startswith("text/csv")
    assert "attachment" in response["Content-Disposition"]
    text = b"".join(response.streaming_content).decode()
    rows = list(csv.reader(io.StringIO(text, newline="")))
    assert rows[0] == COLUMNS
    return [dict(zip(COLUMNS, row, strict=True)) for row in rows[1:]]


def shown(browser, **filters):
    """Which of the invented old entries the page lists."""
    response = browser.get("/audit", filters)
    assert response.status_code == 200
    body = response.content.decode()
    return {label for label in OLD if f">{label}<" in body}


def exported(browser, **filters):
    return {row["target"] for row in export(browser, **filters)} & OLD


def both(browser, **filters):
    page, file = shown(browser, **filters), exported(browser, **filters)
    assert page == file, filters
    return page


def test_each_filter_alone_and_combined(world, browser_for):
    users, a, b = world
    root = browser_for(users["platform_admin"])
    engineer = users["engineer"].email

    assert both(root) == OLD
    assert both(root, user=engineer) == {"a-first", "a-later"}
    assert both(root, user=f"  {engineer.upper()} ") == {"a-first", "a-later"}
    assert both(root, user="console") == {"platform-wide"}
    assert both(root, client=str(a.pk)) == {"a-first", "a-rename", "a-later"}
    assert both(root, action="credential.created") == {"a-first", "b-first"}
    assert both(root, since="2020-05-01T12:01", until="2020-05-01T12:03") == {
        "a-rename",
        "b-first",
        "platform-wide",
    }
    assert both(root, since="2020-05-01T13:00", until="2020-05-01") == {"a-later"}
    assert both(root, until="2020-04-30") == set()
    assert both(
        root,
        user=engineer,
        client=str(a.pk),
        action="credential.created",
        since="2020-05-01",
        until="2020-05-01",
    ) == {"a-first"}
    assert both(root, user=engineer, client=str(b.pk)) == set()
    assert both(root, user="nobody.at.all@example.com") == set()


def test_newest_first(world, browser_for):
    users, _, _ = world
    body = browser_for(users["platform_admin"]).get("/audit").content.decode()
    order = ["a-later", "platform-wide", "b-first", "a-rename", "a-first"]
    assert [body.index(f">{label}<") for label in order] == sorted(
        body.index(f">{label}<") for label in order
    )


def test_paging_reaches_every_entry_once(world, browser_for, monkeypatch):
    from fmon.audit import services

    monkeypatch.setattr(services, "PAGE_SIZE", 2)
    users, a, _ = world
    with platform_scope():
        # Three at the same instant, so a page boundary falls among equal times.
        for n in range(3):
            add(actor=None, client=a, action="client.archived", minutes=30, label=f"same-{n}")
    root = browser_for(users["platform_admin"])
    seen, params = [], {"client": str(a.pk), "until": "2020-05-02"}
    for _ in range(10):
        response = root.get("/audit", params)
        page = response.context["page"]
        seen += [entry.target_label for entry in page.entries]
        assert len(page.entries) <= 2
        if not page.older:
            break
        params["before"] = page.older
    assert sorted(seen) == ["a-first", "a-later", "a-rename", "same-0", "same-1", "same-2"]


def test_a_client_admin_sees_only_their_clients(world, browser_for):
    users, a, b = world
    admin = browser_for(users["client_admin"])

    assert both(admin) == {"a-first", "a-rename", "a-later"}
    assert both(admin, client=str(a.pk)) == {"a-first", "a-rename", "a-later"}
    assert {row["client"] for row in export(admin)} == {a.name}
    body = admin.get("/audit").content.decode()
    assert b.name not in body and str(b.pk) not in body


def test_filtering_on_another_client_reveals_nothing(world, browser_for):
    users, _, b = world
    admin = browser_for(users["client_admin"])

    def page(client_id):
        response = admin.get("/audit", {"client": client_id})
        assert response.status_code == 200
        body = response.content.decode().replace(client_id, "ID")
        # The CSRF token differs from one response to the next.
        return body.split('name="csrfmiddlewaretoken"')[0], response.context["page"].entries

    assert page(str(b.pk)) == page(str(uuid.uuid4()))
    assert page(str(b.pk))[1] == [] and page("not-an-id")[1] == []
    assert export(admin, client=str(b.pk)) == []
    assert export(admin, client="not-an-id") == []


def test_a_client_admin_of_two_clients_sees_both(world, browser_for):
    users, _, b = world
    with platform_scope():
        RoleAssignment.objects.create(user=users["client_admin"], client=b, role="client_admin")
    assert both(browser_for(users["client_admin"])) == OLD - {"platform-wide"}


@pytest.mark.parametrize("role", ["engineer", "viewer", "unassigned"])
@pytest.mark.parametrize("path", ["/audit", "/audit/export.csv"])
def test_others_are_refused(world, browser_for, role, path):
    users, _, _ = world
    response = browser_for(users[role]).get(path)
    assert response.status_code == 403
    assert b"a-first" not in response.content
    assert [e.outcome for e in entries("access.denied")] == ["refused"]
    assert entries("audit.exported") == []


@pytest.mark.parametrize("path", ["/audit", "/audit/export.csv"])
@pytest.mark.parametrize(
    "bad",
    [
        {"since": "yesterday"},
        {"until": "2020-13-01"},
        {"action": "made.up"},
        {"since": "2030-01-01", "until": "2020-01-01"},
    ],
)
def test_a_filter_that_makes_no_sense_shows_nothing(world, browser_for, path, bad):
    users, _, _ = world
    response = browser_for(users["platform_admin"]).get(path, bad)
    assert response.status_code == 200 and not response.streaming
    body = response.content.decode()
    assert 'class="error"' in body and ">a-first<" not in body
    assert entries("audit.exported") == []


def test_filter_choices_list_only_what_may_be_seen(world, browser_for):
    users, a, b = world
    context = browser_for(users["client_admin"]).get("/audit").context
    assert [client.pk for client in context["clients"]] == [a.pk]
    assert users["platform_admin"].email not in {person.email for person in context["people"]}
    context = browser_for(users["platform_admin"]).get("/audit").context
    assert {client.pk for client in context["clients"]} == {a.pk, b.pk}


def test_cells_that_a_spreadsheet_would_run_are_neutralised(world, browser_for):
    users, a, _ = world
    nasty = ["=1+1", "+1", "-1", "@SUM(A1)", "\tx", "\rx"]
    with platform_scope():
        for n, value in enumerate(nasty):
            add(
                actor=None,
                client=a,
                action="client.restored",
                minutes=n,
                label=value,
                request_id=value,
            )
    rows = export(browser_for(users["platform_admin"]), action="client.restored")
    assert sorted(row["target"] for row in rows) == sorted(f"'{value}" for value in nasty)
    assert sorted(row["request_id"] for row in rows) == sorted(f"'{value}" for value in nasty)
    assert not [c for row in rows for c in row.values() if c[:1] in tuple("=+-@\t\r")]


def test_a_row(world, browser_for):
    users, a, _ = world
    with platform_scope():
        add(
            actor=users["engineer"],
            client=a,
            action="role.changed",
            minutes=5,
            label="who",
            source_ip="192.0.2.7",
            request_id="r-1",
            details={"to": "viewer"},
        )
    [row] = export(browser_for(users["platform_admin"]), action="role.changed")
    assert row == {
        "occurred_at (UTC)": "2020-05-01T12:05:00.000000Z",
        "actor": users["engineer"].email,
        "client": a.name,
        "action": "role.changed",
        "target": "who",
        "outcome": "success",
        "source_ip": "192.0.2.7",
        "request_id": "r-1",
        "details": json.dumps({"to": "viewer"}),
    }


def test_an_export_is_recorded(world, browser_for):
    users, a, _ = world
    rows = export(browser_for(users["client_admin"]), client=str(a.pk), since="2020-05-01")
    [entry] = entries("audit.exported")
    assert (entry.actor_id, entry.client_id, entry.outcome) == (
        users["client_admin"].pk,
        a.pk,
        "success",
    )
    assert entry.details == {"client": str(a.pk), "since": "2020-05-01"}
    # The file holds the log as it was when asked for.
    assert "audit.exported" not in {row["action"] for row in rows}


def test_a_secret_is_not_in_the_export(world, browser_for):
    """SC-004, left over from T057: nothing about a saved credential carries its secret."""
    users, a, _ = world
    engineer = browser_for(users["engineer"])
    response = engineer.post(
        f"/clients/{a.pk}/credentials/new",
        {"name": "Edge firewall", "type": "api_token", "secret": SECRET},
    )
    assert response.status_code == 302
    with platform_scope():
        [credential] = credentials.Credential.objects.filter(client=a)
    response = engineer.post(
        f"/clients/{a.pk}/credentials/{credential.pk}/replace", {"secret": SECRET + "-2"}
    )
    assert response.status_code == 302

    root = browser_for(users["platform_admin"])
    text = json.dumps(export(root))
    assert "credential.created" in text and "credential.replaced" in text
    assert "Edge firewall" in text
    assert SECRET not in text
