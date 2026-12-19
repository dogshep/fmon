"""A filtered search stays quick with 100 clients and a million entries (SC-006).

All entries are invented and spread over 2020. They are inserted as the owner, which
is quicker, and searched through the page as the application, with row-level security.
"""

import time

import pytest
from django.test import Client as Browser

from fmon.audit import services
from fmon.clients.models import Client, RoleAssignment
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol
from tests.conftest import make_user

pytestmark = pytest.mark.slow

ENTRIES = 1_000_000
CLIENTS = 100
LIMIT_SECONDS = 3

# One in a thousand is platform-wide with a rare action; the rest are spread over the
# clients, mostly as requests, by three users.
INSERT = """
INSERT INTO audit_entry (id, occurred_at, actor_type, actor_id, actor_label, client_id,
    client_label, action, target_type, target_id, target_label, outcome, source_ip,
    request_id, details)
SELECT gen_random_uuid(),
    timestamptz '2020-01-01 00:00Z' + n * interval '31 seconds',
    'user',
    (%(actors)s::uuid[])[1 + n %% 3],
    (%(emails)s::text[])[1 + n %% 3],
    CASE WHEN n %% 1000 = 0 THEN NULL ELSE (%(clients)s::uuid[])[1 + n %% %(count)s] END,
    '',
    CASE WHEN n %% 1000 = 0 THEN 'key.rotated'
         WHEN n %% 10 = 7 THEN 'credential.replaced'
         ELSE 'request' END,
    'route', '', 'clients', 'success', '192.0.2.1', gen_random_uuid()::text,
    '{"method": "GET", "status": 200}'
FROM generate_series(1, %(entries)s) AS n
"""


def test_filtered_searches_take_under_3_seconds(real_db, owner_connection):
    root = make_user("root@example.com", platform_admin=True)
    admin = make_user("client.admin@example.com")
    actors = [make_user(f"busy.{n}@example.com") for n in range(3)]
    idle = make_user("idle@example.com")
    with platform_scope():
        clients = [Client.objects.create(name=f"Invented {n:03}") for n in range(CLIENTS)]
        one, other = clients[5], clients[6]
        RoleAssignment.objects.create(user=admin, client=one, role="client_admin")
    with owner_connection() as owner:
        owner.execute(
            INSERT,
            {
                "actors": [a.pk for a in actors],
                "emails": [a.email for a in actors],
                "clients": [c.pk for c in clients],
                "count": CLIENTS,
                "entries": ENTRIES,
            },
        )
        owner.commit()
        owner.execute("ANALYZE audit_entry")

    busy = actors[0].email
    # Entries run from 1 January to 25 December 2020.
    day = {"since": "2020-06-01", "until": "2020-06-01"}
    old = {"since": "2020-01-01", "until": "2020-01-02"}
    filters = [
        {},
        {"user": busy},
        {"user": idle.email},
        {"user": "nobody@example.com"},
        {"client": str(one.pk)},
        {"client": str(other.pk)},
        {"action": "credential.replaced"},
        {"action": "key.rotated"},
        {"action": "client.removed"},
        day,
        old,
        {"until": "2019-12-31"},
        {"user": busy, "client": str(one.pk), "action": "request", **day},
        {"user": busy, "client": str(one.pk), "action": "key.rotated"},
        {"user": idle.email, "action": "request"},
    ]
    # A page far into the log.
    filters.append({"before": "2020-02-01T00:00:00+00:00_00000000-0000-0000-0000-000000000000"})

    slow = []
    for person in (root, admin):
        enrol(person)
        browser = Browser()
        browser.force_login(person)
        for params in filters:
            start = time.perf_counter()
            response = browser.get("/audit", params)
            seconds = time.perf_counter() - start
            assert response.status_code == 200
            assert response.context["error"] is None
            assert len(response.context["page"].entries) <= services.PAGE_SIZE
            if seconds >= LIMIT_SECONDS:
                slow.append((person.email, params, round(seconds, 2)))
            print(f"{seconds:6.3f}s {person.email} {params}")
        # The searches did find what is there, within the person's clients.
        found = browser.get("/audit", {"client": str(one.pk)}).context["page"]
        assert len(found.entries) == services.PAGE_SIZE and found.older
    assert slow == []
