"""The last active platform administrator cannot be disabled or demoted."""

import threading

import pytest
from django.db import connection

from fmon.accounts import services
from fmon.accounts.models import User
from fmon.audit.record import CONSOLE
from fmon.scope import platform_scope
from tests.accounts.helpers import entries
from tests.conftest import make_user


def act(browser, user, action):
    return browser.post(f"/users/{user.pk}", {"action": action})


@pytest.fixture
def two_admins(db):
    return make_user("root@example.com", platform_admin=True), make_user(
        "second.root@example.com", platform_admin=True
    )


def active_admins():
    return User.objects.filter(is_platform_admin=True, is_active=True).count()


@pytest.mark.django_db
@pytest.mark.parametrize("action", ["disable", "demote"])
def test_the_last_one_stays(two_admins, action):
    first, second = two_admins
    with platform_scope():
        getattr(services, action)(first, second)
        assert active_admins() == 1
        with pytest.raises(services.AccountError):
            getattr(services, action)(CONSOLE, first)
    assert active_admins() == 1
    recorded = entries("user.disabled" if action == "disable" else "role.revoked")
    assert sorted(e.outcome for e in recorded) == ["refused", "success"]


@pytest.mark.django_db
def test_refusal_is_shown_and_recorded(two_admins, client):
    from tests.accounts.helpers import enrol

    first, second = two_admins
    second.is_active = False
    second.save(update_fields=["is_active"])
    enrol(first)
    client.force_login(first)
    # Demoting yourself as the last one: refused with a message.
    response = act(client, first, "demote")
    assert response.status_code == 200 and b"last active platform administrator" in response.content
    assert User.objects.get(pk=first.pk).is_platform_admin
    [entry] = entries("role.revoked")
    assert entry.outcome == "refused"


def test_two_requests_at_the_same_time(real_db):
    first, second = (
        make_user("root@example.com", platform_admin=True),
        make_user("second.root@example.com", platform_admin=True),
    )
    results = []
    barrier = threading.Barrier(2)

    def run(actor, target, action):
        try:
            # Each request loads its own users. Shared objects would let one thread's
            # change to an actor show up in the other before it takes the lock.
            actor, target = (User.objects.get(pk=user.pk) for user in (actor, target))
            barrier.wait()
            with platform_scope():
                getattr(services, action)(actor, target)
            results.append("done")
        except services.AccountError:
            results.append("refused")
        finally:
            connection.close()

    threads = [
        threading.Thread(target=run, args=(first, second, "disable")),
        threading.Thread(target=run, args=(second, first, "demote")),
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ["done", "refused"]
    assert active_admins() == 1
