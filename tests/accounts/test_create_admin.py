import threading
from io import StringIO

import pytest
from django.core.management import CommandError, call_command
from django.db import connection

from fmon.accounts.models import User
from fmon.clients.models import Client
from fmon.scope import platform_scope
from tests.accounts.helpers import entries
from tests.conftest import PASSWORD


def create_admin(email="root@example.com", password=PASSWORD, **extra):
    call_command(
        "create_admin",
        email=email,
        name="Invented Admin",
        client="Alder Dental",
        stdin=StringIO(password + "\n"),
        stdout=StringIO(),
        **extra,
    )


def counts():
    with platform_scope():
        return User.objects.count(), Client.objects.count()


@pytest.mark.django_db
def test_creates_the_platform_administrator_and_first_client():
    create_admin("Root@Example.com")
    user = User.objects.get()
    assert (user.email, user.is_platform_admin) == ("root@example.com", True)
    assert user.check_password(PASSWORD) and not user.must_change_password
    assert counts() == (1, 1)
    for action in ("user.created", "client.created"):
        [entry] = entries(action)
        assert (entry.actor_type, entry.outcome) == ("console", "success")


@pytest.mark.django_db
def test_refused_once_any_user_exists():
    create_admin()
    with pytest.raises(CommandError):
        create_admin("second@example.com")
    assert counts() == (1, 1)
    assert sorted(e.outcome for e in entries("user.created")) == ["refused", "success"]


@pytest.mark.django_db
def test_password_is_validated_and_never_an_argument():
    with pytest.raises(CommandError):
        create_admin(password="short")
    with pytest.raises(TypeError):
        create_admin(password_arg=PASSWORD)
    assert counts() == (0, 0)


def test_concurrent_runs_create_only_one(real_db):
    results = []
    barrier = threading.Barrier(2)

    def run(email):
        try:
            barrier.wait()
            create_admin(email)
            results.append("created")
        except CommandError:
            results.append("refused")
        finally:
            connection.close()

    threads = [threading.Thread(target=run, args=(f"a{n}@example.com",)) for n in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == ["created", "refused"]
    assert counts() == (1, 1)
