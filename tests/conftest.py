"""The test database is migrated as fmon_owner; tests then connect as fmon_app.

Row-level security only applies to fmon_app, so testing as anyone else would prove nothing.
All data here is invented.
"""

import psycopg
import pytest
from django.conf import settings
from django.db import connection, connections
from django.test.utils import setup_databases, teardown_databases

PASSWORD = "invented-passphrase-for-tests-7"


def _login(url):
    from fmon.settings import _database

    parsed = _database(url)
    return {"USER": parsed["USER"], "PASSWORD": parsed["PASSWORD"]}


@pytest.fixture(scope="session")
def django_db_setup(django_test_environment, django_db_blocker):
    if not settings.DATABASE_URL or not settings.DATABASE_OWNER_URL:
        pytest.fail("Set DATABASE_URL (fmon_app) and DATABASE_OWNER_URL (fmon_owner).")
    app = _login(settings.DATABASE_URL)
    owner = _login(settings.DATABASE_OWNER_URL)
    database = connections["default"].settings_dict
    with django_db_blocker.unblock():
        connection.close()
        database.update(owner)
        old = setup_databases(verbosity=0, interactive=False)
        connection.close()
        database.update(app)
    yield
    with django_db_blocker.unblock():
        connection.close()
        database.update(owner)
        teardown_databases(old, verbosity=0)


def _owner_connection():
    database = connections["default"].settings_dict
    owner = _login(settings.DATABASE_OWNER_URL)
    return psycopg.connect(
        dbname=database["NAME"],
        host=database["HOST"],
        port=database["PORT"] or None,
        user=owner["USER"],
        password=owner["PASSWORD"],
    )


@pytest.fixture
def owner_connection(django_db_setup):
    def connect():
        return _owner_connection()

    return connect


@pytest.fixture
def real_db(django_db_setup, django_db_blocker):
    """Real commits, for concurrency and transaction-end tests.

    Django's own flush cannot be used: fmon_app may not truncate, and the audit table
    refuses it. The owner switches the trigger off to clean up the test database.
    """
    with django_db_blocker.unblock():
        connection.close()
        try:
            yield
        finally:
            connection.close()
            with _owner_connection() as owner:
                tables = [
                    row[0]
                    for row in owner.execute(
                        "SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename"
                        " NOT IN ('django_migrations', 'django_content_type', 'auth_permission')"
                    )
                ]
                owner.execute("ALTER TABLE audit_entry DISABLE TRIGGER USER")
                owner.execute("TRUNCATE " + ", ".join(f'"{t}"' for t in tables) + " CASCADE")
                owner.execute("ALTER TABLE audit_entry ENABLE TRIGGER USER")


@pytest.fixture(autouse=True)
def key_file(tmp_path, settings):
    from fmon.crypto.keys import generate_key_line

    path = tmp_path / "fmon.key"
    path.write_text(generate_key_line() + "\n", encoding="ascii")
    settings.FMON_KEY_FILE = str(path)
    return path


@pytest.fixture(autouse=True)
def test_settings(settings):
    settings.WHITENOISE_USE_FINDERS = True


def make_user(email, *, platform_admin=False, **extra):
    from fmon.accounts.models import User

    return User.objects.create_user(
        email=email,
        display_name=email.split("@")[0].replace(".", " ").title(),
        password=PASSWORD,
        is_platform_admin=platform_admin,
        **extra,
    )


@pytest.fixture
def clients(db):
    from fmon.clients.models import Client
    from fmon.scope import platform_scope

    with platform_scope():
        return (
            Client.objects.create(name="Alder Dental"),
            Client.objects.create(name="Birch Logistics"),
        )


@pytest.fixture
def users(clients):
    """One user per role. All roles except the platform admin's are on client A only."""
    from fmon.clients.models import RoleAssignment
    from fmon.scope import platform_scope

    a, _ = clients
    made = {"platform_admin": make_user("root@example.com", platform_admin=True)}
    with platform_scope():
        for role in ("client_admin", "engineer", "viewer"):
            made[role] = make_user(f"{role.replace('_', '.')}@example.com")
            RoleAssignment.objects.create(user=made[role], client=a, role=role)
    made["unassigned"] = make_user("nobody@example.com")
    return made


@pytest.fixture(scope="session", autouse=True)
def no_device_contact():
    """Note every feed request and refuse connections away from this machine (FR-025)."""
    from tests import network_guard

    with pytest.MonkeyPatch.context() as patch:
        network_guard.install(patch)
        yield


def pytest_sessionfinish(session, exitstatus):
    """The whole run asked only source hosts for anything; otherwise the run fails."""
    from tests import network_guard

    wrong = network_guard.wrong()
    if wrong:
        reporter = session.config.pluginmanager.get_plugin("terminalreporter")
        if reporter:
            reporter.ensure_newline()
            reporter.write_line("Requests to hosts that are not source hosts:", red=True)
            for source, _host, url in wrong[:20]:
                reporter.write_line(f"  {source}: {url}", red=True)
        session.exitstatus = pytest.ExitCode.TESTS_FAILED
