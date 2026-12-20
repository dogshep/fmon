"""Account and role administration from /users. All people and clients are invented."""

import re

import pytest
from django.db import connection
from django.test import Client as Browser

from fmon.accounts import mfa
from fmon.accounts.models import User
from fmon.clients.models import RoleAssignment
from fmon.scope import platform_scope, scope
from tests.accounts.helpers import enrol, entries, password_step, signed_in
from tests.conftest import PASSWORD, make_user

pytestmark = pytest.mark.django_db

TEMPORARY = "temporary-invented-passphrase-9"


def browser_for(user):
    enrol(user)
    browser = Browser()
    browser.force_login(user)
    return browser


def assign(user, client, role):
    with platform_scope():
        RoleAssignment.objects.create(user=user, client=client, role=role)


def roles_of(user):
    with platform_scope():
        return dict(RoleAssignment.objects.filter(user=user).values_list("client__name", "role"))


def fresh(user):
    return User.objects.get(pk=user.pk)


@pytest.fixture
def birch_user(clients):
    """Assigned only to client B."""
    _, b = clients
    user = make_user("birch.person@example.com")
    assign(user, b, "viewer")
    return user


def act(browser, user, action, **data):
    return browser.post(f"/users/{user.pk}", {"action": action, **data})


def new_user(browser, email, client=None, role="viewer", **extra):
    data = {"email": email, "display_name": "Invented Person", "password": TEMPORARY, **extra}
    if client is not None:
        data.update(client=str(client.pk), role=role)
    return browser.post("/users/new", data)


# Creating accounts


def test_platform_admin_creates_an_account_with_a_role(users, clients):
    a, _ = clients
    browser = browser_for(users["platform_admin"])
    assert new_user(browser, "New.Person@Example.com", a, "engineer").status_code == 200
    user = User.objects.get(email="new.person@example.com")
    assert user.check_password(TEMPORARY) and user.must_change_password
    assert not user.is_platform_admin and user.is_active
    assert roles_of(user) == {"Alder Dental": "engineer"}
    [created] = entries("user.created")
    assert (created.client_id, created.target_label) == (None, "new.person@example.com")
    [granted] = entries("role.granted")
    assert (granted.client_id, granted.details) == (a.pk, {"role": "engineer"})
    assert TEMPORARY not in repr([created.__dict__, granted.__dict__])


def test_platform_admin_may_create_an_account_without_a_role(users):
    browser = browser_for(users["platform_admin"])
    assert new_user(browser, "loose@example.com").status_code == 200
    assert roles_of(User.objects.get(email="loose@example.com")) == {}


def test_new_accounts_must_change_password_and_enrol(users, clients):
    a, _ = clients
    new_user(browser_for(users["platform_admin"]), "first.timer@example.com", a)
    user = User.objects.get(email="first.timer@example.com")
    assert password_step(Browser(), user, TEMPORARY).url == "/mfa/setup"


@pytest.mark.parametrize(
    "field,value",
    [("email", "not-an-email"), ("display_name", ""), ("password", "short"), ("role", "owner")],
)
def test_create_validates(users, clients, field, value):
    a, _ = clients
    browser = browser_for(users["platform_admin"])
    if field == "email":
        response = new_user(browser, value, a)
    else:
        response = new_user(browser, "valid@example.com", a, **{field: value})
    assert response.status_code == 200
    assert b'class="errorlist' in response.content or b'class="error"' in response.content
    assert not User.objects.filter(email__in=["valid@example.com", value]).exists()


def test_client_admin_must_give_a_role_on_their_own_client(users, clients):
    a, b = clients
    browser = browser_for(users["client_admin"])
    response = new_user(browser, "norole@example.com")
    assert response.status_code == 200 and b'class="error' in response.content
    assert new_user(browser, "elsewhere@example.com", b).status_code == 404
    assert not User.objects.filter(email__in=["norole@example.com", "elsewhere@example.com"])


def normalised(response, email):
    body = response.content.decode().replace(email, "EMAIL")
    return re.sub(r'name="csrfmiddlewaretoken" value="[^"]+"', "", body)


def test_an_existing_email_gets_the_same_answer_as_a_new_one(users, clients, birch_user):
    a, _ = clients
    browser = browser_for(users["client_admin"])
    before = (birch_user.password, birch_user.display_name, birch_user.must_change_password)
    existing = new_user(browser, "birch.person@example.com", a)
    new = new_user(browser, "brand.new@example.com", a)
    assert existing.status_code == new.status_code == 200
    assert normalised(existing, "birch.person@example.com") == normalised(
        new, "brand.new@example.com"
    )
    after = fresh(birch_user)
    assert (after.password, after.display_name, after.must_change_password) == before
    assert roles_of(after) == {"Alder Dental": "viewer", "Birch Logistics": "viewer"}
    # What the Client Admin can read in the audit log is the same for both.
    with scope(admin_client_ids=[a.pk]):
        from fmon.audit.models import AuditEntry

        visible = sorted(
            (e.action, e.target_label)
            for e in AuditEntry.objects.exclude(action="request").exclude(action="access.denied")
        )
    assert visible == [
        ("role.granted", "birch.person@example.com"),
        ("role.granted", "brand.new@example.com"),
    ]


# Who a Client Admin sees


def test_client_admin_sees_only_users_of_their_clients(users, birch_user):
    browser = browser_for(users["client_admin"])
    page = browser.get("/users").content.decode()
    for role in ("client_admin", "engineer", "viewer"):
        assert users[role].email in page
    for hidden in (birch_user, users["unassigned"], users["platform_admin"]):
        assert hidden.email not in page
    assert browser.get(f"/users/{birch_user.pk}").status_code == 404
    assert "birch.person" not in browser.get("/users?q=birch").content.decode()


def test_client_search_only_lists_permitted_clients(users, clients, birch_user):
    _, b = clients
    browser = browser_for(users["client_admin"])
    response = browser.get(f"/users?client={b.pk}")
    assert response.status_code == 200
    assert "birch.person" not in response.content.decode()
    assert "Birch Logistics" not in response.content.decode()


@pytest.mark.parametrize("role", ["engineer", "viewer", "unassigned"])
def test_only_administrators_open_user_pages(users, role):
    browser = browser_for(users[role])
    assert browser.get("/users").status_code == 403
    assert browser.get("/users/new").status_code == 403
    assert browser.get(f"/users/{users['viewer'].pk}").status_code == 403


# Disable, enable, reset, temporary password


def test_disable_and_enable(users):
    viewer = users["viewer"]
    viewer_browser = browser_for(viewer)
    assert signed_in(viewer_browser)
    admin = browser_for(users["client_admin"])
    assert act(admin, viewer, "disable").status_code == 302
    assert not fresh(viewer).is_active
    assert not signed_in(viewer_browser)
    assert act(admin, viewer, "enable").status_code == 302
    assert fresh(viewer).is_active
    assert [e.action for e in entries("user.disabled") + entries("user.enabled")] == [
        "user.disabled",
        "user.enabled",
    ]


def test_reset_removes_the_second_factor_and_ends_sessions(users):
    viewer = users["viewer"]
    viewer_browser = browser_for(viewer)
    assert act(browser_for(users["client_admin"]), viewer, "reset").status_code == 302
    assert mfa.factor_of(viewer) is None
    assert not signed_in(viewer_browser)
    assert password_step(Browser(), viewer).url == "/mfa/setup"
    [entry] = entries("user.reset")
    assert entry.actor_label == users["client_admin"].email


def test_temporary_password(users):
    viewer = users["viewer"]
    secret = enrol(viewer)
    viewer_browser = Browser()
    viewer_browser.force_login(viewer)
    admin = browser_for(users["client_admin"])
    assert act(admin, viewer, "password", password=TEMPORARY).status_code == 302
    after = fresh(viewer)
    assert after.check_password(TEMPORARY) and after.must_change_password
    assert mfa.factor_secret(mfa.factor_of(after)) == secret
    assert not signed_in(viewer_browser)
    assert password_step(Browser(), after, TEMPORARY).url == "/mfa/verify"
    [entry] = entries("user.password_reset")
    assert TEMPORARY not in repr(entry.__dict__)


def test_temporary_password_is_validated(users):
    admin = browser_for(users["client_admin"])
    assert act(admin, users["viewer"], "password", password="short").status_code == 200
    assert fresh(users["viewer"]).check_password(PASSWORD)


@pytest.mark.parametrize("action", ["disable", "reset", "password"])
def test_client_admin_limits(users, clients, birch_user, action):
    a, _ = clients
    admin = browser_for(users["client_admin"])
    # On another client too: refused.
    shared = users["engineer"]
    assign(shared, clients[1], "viewer")
    # A platform administrator assigned to the admin's client: refused.
    root = users["platform_admin"]
    assign(root, a, "viewer")
    data = {"password": TEMPORARY} if action == "password" else {}
    for target in (shared, root):
        enrol(target)
        assert act(admin, target, action, **data).status_code == 403
        after = fresh(target)
        assert after.is_active and after.check_password(PASSWORD) and mfa.is_enrolled(after)
    # Not on their clients at all: not found.
    assert act(admin, birch_user, action, **data).status_code == 404
    assert fresh(birch_user).is_active


def test_nobody_disables_or_resets_themselves_here(users):
    admin = users["client_admin"]
    browser = browser_for(admin)
    for action in ("disable", "reset"):
        assert act(browser, admin, action).status_code == 200
    assert fresh(admin).is_active and mfa.is_enrolled(admin)


def test_client_admin_is_not_offered_account_actions_they_cannot_use(users, clients):
    a, b = clients
    admin = browser_for(users["client_admin"])
    own = admin.get(f"/users/{users['viewer'].pk}").content.decode()
    assert 'value="disable"' in own and "only be disabled" not in own
    shared = users["engineer"]
    assign(shared, b, "viewer")
    page = admin.get(f"/users/{shared.pk}").content.decode()
    assert 'value="disable"' not in page and 'value="reset"' not in page
    assert 'value="password"' not in page and "only be disabled" in page
    page = browser_for(users["platform_admin"]).get(f"/users/{shared.pk}").content.decode()
    assert 'value="disable"' in page


# Roles


@pytest.mark.parametrize("action", ["change", "revoke"])
def test_client_admin_cannot_change_their_own_role(users, clients, action):
    a, _ = clients
    admin = users["client_admin"]
    browser = browser_for(admin)
    page = browser.get(f"/users/{admin.pk}").content.decode()
    assert 'value="revoke"' not in page and 'value="change"' not in page
    response = act(browser, admin, action, client=str(a.pk), role="viewer")
    assert response.status_code == 200 and b"your own role" in response.content
    assert roles_of(admin) == {"Alder Dental": "client_admin"}
    assert entries("role.changed") == entries("role.revoked") == []


def test_grant_change_and_revoke(users, clients):
    a, _ = clients
    person = make_user("person@example.com")
    admin = browser_for(users["platform_admin"])
    assert act(admin, person, "grant", client=str(a.pk), role="viewer").status_code == 302
    assert act(admin, person, "change", client=str(a.pk), role="engineer").status_code == 302
    assert roles_of(person) == {"Alder Dental": "engineer"}
    assert act(admin, person, "revoke", client=str(a.pk)).status_code == 302
    assert roles_of(person) == {}
    assert [e.details for e in entries("role.granted")] == [{"role": "viewer"}]
    assert [e.details for e in entries("role.changed")] == [{"from": "viewer", "to": "engineer"}]
    assert [e.client_id for e in entries("role.revoked")] == [a.pk]


def test_revoking_takes_effect_on_the_current_session(users, clients):
    a, _ = clients
    viewer_browser = browser_for(users["viewer"])
    assert viewer_browser.get(f"/clients/{a.pk}").status_code == 200
    act(browser_for(users["client_admin"]), users["viewer"], "revoke", client=str(a.pk))
    assert viewer_browser.get(f"/clients/{a.pk}").status_code == 404


def test_client_admin_cannot_manage_roles_elsewhere(users, clients):
    _, b = clients
    admin = browser_for(users["client_admin"])
    response = act(admin, users["viewer"], "grant", client=str(b.pk), role="viewer")
    assert response.status_code == 404
    assert roles_of(users["viewer"]) == {"Alder Dental": "viewer"}


def test_viewer_role_cannot_change_roles(users, clients):
    a, _ = clients
    browser = browser_for(users["viewer"])
    response = act(browser, users["engineer"], "change", client=str(a.pk), role="viewer")
    assert response.status_code == 403
    assert roles_of(users["engineer"]) == {"Alder Dental": "engineer"}
    assert len(entries("access.denied")) == 1


def test_platform_administrator_flag(users):
    person = users["engineer"]
    assert act(browser_for(users["client_admin"]), person, "promote").status_code == 403
    root = browser_for(users["platform_admin"])
    assert act(root, person, "promote").status_code == 302
    assert fresh(person).is_platform_admin
    assert act(root, person, "demote").status_code == 302
    assert not fresh(person).is_platform_admin
    assert [e.details for e in entries("role.granted")] == [{"role": "platform_admin"}]
    assert [e.client_id for e in entries("role.revoked")] == [None]


# The database function behind the limits


def outside(user_id):
    with connection.cursor() as cursor:
        cursor.execute("SELECT fmon_user_has_other_clients(%s)", [user_id])
        return cursor.fetchone()[0]


def test_outside_function_answers_true_or_false_only(users, clients, birch_user):
    a, b = clients
    engineer = users["engineer"]
    with scope(client_ids=[a.pk], admin_client_ids=[a.pk]):
        assert outside(engineer.pk) is False
        assert outside(birch_user.pk) is True
    assign(engineer, b, "viewer")
    with scope(client_ids=[a.pk], admin_client_ids=[a.pk]):
        assert outside(engineer.pk) is True
    # With no scope, every assignment is outside: it fails closed.
    assert outside(users["viewer"].pk) is True
    assert outside(users["unassigned"].pk) is False
