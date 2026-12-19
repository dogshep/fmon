import re

import pytest

from fmon.accounts import mfa
from tests.accounts.helpers import (
    actions,
    code,
    enrol,
    password_step,
    sign_in,
    signed_in,
)
from tests.conftest import PASSWORD, make_user

pytestmark = pytest.mark.django_db

NEW_PASSWORD = "another-invented-passphrase-3"


@pytest.fixture
def user():
    return make_user("person@example.com")


def change_password(browser, current=PASSWORD, new=NEW_PASSWORD):
    return browser.post(
        "/account",
        {"action": "password", "current_password": current, "new_password": new, "confirm": new},
    )


def test_first_sign_in_enrols_a_second_factor(client, user):
    response = password_step(client, user)
    assert response.url == "/mfa/setup"
    assert not signed_in(client)
    page = client.get("/mfa/setup").content.decode()
    assert "<svg" in page
    secret = mfa.factor_secret(mfa.factor_of(user))
    done = client.post("/mfa/setup", {"code": code(secret)})
    codes = re.findall(r"<code>([A-Z2-7]{4}(?:-[A-Z2-7]{4}){3})</code>", done.content.decode())
    assert len(set(codes)) == 10
    assert signed_in(client)
    assert actions() == ["auth.mfa_enrolled", "auth.login"]


@pytest.mark.parametrize("url", ["/account", "/", "/mfa/verify"])
def test_without_a_second_factor_only_setup_and_logout(client, user, url):
    password_step(client, user)
    response = client.get(url)
    assert response.status_code == 302 and response.url == "/mfa/setup"


def test_password_then_code(client, user):
    secret = enrol(user)
    assert password_step(client, user).url == "/mfa/verify"
    assert client.get("/account").url == "/mfa/verify"
    assert client.post("/mfa/verify", {"code": code(secret)}).url == "/account"
    assert signed_in(client)
    assert client.post("/logout").url == "/login"
    assert not signed_in(client)
    assert actions() == ["auth.login", "auth.logout"]


def test_logout_needs_post(client, user):
    sign_in(client, user, enrol(user))
    assert client.get("/logout").status_code == 405
    assert signed_in(client)


def test_new_session_key_after_each_step(client, user):
    secret = enrol(user)
    client.get("/login")
    password_step(client, user)
    pending = client.cookies["sessionid"].value
    client.post("/mfa/verify", {"code": code(secret)})
    assert client.cookies["sessionid"].value != pending


def test_a_used_code_cannot_be_used_again(client, user):
    secret = enrol(user)
    used = code(secret)
    password_step(client, user)
    client.post("/mfa/verify", {"code": used})
    client.post("/logout")
    password_step(client, user)
    client.post("/mfa/verify", {"code": used})
    assert not signed_in(client)
    assert "auth.mfa_failed" in actions()


def test_each_recovery_code_works_once(client, user):
    enrol(user)
    codes = mfa.new_recovery_codes(user)
    assert len(set(codes)) == 10
    for recovery in codes:
        password_step(client, user)
        client.post("/mfa/verify", {"code": recovery.lower().replace("-", " ")})
        assert signed_in(client)
        client.post("/logout")
    password_step(client, user)
    client.post("/mfa/verify", {"code": codes[0]})
    assert not signed_in(client)
    assert actions().count("auth.recovery_code_used") == 10


def test_new_recovery_codes_replace_the_old(client, user):
    sign_in(client, user, enrol(user))
    old = mfa.new_recovery_codes(user)
    assert client.post("/account", {"action": "codes"}).status_code == 200
    assert not mfa.use_recovery_code(user, old[0])
    assert "auth.recovery_codes_created" in actions()


def test_disabled_users_cannot_sign_in_or_stay_signed_in(client, user):
    secret = enrol(user)
    sign_in(client, user, secret)
    user.is_active = False
    user.save()
    assert not signed_in(client)
    assert password_step(client, user).status_code == 200
    assert actions()[-1] == "auth.login_failed"


def test_failures_do_not_reveal_whether_an_email_exists(client, user):
    def message(email):
        response = client.post("/login", {"email": email, "password": "wrong-invented-value"})
        return re.sub(r"csrfmiddlewaretoken.*", "", response.content.decode()).replace(email, "")

    assert message(user.email) == message("ghost@example.com")


def test_temporary_password_must_be_changed(client, user):
    user.must_change_password = True
    user.save()
    sign_in(client, user, enrol(user))
    assert client.get("/").url == "/account"
    assert b"Current password" in client.get("/account").content
    assert change_password(client, new=PASSWORD).status_code == 200
    user.refresh_from_db()
    assert user.must_change_password
    assert change_password(client).status_code == 302
    user.refresh_from_db()
    assert not user.must_change_password and user.check_password(NEW_PASSWORD)
    assert client.get("/").url == "/account" and signed_in(client)
    assert "auth.password_changed" in actions()


@pytest.mark.parametrize(
    "current,new", [("wrong-invented-value", NEW_PASSWORD), (PASSWORD, "short")]
)
def test_password_change_is_validated(client, user, current, new):
    sign_in(client, user, enrol(user))
    assert change_password(client, current, new).status_code == 200
    user.refresh_from_db()
    assert user.check_password(PASSWORD)


def test_password_change_ends_other_sessions(client, user):
    from django.test import Client

    secret = enrol(user)
    other = Client()
    sign_in(other, user, secret)
    sign_in(client, user, secret, offset=1)
    change_password(client)
    assert signed_in(client) and not signed_in(other)
