"""The Feature 2 pages work with JavaScript switched off (T077).

``test_headers.test_templates_keep_to_the_policy`` keeps every template, Feature 2's
included, free of inline scripts, styles and event handlers. Here: each filter form is a
plain GET form with a submit button, it needs no script, and sending it the way a browser
would, with every filter set, gives a filtered page without an error.
"""

from html.parser import HTMLParser
from urllib.parse import urlencode

import pytest
from django.test import Client as Browser
from django.urls import reverse

from fmon.matching import recalc
from fmon.scope import platform_scope
from tests.accounts.helpers import enrol
from tests.isolation.test_route_matrix import TEMPLATES_OF_FEATURE_2
from tests.matching import helpers as matching_helpers
from tests.security.test_headers import TEMPLATES

pytestmark = pytest.mark.django_db

FILTER_PAGES = ("advisories", "fleet")


class Forms(HTMLParser):
    """The forms of a page: attributes, fields with the value a browser would send."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self.scripts = []
        self._select = None
        self._option = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script":
            self.scripts.append(attrs)
        if any(name.startswith("hx-") for name in attrs) and self.forms and tag != "form":
            self.forms[-1]["hx"] = True
        if tag == "form":
            self.forms.append({"attrs": attrs, "fields": [], "submit": False, "hx": False})
            self.forms[-1]["hx"] = any(name.startswith("hx-") for name in attrs)
        if not self.forms:
            return
        form = self.forms[-1]
        if tag == "button" and attrs.get("type", "submit") == "submit":
            form["submit"] = True
        elif tag == "input":
            form["fields"].append(
                {"tag": tag, "name": attrs.get("name"), "type": attrs.get("type", "text")}
            )
        elif tag == "select":
            self._select = {"tag": tag, "name": attrs.get("name"), "options": []}
            form["fields"].append(self._select)
        elif tag == "option" and self._select is not None:
            # An option without a value sends its text.
            self._option = attrs.get("value")
            self._select["options"].append(self._option)

    def handle_data(self, data):
        if self._select is not None and self._option is None and self._select["options"]:
            self._select["options"][-1] = data.strip()
            self._option = data.strip()

    def handle_endtag(self, tag):
        if tag == "select":
            self._select = None
        if tag == "option":
            self._option = ""


def parsed(response):
    page = Forms()
    page.feed(response.content.decode())
    return page


def filter_forms(page):
    return [form for form in page.forms if "filters" in form["attrs"].get("class", "")]


def filled(form):
    """Every filter set: the first real choice of each list, a word, each box ticked."""
    values = {}
    for field in form["fields"]:
        if field["tag"] == "select":
            choices = [value for value in field["options"] if value]
            values[field["name"]] = choices[0] if choices else ""
        elif field["type"] == "checkbox":
            values[field["name"]] = "1"
        else:
            values[field["name"]] = "FG-IR"
    return values


@pytest.fixture
def admin(users, clients):
    a, _ = clients
    with platform_scope():
        matching_helpers.stored_advisory()
        matching_helpers.created_device(a, "alder-fw-01")
    recalc.process_queue(limit=None)
    user = users["platform_admin"]
    enrol(user)
    browser = Browser()
    browser.force_login(user)
    return browser


def test_feature_2_templates_are_among_those_checked_for_inline_code():
    checked = {str(path.relative_to(TEMPLATES)) for path in TEMPLATES.rglob("*.html")}
    assert set(TEMPLATES_OF_FEATURE_2) <= checked


@pytest.mark.parametrize("name", FILTER_PAGES)
def test_the_filter_form_is_a_plain_get_form(admin, name):
    page = parsed(admin.get(reverse(name)))
    forms = filter_forms(page)
    assert len(forms) == 1
    form = forms[0]
    assert form["attrs"]["method"] == "get"
    assert form["attrs"]["action"] == reverse(name)
    assert form["submit"]
    assert not form["hx"]
    assert all(field["name"] for field in form["fields"])
    assert page.scripts == []


@pytest.mark.parametrize("name", FILTER_PAGES)
def test_sending_every_filter_gives_a_page_without_an_error(admin, name):
    (form,) = filter_forms(parsed(admin.get(reverse(name))))
    values = filled(form)
    response = admin.get(reverse(name) + "?" + urlencode(values))
    assert response.status_code == 200
    assert 'class="error"' not in response.content.decode()
    for key, value in values.items():
        assert response.context["given"].get(key) == value, key
