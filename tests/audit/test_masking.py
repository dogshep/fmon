import pytest

from fmon.audit.masking import MASK, mask
from fmon.audit.models import AuditEntry
from fmon.audit.record import CONSOLE, record
from fmon.scope import platform_scope

SENSITIVE = [
    "password",
    "new_password",
    "Secret",
    "api_token",
    "code",
    "recovery_codes",
    "key",
    "Cookie",
    "Authorization",
    "csrfmiddlewaretoken",
]


@pytest.mark.parametrize("name", SENSITIVE)
def test_masked_at_any_depth(name):
    details = {name: "invented", "outer": [{"inner": {name: ["invented"]}}], "note": "kept"}
    assert mask(details) == {
        name: MASK,
        "outer": [{"inner": {name: MASK}}],
        "note": "kept",
    }


@pytest.mark.django_db
def test_only_details_are_masked():
    record(
        "credential.created",
        "success",
        actor=CONSOLE,
        target=("credential", "1", "token key password"),
        details={"password": "invented", "name": "edge"},
    )
    with platform_scope():
        entry = AuditEntry.objects.get()
    assert entry.action == "credential.created"
    assert entry.target_label == "token key password"
    assert entry.details == {"password": MASK, "name": "edge"}
