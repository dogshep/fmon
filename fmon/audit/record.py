"""The only way audit entries are written."""

from dataclasses import dataclass

from django.db import models

from fmon import context

from .masking import mask
from .models import AuditEntry

# contracts/audit-events.md. Names are stable: filters and exports rely on them.
ACTIONS = frozenset(
    """
    request
    auth.login auth.login_failed auth.locked auth.logout auth.mfa_enrolled auth.mfa_failed
    auth.recovery_code_used auth.password_changed auth.recovery_codes_created
    access.denied
    user.created user.disabled user.enabled user.reset user.password_reset user.unlocked
    role.granted role.changed role.revoked
    client.created client.renamed client.archived client.restored client.removed
    credential.created credential.replaced credential.deleted
    audit.exported key.rotated key.check_failed
    feed.fetched feed.refreshed feed.imported feed.reparsed feed.settings_changed
    feed.refresh_requested
    advisory.created advisory.revised advisory.withdrawn advisory.rejected
    device.created device.updated device.archived device.restored
    device.import_previewed device.imported device.import_cancelled
    match.marked match.mark_cleared match.recalc_requested
    report.exported
    """.split()
)
OUTCOMES = frozenset({"success", "refused", "failed", "attempted"})


@dataclass(frozen=True)
class Actor:
    type: str
    id: object = None
    label: str = ""


CONSOLE = Actor("console", label="console")
SYSTEM = Actor("system", label="system")
ANONYMOUS = Actor("anonymous", label="anonymous")


def _actor(value):
    if isinstance(value, Actor):
        return value
    if value is None or not value.is_authenticated:
        return ANONYMOUS
    return Actor("user", value.pk, value.email)


def _target(value):
    if value is None:
        return "", "", ""
    if isinstance(value, models.Model):
        value = (value._meta.model_name, value.pk, str(value))
    target_type, target_id, label = value
    return target_type, str(target_id or ""), label


def record(action, outcome, *, actor, client=None, target=None, details=None):
    if action not in ACTIONS:
        raise ValueError(f"unknown audit action: {action}")
    if outcome not in OUTCOMES:
        raise ValueError(f"unknown audit outcome: {outcome}")
    who = _actor(actor)
    target_type, target_id, target_label = _target(target)
    request = context.current()
    AuditEntry(
        actor_type=who.type,
        actor_id=who.id,
        actor_label=who.label,
        client_id=client.pk if client else None,
        client_label=client.name if client else "",
        action=action,
        target_type=target_type,
        target_id=target_id,
        target_label=target_label,
        outcome=outcome,
        source_ip=request.source_ip,
        request_id=request.request_id,
        details=mask(details or {}),
    ).save(force_insert=True)
