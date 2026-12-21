"""Feed settings: the refresh interval and the optional NVD API key (encrypted, never shown)."""

import re
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from fmon.advisories.models import FeedSettings
from fmon.audit.record import record
from fmon.clients import permissions
from fmon.crypto.cipher import Encrypted, decrypt, encrypt

NVD_KEY_RECORD = "feed_settings:nvd_key"
# NVD keys are UUIDs; anything else with a space or line break could not travel in a header.
NVD_KEY_FORMAT = re.compile(r"[A-Za-z0-9-]{1,100}")


class SettingsError(Exception):
    pass


def get():
    return FeedSettings.objects.get(id=1)


def nvd_key():
    """The NVD API key as text, or "" when none is set. Caller sets a platform scope."""
    row = get()
    if not row.ciphertext:
        return ""
    value = Encrypted(bytes(row.ciphertext), bytes(row.nonce), row.key_id)
    return decrypt(value, client_id=None, record_id=NVD_KEY_RECORD).decode()


@transaction.atomic
def change(user, *, refresh_hours=None, nvd_key=None, remove_key=False):
    """Change the interval and set or remove the key. Records the key only as set or removed."""
    permissions.check(user, permissions.FEEDS_MANAGE, None)
    row = FeedSettings.objects.select_for_update().get(id=1)
    details = {}
    if refresh_hours is not None:
        if not 1 <= refresh_hours <= 168:
            raise SettingsError("The refresh interval must be between 1 and 168 hours.")
        if refresh_hours != row.refresh_hours:
            details["refresh_hours"] = {"from": row.refresh_hours, "to": refresh_hours}
            row.refresh_hours = refresh_hours
            soonest = timezone.now() + timedelta(hours=refresh_hours)
            if row.next_refresh_at is None or row.next_refresh_at > soonest:
                row.next_refresh_at = soonest
    if remove_key:
        if row.ciphertext:
            row.ciphertext, row.nonce, row.key_id = None, None, ""
            details["nvd_api"] = "removed"
    elif nvd_key:
        if not NVD_KEY_FORMAT.fullmatch(nvd_key.strip()):
            raise SettingsError("An NVD API key has only letters, digits and hyphens.")
        value = encrypt(nvd_key.strip().encode(), client_id=None, record_id=NVD_KEY_RECORD)
        row.ciphertext, row.nonce, row.key_id = value.ciphertext, value.nonce, value.key_id
        details["nvd_api"] = "set"
    row.save()
    if details:
        record("feed.settings_changed", "success", actor=user, details=details)
    return row
