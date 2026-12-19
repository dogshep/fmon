"""TOTP second factor and single-use recovery codes."""

import base64
import hashlib
import hmac
import secrets
import time

import pyotp
import segno
from django.db.models import Q
from django.utils import timezone

from fmon.crypto.cipher import Encrypted, decrypt, encrypt

from .models import RecoveryCode, SecondFactor

PERIOD = 30
CODES = 10


def factor_of(user):
    return SecondFactor.objects.filter(user=user).first()


def is_enrolled(user):
    return SecondFactor.objects.filter(user=user, confirmed_at__isnull=False).exists()


def enrolment(user):
    """The factor being set up, created with a new seed if there is none."""
    factor = factor_of(user)
    if factor is None:
        factor = SecondFactor(user=user)
        value = encrypt(pyotp.random_base32().encode(), client_id=None, record_id=factor.id)
        factor.ciphertext, factor.nonce, factor.key_id = (
            value.ciphertext,
            value.nonce,
            value.key_id,
        )
        factor.save(force_insert=True)
    return factor


def factor_secret(factor):
    value = Encrypted(bytes(factor.ciphertext), bytes(factor.nonce), factor.key_id)
    return decrypt(value, client_id=None, record_id=factor.id).decode()


def qr_svg(user, secret):
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="FMON")
    return segno.make(uri).svg_inline(scale=4, border=4)


def verify_totp(factor, code):
    """Accept a code for this period or its neighbours, each period only once."""
    code = code.replace(" ", "")
    totp = pyotp.TOTP(factor_secret(factor))
    now = int(time.time()) // PERIOD
    for step in (now - 1, now, now + 1):
        if hmac.compare_digest(totp.at(step * PERIOD).encode(), code.encode()):
            unused = Q(last_used_step__isnull=True) | Q(last_used_step__lt=step)
            return (
                SecondFactor.objects.filter(unused, pk=factor.pk).update(last_used_step=step) == 1
            )
    return False


def _hash(code):
    normalised = "".join(c for c in code.upper() if c.isalnum())
    return hashlib.sha256(normalised.encode()).hexdigest()


def new_recovery_codes(user):
    """Replace the user's codes. The returned values are shown once and not kept."""
    codes = []
    for _ in range(CODES):
        raw = base64.b32encode(secrets.token_bytes(10)).decode()
        codes.append("-".join(raw[i : i + 4] for i in range(0, 16, 4)))
    RecoveryCode.objects.filter(user=user).delete()
    RecoveryCode.objects.bulk_create(RecoveryCode(user=user, code_hash=_hash(c)) for c in codes)
    return codes


def use_recovery_code(user, code):
    unused = RecoveryCode.objects.filter(user=user, code_hash=_hash(code), used_at__isnull=True)
    return unused.update(used_at=timezone.now()) == 1


def remove(user):
    SecondFactor.objects.filter(user=user).delete()
    RecoveryCode.objects.filter(user=user).delete()
