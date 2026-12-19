"""Database sessions stored under a hash of the key, with idle and maximum lifetimes."""

import hashlib
import time

from django.contrib.auth import SESSION_KEY
from django.contrib.sessions.backends.db import SessionStore as DatabaseStore
from django.utils import timezone

STARTED = "fmon_started"
PENDING = "fmon_pending"
MAXIMUM_AGE = 12 * 60 * 60


def digest(key):
    return hashlib.sha256((key or "").encode()).hexdigest()


class SessionStore(DatabaseStore):
    @classmethod
    def get_model_class(cls):
        from .models import Session

        return Session

    def _get_session_from_db(self):
        try:
            return self.model.objects.get(
                session_key=digest(self.session_key), expire_date__gt=timezone.now()
            )
        except self.model.DoesNotExist:
            self._session_key = None

    def exists(self, session_key):
        return self.model.objects.filter(session_key=digest(session_key)).exists()

    def create_model_instance(self, data):
        return self.model(
            session_key=digest(self._get_or_create_session_key()),
            session_data=self.encode(data),
            expire_date=self.get_expiry_date(),
            user_id=data.get(SESSION_KEY) or data.get(PENDING, {}).get("user"),
        )

    def delete(self, session_key=None):
        session_key = session_key or self.session_key
        if session_key:
            self.model.objects.filter(session_key=digest(session_key)).delete()

    def load(self):
        data = super().load()
        started = data.get(STARTED)
        if started and time.time() - started > MAXIMUM_AGE:
            self.delete()
            self._session_key = None
            return {}
        return data


def end_user_sessions(user, keep=None):
    """Sign a user out everywhere, except the session whose key is `keep`."""
    sessions = SessionStore.get_model_class().objects.filter(user_id=user.pk)
    if keep:
        sessions = sessions.exclude(session_key=digest(keep))
    sessions.delete()
