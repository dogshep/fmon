"""All deployment values come from environment variables."""

import os
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

BASE_DIR = Path(__file__).resolve().parent


def _database(url):
    if not url:
        return {"ENGINE": "django.db.backends.dummy"}
    parts = urlsplit(url)
    query = parse_qs(parts.query)
    return {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": unquote(parts.path.lstrip("/")),
        "USER": unquote(parts.username or ""),
        "PASSWORD": unquote(parts.password or ""),
        # A Unix socket directory is given as ?host=/path.
        "HOST": query.get("host", [parts.hostname or ""])[0],
        "PORT": str(parts.port or ""),
    }


DEBUG = os.environ.get("FMON_DEBUG") == "1"
SECRET_KEY = os.environ.get("FMON_SECRET_KEY", "")
FMON_HOST = os.environ.get("FMON_HOST", "localhost")
FMON_KEY_FILE = os.environ.get("FMON_KEY_FILE", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")
DATABASE_OWNER_URL = os.environ.get("DATABASE_OWNER_URL", "")

ALLOWED_HOSTS = [FMON_HOST, "localhost", "127.0.0.1"]
CSRF_TRUSTED_ORIGINS = [f"https://{FMON_HOST}"]

DATABASES = {
    "default": _database(
        DATABASE_OWNER_URL if os.environ.get("FMON_DB_OWNER") == "1" else DATABASE_URL
    )
}

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.auth",
    "whitenoise.runserver_nostatic",
    "django.contrib.staticfiles",
    "axes",
    "fmon.crypto",
    "fmon.accounts",
    "fmon.clients",
    "fmon.credentials",
    "fmon.audit",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "fmon.middleware.AuditMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "fmon.middleware.ScopeMiddleware",
]

ROOT_URLCONF = "fmon.urls"
WSGI_APPLICATION = "fmon.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
            ]
        },
    }
]

USE_I18N = False
LANGUAGE_CODE = "en"
USE_TZ = True
TIME_ZONE = "UTC"

AUTH_USER_MODEL = "accounts.User"
PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]
# django-axes is driven from the sign-in views, not from its middleware or backend.
SILENCED_SYSTEM_CHECKS = ["axes.W002", "axes.W003"]

SESSION_COOKIE_SECURE = not DEBUG
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
CSRF_COOKIE_SECURE = not DEBUG
# Caddy is the only thing that can reach the app, and it sets this header.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR.parent / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
WHITENOISE_USE_FINDERS = DEBUG

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# Messages only: no request bodies, query strings, SQL parameters or environment values.
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {"plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"}},
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": "WARNING"},
    "loggers": {
        # Django's request log includes paths and exception values.
        "django.request": {"handlers": [], "propagate": False},
        "django.server": {"handlers": [], "propagate": False},
        "django.db.backends": {"level": "WARNING"},
    },
}
