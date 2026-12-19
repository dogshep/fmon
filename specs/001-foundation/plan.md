# Implementation Plan: Foundation

**Branch**: `main` (feature `001-foundation`) | **Date**: 2026-12-19 | **Spec**: [spec.md](spec.md)

## Summary

A Django web application with PostgreSQL providing sign-in with MFA, clients and per-client roles, write-only encrypted credentials and an append-only audit log. Client separation is checked in the application and again by row-level security. Details: [research.md](research.md).

## Technical Context

**Language/Version**: Python 3.13

**Primary Dependencies**: Django 5.2 LTS, HTMX (vendored), psycopg 3, Gunicorn, WhiteNoise, argon2-cffi, cryptography, pyotp, segno, django-axes

**Storage**: PostgreSQL 18

**Testing**: pytest, pytest-django, ruff

**Target Platform**: Linux server with Docker Compose; current browsers

**Project Type**: web application, server-rendered

**Performance Goals**: filtered audit search under 3 s with 100 clients and 1,000,000 entries (SC-006)

**Constraints**: install in under 30 minutes (SC-001); secrets encrypted at rest and in transit

**Scale/Scope**: one operator, about 100 clients, tens of users, about 15 pages

## Constitution Check

Checked before research and again after design.

| Principle | Result | How |
|---|---|---|
| I. Patching is the only write | Pass | no device access in this feature |
| II. A person approves every patch | Pass | no patching |
| III. Client separation | Pass | scoped permissions, RLS, cross-client tests |
| IV. Encryption | Pass | AES-256-GCM for credentials and TOTP seeds, hashed session keys, Caddy HTTPS, Unix sockets inside |
| V. Audit | Pass | every request and change; append-only |
| VI. Vendor-neutral | Pass | no vendor logic |
| VII. Honest data | Pass | no collected data yet |
| VIII. Simple to run | Pass | dependencies justified below |

## New services and dependencies (principle VIII)

| Item | Why |
|---|---|
| PostgreSQL | row-level security; concurrent writes from later connectors |
| Caddy | HTTPS with automatic certificates |
| Django, psycopg, Gunicorn, WhiteNoise | framework, database driver, web server, static files |
| argon2-cffi, cryptography, pyotp, segno | password hashing, encryption, TOTP, QR code |
| django-axes | sign-in blocking |
| HTMX | partial page updates without a separate front end |

No task queue or cache; a later feature must justify one.

## Project Structure

### Documentation (this feature)

```text
specs/001-foundation/
├── plan.md, research.md, data-model.md, quickstart.md
├── contracts/   web.md, cli.md, audit-events.md
└── tasks.md     created by /speckit-tasks
```

### Source Code (repository root)

```text
pyproject.toml, uv.lock, manage.py
Dockerfile, compose.yaml, compose.test.yaml, Caddyfile, .env.example
fmon/            settings, URLs, request scope and audit middleware
├── accounts/    users, MFA, sessions, console commands
├── clients/     clients, roles, permissions
├── credentials/ credentials
├── audit/       entries, search, export
├── crypto/      encryption and key handling
└── templates/, static/
db/              database role setup
tests/           isolation/, security/, one folder per app
docs/install.md
```

**Structure Decision**: one Django project, one app per concern. Connectors and the collector arrive in later features as their own packages.

## Complexity Tracking

No violations.
