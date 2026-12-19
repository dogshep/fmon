# Research: Foundation

## Language and web framework
- **Decision**: Python 3.13, Django 5.2 LTS, server-rendered templates with HTMX. See [ADR 2](../../docs/adr/0002-technology-stack.md).

## Client separation
- **Decision**: Two layers. (1) Every query goes through a client-scoped manager and every view declares a required permission. (2) PostgreSQL row-level security (RLS).
- **How**: the app connects as `fmon_app`, which owns no tables and cannot bypass RLS. Migrations run as `fmon_owner`. Each request runs in one transaction that sets the user's ID and permitted client IDs with `set_config(..., true)`, so the scope ends with the transaction. With no scope set, scoped tables return nothing.
- **Gotcha**: `INSERT ... RETURNING` needs read permission on the new row. Audit entries are written before sign-in, so they use a generated UUID and an insert without `RETURNING`.
- **Alternatives**: schema or database per client (upgrades and cross-client dashboards get harder); app checks only (one missed filter leaks data).

## Sign-in and second factor
- **Decision**: Django authentication with a custom user model (email sign-in), Argon2 password hashes, TOTP (`pyotp`, QR code with `segno`) and ten single-use recovery codes, stored hashed. `django-axes` blocks sign-in after 5 failures for 15 minutes, per account and address; failed second-factor codes count too.
- **Why not `django-otp`**: it stores TOTP seeds unencrypted, which breaks principle IV. An own model holding an encrypted seed is small.
- **Alternatives**: `django-allauth` (covers later SSO, but brings self-sign-up and email flows to switch off; SSO can be added later without it being there now).

## Sessions
- **Decision**: database sessions, stored under a SHA-256 hash of the session key so a copy of the database holds no usable token. 30-minute idle timeout, 12-hour maximum, `Secure`, `HttpOnly`, `SameSite=Lax`. Disabling or resetting an account deletes its sessions. Roles are read on every request, so access changes apply at once.

## Secret encryption
- **Decision**: AES-256-GCM (`cryptography`). The client ID and record ID are authenticated with the ciphertext, so a value cannot be moved to another record. Each value stores the ID of the key that encrypted it.
- **Key**: a file mounted as a Docker secret, never in the database or `.env`. It may hold several keys: the first encrypts, all decrypt.
- **Rotation**: add a new first key, run `fmon rotate-key`, remove the old key.
- **Start-up**: a stored check value is decrypted before the web server starts; a missing or wrong key stops the start with the reason.
- **Alternatives**: `Fernet` (no binding to the record); an external vault (another service to run).

## Audit log
- **Decision**: one `audit_entry` table. `fmon_app` may only insert and select; a trigger also rejects update, delete and truncate. Actor and client names are copied into the entry, so it survives removals.
- **All or nothing**: the entry for a change is written in the same transaction, so if it fails the change rolls back. For a refusal or error (403, 404, 5xx) the request transaction is rolled back and the entry is written in a new one. A read whose entry cannot be written returns 503 and no data.
- **Outbound calls** (from feature 2): write an "attempted" entry first, then the outcome.
- **Retention**: nothing is purged in this feature, which meets the one-year minimum.

## Transport and packaging
- **Decision**: Docker Compose: `caddy`, `app` (Gunicorn), `db`, plus a one-shot `migrate`. Caddy reaches the app, and the app reaches PostgreSQL, over Unix sockets on shared volumes, so nothing sensitive crosses a network unencrypted. Only Caddy publishes ports (80, 443).
- **Certificates**: Caddy gets a public certificate for a public host name, or issues its own for a private one.
- **Static files**: WhiteNoise; HTMX is vendored (no CDN).

## Tooling
- **Decision**: `uv` with a lock file, `ruff`, `pytest` and `pytest-django` against a real PostgreSQL (RLS cannot be tested on SQLite), GitHub Actions.
